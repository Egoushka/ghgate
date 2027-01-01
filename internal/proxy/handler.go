package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Egoushka/ghgate/internal/cache"
	"github.com/Egoushka/ghgate/internal/creds"
	"github.com/Egoushka/ghgate/internal/route"
)

const (
	hRead  = "read"
	hWrite = "write"
)

type rec struct {
	client  string
	outcome string
	bypass  string // low-cardinality reason when outcome is "bypass"
	calls   int
	upMS    int64
	refused bool
	repo    string // the owner/name an API request named in its path, else ""
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(c int) {
	if w.status == 0 {
		w.status = c
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *statusWriter) Flush() { http.NewResponseController(w.ResponseWriter).Flush() }

func (s *Server) handle(w http.ResponseWriter, r *http.Request, host string, t target) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w}
	rc := &rec{client: "-"}
	defer func() {
		s.stats.record(rc.client, rc.outcome, rc.calls, rc.refused, sw.bytes, rc.bypass)
		// Never logged: tokens, Authorization values, query strings, bodies.
		s.log.Info("request", "client", rc.client, "method", r.Method, "host", host, "path", r.URL.Path,
			"status", sw.status, "cache", rc.outcome, "upstream_ms", rc.upMS, "total_ms", time.Since(start).Milliseconds())
	}()
	cl, ok := s.authenticate(r)
	if !ok {
		rc.refused = true
		sw.Header().Set("WWW-Authenticate", `Basic realm="ghgate"`)
		writeJSON(sw, http.StatusUnauthorized, map[string]string{"message": "ghgate: missing or unknown client token"})
		return
	}
	rc.client = cl.name
	r.Header.Del("Authorization")
	// Only a plain path is forwarded: it is appended to the upstream base URL as written.
	if r.URL.Opaque != "" || !strings.HasPrefix(r.URL.RequestURI(), "/") {
		s.refuse(sw, rc, http.StatusBadRequest, "ghgate: the request target must be a path")
		rc.outcome = "bypass"
		rc.bypass = "bad_request"
		return
	}
	// A GraphQL request is judged by its body, so it carries no query string.
	if t.api && route.IsGraphQLPath(r.URL.Path) && (r.URL.RawQuery != "" || r.URL.ForceQuery) {
		s.refuse(sw, rc, http.StatusBadRequest, "ghgate: a GraphQL request takes no query string")
		rc.outcome = "bypass"
		rc.bypass = "bad_request"
		return
	}
	if t.api && createsRepo(cl, r) {
		s.handleCreate(sw, r, cl, t, rc)
		return
	}
	if t.api {
		// GraphQL carries its repository scope in the body, which handleAPI reads and checks before
		// anything goes upstream. Every other API request names a repository in its path.
		gqlReq := r.Method == http.MethodPost && route.IsGraphQLPath(r.URL.Path)
		if !gqlReq && !s.inScope(cl, true, r) {
			s.refuse(sw, rc, http.StatusForbidden, "ghgate: this client token is limited to its allowed repositories, and this request names none of them")
			rc.outcome = "bypass"
			rc.bypass = "scope"
			return
		}
		s.handleAPI(sw, r, cl, t, rc)
		return
	}
	if !s.inScope(cl, false, r) {
		s.refuse(sw, rc, http.StatusForbidden, "ghgate: this client token is limited to its allowed repositories, and this request names none of them")
		rc.outcome = "bypass"
		rc.bypass = "scope"
		return
	}
	s.handleWeb(sw, r, cl, t, rc)
}

func (s *Server) refuse(w http.ResponseWriter, rc *rec, status int, msg string) {
	rc.refused = true
	writeJSON(w, status, map[string]string{"message": msg})
}

type apiReq struct {
	method, base, uri string
	hdr               http.Header
	body              []byte
	owner, resource   string
	cl                *client
	gqlRefs           []string // repositories a GraphQL request names (lowercase owner/repo), for node-id learning
	gql               bool     // a GraphQL request (POST /graphql)
	cacheable         bool
	user              bool // only a user credential can answer it: use write, never the App
	bodyHash          string
}

// refs names the repositories the request is about.
func (in *apiReq) refs() []string {
	if len(in.gqlRefs) > 0 {
		return in.gqlRefs
	}
	u, err := url.ParseRequestURI(in.uri) // decoded, like the path inScope checked
	if err != nil {
		return nil
	}
	return refsOf(true, u.Path)
}

func (in *apiReq) key(kind string) string {
	k := kind + "|" + in.method + "|" + in.base + in.uri + "|" + in.hdr.Get("Accept") + "|" + in.hdr.Get("X-GitHub-Api-Version")
	if in.bodyHash != "" {
		k += "|" + in.bodyHash
	}
	return k
}

type result struct {
	status   int
	header   http.Header
	body     []byte
	rest     io.ReadCloser // leader only: unread remainder when overflow
	overflow bool
	outcome  string
	reason   string // bypass reason when outcome is "bypass"
	calls    int
	ms       int64
	refusal  bool
	err      error
}

func (s *Server) handleAPI(w *statusWriter, r *http.Request, cl *client, t target, rc *rec) {
	gql := r.Method == http.MethodPost && route.IsGraphQLPath(r.URL.Path)
	var body []byte
	if gql {
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 10<<20))
		if err != nil {
			s.refuse(w, rc, http.StatusRequestEntityTooLarge, "ghgate: graphql body too large")
			return
		}
	}
	kind := route.Classify(r.Method, r.URL.Path, body)
	var gqlOwner string
	var gqlRefs []string
	if gql {
		var reason string
		gqlOwner, gqlRefs, reason = s.scopeGraphQL(cl, body)
		if reason != "" {
			s.refuse(w, rc, http.StatusForbidden, reason)
			rc.outcome = "bypass"
			rc.bypass = "scope"
			return
		}
		if cl.scope != nil && cl.scope.limited() {
			// A limited client's GraphQL runs only with an App token narrowed to its repositories.
			// A PAT cannot be narrowed, so accepting the request would rely on parsing alone.
			if kind == route.Write {
				if _, ok := s.scopedW.(creds.ScopedSource); !ok {
					s.refuse(w, rc, http.StatusForbidden, limitedGraphQLMsg)
					rc.outcome = "bypass"
					rc.bypass = "scope"
					return
				}
			} else if _, ok := s.read.(creds.ScopedSource); !ok {
				s.refuse(w, rc, http.StatusForbidden, limitedGraphQLMsg)
				rc.outcome = "bypass"
				rc.bypass = "scope"
				return
			}
			if userOnly(r.URL.Path, body) {
				s.refuse(w, rc, http.StatusForbidden, limitedGraphQLMsg)
				rc.outcome = "bypass"
				rc.bypass = "scope"
				return
			}
		}
	}
	if destructiveRepoCall(r, body) {
		s.refuse(w, rc, http.StatusForbidden, "ghgate: deleting or transferring a repository is never routed for any client or credential. This is a fixed rule of ghgate.")
		rc.outcome = "bypass"
		rc.bypass = "destructive"
		return
	}
	if o, n, ok := repoOfAPI(r.URL.Path); ok {
		rc.repo = url.PathEscape(o) + "/" + url.PathEscape(n)
	}
	resource := s.resourceFor(r.URL.Path, gql)
	owner := s.ownerFor(r.URL.Path)
	if gql && gqlOwner != "" {
		owner = gqlOwner
	}
	// A restricted client is never routed to the user credential here: it cannot be narrowed to the client's limits.
	user := !cl.restricted() && s.userCredential() && userOnly(r.URL.Path, body)
	viaWrite := s.readViaWrite(owner) || user
	if gql && s.sameCred && !cl.canWrite {
		// The write credential does the read too, so a GraphQL document the
		// parser calls a query still runs with it.
		s.refuse(w, rc, http.StatusForbidden, "ghgate: this client token cannot write, and GraphQL runs with the write credential here (no separate read credential)")
		rc.outcome = "bypass"
		rc.bypass = "read_only"
		return
	}
	if viaWrite && !cl.canWrite {
		// No owner and no default_owner: only the write credential could answer, and a read-only
		// client never gets an answer fetched with it (THREAT-MODEL, cross-identity row).
		s.refuse(w, rc, http.StatusForbidden, "ghgate: this request names no owner and no default_owner is set, so only the write credential could answer it, which this client token may not use; set default_owner, or use an owner-scoped path such as /repos/{owner}/{repo}/...")
		rc.outcome = "bypass"
		rc.bypass = "read_only"
		return
	}
	if kind == route.Write {
		s.handleWrite(w, r, cl, t, rc, body, gql, resource, user, owner, gqlRefs)
		return
	}
	in := &apiReq{method: r.Method, base: t.base, uri: r.URL.RequestURI(), hdr: apiHeaders(r.Header), body: body,
		cl: cl, owner: owner, resource: resource, gql: gql, cacheable: r.Method == http.MethodGet, user: user, gqlRefs: gqlRefs}
	if gql {
		sum := sha256.Sum256(body)
		in.bodyHash = hex.EncodeToString(sum[:])
	}
	if in.cacheable && s.fresh > 0 {
		if e := s.cache.Get(in.key(hRead)); e != nil && time.Since(e.Validated) < s.fresh {
			s.learnNodeIDs(r.URL.RequestURI(), gqlRefs, e.Status, e.Header, e.Body)
			s.serve(w, &result{status: e.Status, header: e.Header, body: e.Body}, "fresh", rc)
			return
		}
	}
	ctx := context.WithoutCancel(r.Context())
	// Only clients that may write get the write-credential retry, so they must not share a flight with those that may not.
	retry := cl.canWrite && !s.sameCred && !viaWrite
	first := hRead
	if viaWrite {
		first = hWrite
	}
	fk := in.key(first) + "|retry=" + strconv.FormatBool(retry)
	if retry && cl.scope != nil {
		fk += "|client=" + cl.name
	}
	v, shared := s.flights.Do(fk, func() any { return s.fetchRead(ctx, in, retry, first) })
	res := v.(*result)
	if shared && res.overflow && res.err == nil {
		// Too big to share: fetch privately.
		res = s.fetchRead(ctx, in, retry, first)
		shared = false
	}
	if res.err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"message": "ghgate: upstream request failed"})
		rc.outcome = "bypass"
		rc.bypass = "upstream_error"
		return
	}
	outcome := res.outcome
	if shared {
		outcome = "coalesced"
	} else {
		rc.calls += res.calls
		rc.upMS = res.ms
	}
	rc.refused = res.refusal
	if res.err == nil && !res.overflow && res.status/100 == 2 {
		s.learnNodeIDs(r.URL.RequestURI(), gqlRefs, res.status, res.header, res.body)
	}
	s.serve(w, res, outcome, rc)
}

// fetchRead serves a read with the read credential, retrying once with the write credential on 404/403.
func (s *Server) fetchRead(ctx context.Context, in *apiReq, retry bool, first string) *result {
	res := s.upstream(ctx, in, first, s.cfg.Floor)
	if retry && res.err == nil && !res.refusal && (res.status == http.StatusNotFound || res.status == http.StatusForbidden) && !rateLimited(res) {
		// The retry still draws on the shared bucket, so it keeps the read floor.
		// A client with app_write would get the same App again; the retry exists to reach what the App cannot, so it uses write.
		retryIn := in
		if in.cl.appWrite && !in.cl.restricted() && s.userCredential() {
			c := *in
			c.user = true
			retryIn = &c
		}
		res2 := s.upstream(ctx, retryIn, hWrite, s.cfg.Floor)
		if res2.err == nil && !res2.refusal {
			if res.rest != nil {
				res.rest.Close()
			}
			res2.calls += res.calls
			res2.ms += res.ms
			return res2
		}
		// The retry was refused or failed: the client gets the original answer.
		res.calls += res2.calls
		if res2.rest != nil {
			res2.rest.Close()
		}
	}
	return res
}

// upstream performs one credential's attempt: conditional request, floor check, caching.
func (s *Server) upstream(ctx context.Context, in *apiReq, kind string, floorN int) *result {
	var tok, label string
	var err error
	if kind == hRead {
		tok, label, err = s.readToken(ctx, in)
	} else if in.user {
		tok, label, err = s.write.Token(ctx, in.owner)
	} else {
		tok, label, err = s.writeToken(ctx, in.cl, in.owner, in.refs())
	}
	if errors.Is(err, creds.ErrNoInstallation) && kind == hRead {
		return &result{status: http.StatusNotFound, header: http.Header{"Content-Type": {"application/json"}},
			body: []byte(`{"message":"Not Found"}`), outcome: "bypass", reason: "no_installation"}
	}
	if err != nil {
		return &result{err: err}
	}
	if st, ok := s.floor.Check(label, in.resource, floorN, time.Now()); !ok {
		if in.cacheable {
			if e := s.cache.Get(in.key(kind)); e != nil {
				return staleResult(e, "rate limit floor")
			}
		}
		wait := max(st.Reset-time.Now().Unix(), 1)
		s.budget.Exhausted(label, in.resource, st.Reset)
		msg := fmt.Sprintf("ghgate: the %s rate limit has %d calls left (floor %d) and resets at %s (in %ds). Do not sleep or poll for it; batch reads into one GraphQL query.%s",
			in.resource, st.Remaining, floorN, time.Unix(st.Reset, 0).UTC().Format(time.RFC3339), wait, waitHint)
		b, _ := jsonBytes(map[string]any{"message": msg, "resource": in.resource, "remaining": st.Remaining, "reset": st.Reset, "retry_after": wait})
		return &result{status: http.StatusTooManyRequests, refusal: true, outcome: "bypass", reason: "read_floor", body: b,
			header: http.Header{"Content-Type": {"application/json"}, "Retry-After": {strconv.FormatInt(wait, 10)}}}
	}
	key := in.key(kind)
	var ent *cache.Entry
	gen := s.cache.Gen()
	hdr := in.hdr.Clone()
	if in.cacheable {
		if ent = s.cache.Get(key); ent != nil {
			if ent.ETag != "" {
				hdr.Set("If-None-Match", ent.ETag)
			}
			if ent.LastMod != "" {
				hdr.Set("If-Modified-Since", ent.LastMod)
			}
		}
	}
	var br io.Reader
	if len(in.body) > 0 {
		br = bytes.NewReader(in.body)
	}
	req, err := http.NewRequestWithContext(ctx, in.method, in.base+in.uri, br)
	if err != nil {
		return &result{err: err}
	}
	req.Header = hdr
	req.Header.Set("Authorization", "Bearer "+tok)
	setUA(req.Header)
	t0 := time.Now()
	resp, err := s.hc.Do(req)
	if err != nil {
		if ent != nil {
			return staleResult(ent, "upstream unreachable")
		}
		return &result{err: errors.New("upstream request failed"), calls: 1}
	}
	s.floor.Observe(label, resp.Header)
	s.learnResource(in.uri, resp.Header)
	res := &result{status: resp.StatusCode, header: stripHop(resp.Header), calls: 1, outcome: "bypass"}
	if in.cacheable {
		res.outcome = "miss"
	} else if in.gql {
		res.reason = "graphql_query"
	} else {
		res.reason = "non_get"
	}
	defer func() { res.ms = time.Since(t0).Milliseconds() }()

	if resp.StatusCode == http.StatusNotModified && ent != nil {
		resp.Body.Close()
		h := ent.Header.Clone()
		for k, v := range res.header {
			if strings.HasPrefix(k, "X-Ratelimit-") {
				h[k] = v
			}
		}
		if et := resp.Header.Get("ETag"); et != "" {
			h.Set("ETag", et)
		}
		ne := *ent
		ne.Header, ne.Validated, ne.ETag = h, time.Now(), h.Get("ETag")
		s.cache.Put(key, &ne, gen)
		res.status, res.header, res.body, res.outcome = http.StatusOK, h, ent.Body, "revalidated"
		return res
	}
	if in.cacheable && ent != nil && upstreamDown(resp) {
		// GitHub is failing or rate limiting, not answering about the resource: the last copy beats an error. Reads only.
		resp.Body.Close()
		r := staleResult(ent, "upstream "+strconv.Itoa(resp.StatusCode))
		r.calls = 1
		return r
	}
	if resp.StatusCode >= 400 && in.cacheable && ent != nil {
		// The resource is gone or hidden: drop the entry.
		s.cache.Delete(key)
	}
	limit := s.maxEntry
	s.bufSem <- struct{}{}
	if n := s.bufNow.Add(1); n > s.bufPeak.Load() {
		s.bufPeak.Store(n)
	}
	prefix, rerr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	s.bufNow.Add(-1)
	<-s.bufSem
	if rerr != nil {
		resp.Body.Close()
		return &result{err: errors.New("upstream read failed"), calls: 1}
	}
	if int64(len(prefix)) > limit {
		res.body, res.rest, res.overflow = prefix, resp.Body, true
		return res
	}
	resp.Body.Close()
	res.body = prefix
	if in.cacheable && resp.StatusCode == http.StatusOK && !strings.Contains(strings.ToLower(resp.Header.Get("Cache-Control")), "no-store") &&
		(resp.Header.Get("ETag") != "" || resp.Header.Get("Last-Modified") != "") {
		h := res.header.Clone()
		h.Set("Content-Length", strconv.Itoa(len(prefix)))
		res.header = h
		s.cache.Put(key, &cache.Entry{Status: 200, Header: h, Body: prefix, ETag: h.Get("ETag"), LastMod: h.Get("Last-Modified"),
			Validated: time.Now(), Repo: repoPrefix(in.uri)}, gen)
	}
	return res
}

// upstreamDown reports a response that says GitHub could not answer (5xx, 429, or a 403 that is rate limiting), not one about the resource.
func upstreamDown(resp *http.Response) bool {
	switch {
	case resp.StatusCode >= 500, resp.StatusCode == http.StatusTooManyRequests:
		return true
	case resp.StatusCode == http.StatusForbidden:
		return resp.Header.Get("Retry-After") != "" || resp.Header.Get("X-RateLimit-Remaining") == "0"
	}
	return false
}

// staleResult serves a cached read copy marked stale with its age since the last validation. It is never built for a write.
func staleResult(e *cache.Entry, why string) *result {
	h := e.Header.Clone()
	age := int64(time.Since(e.Validated).Seconds())
	h.Set("X-Ghgate-Stale", "true")
	h.Set("X-Ghgate-Stale-Age", strconv.FormatInt(age, 10))
	h.Set("X-Ghgate-Stale-Reason", why)
	h.Set("Warning", `110 ghgate "Response is Stale"`)
	return &result{status: e.Status, header: h, body: e.Body, outcome: "stale"}
}

// rateLimited reports a 403 that is GitHub's rate limiting, which a second credential must not be spent on.
func rateLimited(res *result) bool {
	return res.header.Get("Retry-After") != "" || res.header.Get("X-RateLimit-Remaining") == "0"
}

func routeKey(path string, gql bool) string {
	if gql {
		return "graphql"
	}
	return strings.SplitN(strings.TrimPrefix(path, "/"), "/", 2)[0]
}

// resourceFor is the rate-limit resource a path drew on last time, as the upstream reported it.
func (s *Server) resourceFor(path string, gql bool) string {
	if v, ok := s.resByPath.Load(routeKey(path, gql)); ok {
		return v.(string)
	}
	if gql {
		return "graphql"
	}
	return "core"
}

func (s *Server) learnResource(uri string, h http.Header) {
	if res := h.Get("X-RateLimit-Resource"); res != "" {
		path := uri
		if i := strings.IndexByte(path, '?'); i >= 0 {
			path = path[:i]
		}
		s.resByPath.Store(routeKey(path, route.IsGraphQLPath(path)), res)
	}
}

var numberedRepo = regexp.MustCompile(`(<[^>?]*?)/repositories/\d+([/?>])`)

// namedLinks returns Link values whose page links name repo ("owner/name") as the request did. GitHub links the
// next page by the repository's number, which names no repository a limited client is allowed (scope.go), so
// every list longer than one page was refused. The result is a copy: res.header is shared with the cache.
func namedLinks(links []string, repo string) []string {
	if repo == "" {
		return links
	}
	out := make([]string, len(links))
	for i, l := range links {
		out[i] = numberedRepo.ReplaceAllString(l, "${1}/repos/"+strings.ReplaceAll(repo, "$", "$$")+"${2}")
	}
	return out
}

func (s *Server) serve(w http.ResponseWriter, res *result, outcome string, rc *rec) {
	h := w.Header()
	for k, v := range res.header {
		if k == "Link" {
			v = namedLinks(v, rc.repo)
		}
		h[k] = v
	}
	h.Set("X-Ghgate-Cache", outcome)
	if !res.overflow {
		h.Set("Content-Length", strconv.Itoa(len(res.body)))
	}
	rc.outcome = outcome
	if outcome == "bypass" && res.reason != "" && rc.bypass == "" {
		rc.bypass = res.reason
	}
	w.WriteHeader(res.status)
	w.Write(res.body)
	if res.overflow && res.rest != nil {
		io.Copy(w, res.rest)
		res.rest.Close()
		res.rest = nil
	}
}

// waitHint tells an agent what to do instead of sleeping until the bucket resets.
const waitHint = " If you are a wheelhouse session: run `wh s wait-on $WHEELHOUSE_SESSION --on gh:budget` and end your turn (it wakes you at the reset); do not sleep or poll."

func (s *Server) handleWrite(w *statusWriter, r *http.Request, cl *client, t target, rc *rec, body []byte, gql bool, resource string, user bool, owner string, gqlRefs []string) {
	if !cl.canWrite {
		s.refuse(w, rc, http.StatusForbidden, "ghgate: this client token cannot write")
		rc.outcome = "bypass"
		rc.bypass = "read_only"
		return
	}
	ctx := r.Context()
	var tok, label string
	var err error
	if user {
		tok, label, err = s.write.Token(ctx, owner)
	} else {
		refs := gqlRefs
		if !gql {
			refs = refsOf(true, r.URL.Path)
		}
		tok, label, err = s.writeToken(ctx, cl, owner, refs)
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"message": "ghgate: write credential unavailable"})
		return
	}
	if st, ok := s.floor.Check(label, resource, s.cfg.WriteFloor, time.Now()); !ok {
		wait := max(st.Reset-time.Now().Unix(), 1)
		s.budget.Exhausted(label, resource, st.Reset)
		w.Header().Set("Retry-After", strconv.FormatInt(wait, 10))
		s.refuse(w, rc, http.StatusTooManyRequests, fmt.Sprintf("ghgate: the %s rate limit has %d calls left (write floor %d); it resets in %ds.%s", resource, st.Remaining, s.cfg.WriteFloor, wait, waitHint))
		rc.outcome = "bypass"
		rc.bypass = "write_floor"
		return
	}
	rc.bypass = "write"
	var br io.Reader = r.Body
	if gql {
		br = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, t.base+r.URL.RequestURI(), br)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"message": "ghgate: bad request"})
		return
	}
	req.Header = apiHeaders(r.Header)
	req.Header.Set("Authorization", "Bearer "+tok)
	setUA(req.Header)
	if gql {
		req.ContentLength = int64(len(body))
	} else if r.ContentLength == 0 {
		req.Body = http.NoBody
	} else {
		req.ContentLength = r.ContentLength
	}
	t0 := time.Now()
	resp, err := s.hc.Do(req)
	rc.calls++
	rc.upMS = time.Since(t0).Milliseconds()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"message": "ghgate: upstream request failed"})
		return
	}
	defer resp.Body.Close()
	s.floor.Observe(label, resp.Header)
	s.learnResource(r.URL.RequestURI(), resp.Header)
	if p := repoPrefix(r.URL.RequestURI()); p != "" && !gql {
		s.cache.InvalidateRepo(p)
	} else {
		s.cache.InvalidateAll()
	}
	if gql {
		limit := s.maxEntry
		prefix, rerr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if rerr != nil {
			resp.Body.Close()
			writeJSON(w, http.StatusBadGateway, map[string]string{"message": "ghgate: upstream read failed"})
			return
		}
		full := int64(len(prefix)) <= limit
		if full {
			resp.Body.Close()
			s.learnNodeIDs(r.URL.RequestURI(), gqlRefs, resp.StatusCode, resp.Header, prefix)
		}
		h := w.Header()
		for k, v := range stripHop(resp.Header) {
			h[k] = v
		}
		h.Set("X-Ghgate-Cache", "bypass")
		rc.outcome = "bypass"
		w.WriteHeader(resp.StatusCode)
		if len(prefix) > 0 {
			w.Write(prefix)
		}
		if !full {
			io.Copy(w, resp.Body)
			resp.Body.Close()
		}
		return
	}
	s.pipe(w, resp, rc, false)
}

var gitReadPath = regexp.MustCompile(`^/[^/]+/[^/]+(\.git)?/(info/refs|git-upload-pack)$`)

// gitReadOnly allow-lists the requests that can only read. The raw path is
// matched, and anything percent-encoded or carrying ';' is not read-only.
func gitReadOnly(r *http.Request) bool {
	raw := r.URL.EscapedPath()
	if strings.ContainsAny(raw, "%;") || strings.ContainsRune(r.URL.RawQuery, ';') || !gitReadPath.MatchString(raw) {
		return false
	}
	if strings.HasSuffix(raw, "/info/refs") {
		return r.Method == http.MethodGet && r.URL.RawQuery == "service=git-upload-pack"
	}
	return r.Method == http.MethodPost && r.URL.RawQuery == ""
}

func (s *Server) handleWeb(w *statusWriter, r *http.Request, cl *client, t target, rc *rec) {
	p := r.URL.Path
	if !cl.canWrite && !gitReadOnly(r) {
		s.refuse(w, rc, http.StatusForbidden, "ghgate: this client token cannot write")
		rc.outcome = "bypass"
		rc.bypass = "read_only"
		return
	}
	rc.bypass = "web"
	seg := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)[0]
	tok, _, err := s.writeToken(r.Context(), cl, seg, refsOf(false, p))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"message": "ghgate: write credential unavailable"})
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, t.base+r.URL.RequestURI(), r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"message": "ghgate: bad request"})
		return
	}
	req.Header = stripHop(r.Header)
	req.Header.Del("Authorization")
	stripOverrides(req.Header)
	req.SetBasicAuth("x-access-token", tok)
	setUA(req.Header)
	if r.ContentLength == 0 {
		req.Body = http.NoBody
	} else {
		req.ContentLength = r.ContentLength
	}
	t0 := time.Now()
	resp, err := s.hc.Do(req)
	rc.calls++
	rc.upMS = time.Since(t0).Milliseconds()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"message": "ghgate: upstream request failed"})
		return
	}
	defer resp.Body.Close()
	if r.Method == http.MethodPost && strings.HasSuffix(p, "/git-receive-pack") && resp.StatusCode < 400 {
		parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
		if len(parts) >= 3 {
			s.cache.InvalidateRepo("/repos/" + parts[0] + "/" + strings.TrimSuffix(parts[1], ".git"))
		}
	}
	s.pipe(w, resp, rc, true)
}

// pipe streams an upstream response to the client.
func (s *Server) pipe(w *statusWriter, resp *http.Response, rc *rec, flush bool) {
	h := w.Header()
	for k, v := range stripHop(resp.Header) {
		h[k] = v
	}
	h.Set("X-Ghgate-Cache", "bypass")
	rc.outcome = "bypass"
	w.WriteHeader(resp.StatusCode)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flush {
				w.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

var hop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func stripHop(in http.Header) http.Header {
	h := in.Clone()
	for _, c := range in.Values("Connection") {
		for _, f := range strings.Split(c, ",") {
			h.Del(strings.TrimSpace(f))
		}
	}
	for _, k := range hop {
		h.Del(k)
	}
	return h
}

// apiHeaders are the client headers worth forwarding to the API.
func apiHeaders(in http.Header) http.Header {
	h := stripHop(in)
	for _, k := range []string{"Authorization", "Accept-Encoding", "If-None-Match", "If-Modified-Since", "Content-Length", "Cookie"} {
		h.Del(k)
	}
	stripOverrides(h)
	return h
}

// stripOverrides removes headers that make some servers run a different method than the one we classified.
func stripOverrides(h http.Header) {
	for _, k := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		h.Del(k)
	}
}

func setUA(h http.Header) {
	if h.Get("User-Agent") == "" {
		h.Set("User-Agent", "ghgate")
	}
}

// ownerFor is the owner a request is about; requests with none use default_owner.
func (s *Server) ownerFor(path string) string {
	if o := ownerOf(path); o != "" {
		return o
	}
	return s.cfg.DefaultOwner
}

// userCredential reports whether the write credential is separate from the App that serves the rest, so a
// user-only request has something to go to. Without it the request goes the normal way and GitHub answers 403.
func (s *Server) userCredential() bool {
	return s.cfg.Read.App != nil && credID(s.cfg.Write) != credID(s.cfg.Read)
}

// readViaWrite: with an App read credential, a request that names no owner has no installation to use,
// so it is read with the write credential, for clients with can_write only.
func (s *Server) readViaWrite(owner string) bool {
	return owner == "" && !s.sameCred && s.cfg.Read.App != nil
}

func ownerOf(path string) string {
	seg := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(seg) >= 2 && (seg[0] == "repos" || seg[0] == "orgs" || seg[0] == "users") {
		return seg[1]
	}
	return ""
}

// repoPrefix returns "/repos/owner/repo" (lowercase) for a request URI, or "".
func repoPrefix(uri string) string {
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		uri = uri[:i]
	}
	if u, err := url.PathUnescape(uri); err == nil {
		uri = u
	}
	seg := strings.Split(strings.TrimPrefix(uri, "/"), "/")
	if len(seg) >= 3 && seg[0] == "repos" && seg[1] != "" && seg[2] != "" {
		return strings.ToLower("/repos/" + seg[1] + "/" + seg[2])
	}
	return ""
}

// namesRepoRemoval looks for the two mutations in every string of a GraphQL body as JSON decodes it, so that an escaped letter
// (\u0064eleteRepository) or a second "query" key hides nothing. A body that does not decode is searched as it is, and one that also holds an escaped letter counts as one.
func namesRepoRemoval(body []byte) bool {
	names := func(v string) bool {
		v = strings.ToLower(v)
		return strings.Contains(v, "deleterepository") || strings.Contains(v, "transferrepository")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			return names(string(body)) || bytes.Contains(body, []byte(`\u`))
		}
		if v, ok := tok.(string); ok && names(v) {
			return true
		}
	}
}

// destructiveRepoCall reports a repository delete or transfer: DELETE /repos/{o}/{r}, POST /repos/{o}/{r}/transfer
// and the GraphQL deleteRepository / transferRepository mutations. It is
// refused for every client and credential: the App permission `administration` bundles these with runner and
// settings access, so GitHub cannot exclude them (docs/decisions/2026-12-07-kiwi-one-github-app.md in homelab).
func destructiveRepoCall(r *http.Request, gqlBody []byte) bool {
	if len(gqlBody) > 0 && namesRepoRemoval(gqlBody) {
		return true
	}
	method := strings.ToUpper(r.Method) // override headers are stripped before upstream, so they cannot change it
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if strings.EqualFold(parts[0], "repositories") && len(parts) > 1 { // the same calls by numeric id
		parts = append([]string{"repos", ""}, parts[1:]...)
	}
	if len(parts) < 3 || !strings.EqualFold(parts[0], "repos") {
		return false
	}
	if len(parts) == 3 && method == http.MethodDelete {
		return true
	}
	return len(parts) == 4 && strings.EqualFold(parts[3], "transfer") && method != http.MethodGet && method != http.MethodHead
}
