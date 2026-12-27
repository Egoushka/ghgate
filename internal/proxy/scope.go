package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Egoushka/ghgate/internal/config"
	"github.com/Egoushka/ghgate/internal/creds"
)

// scope is a client's repository allowlist and permission ceiling (config Client.Repos and Client.Perms).
type scope struct {
	mu      sync.RWMutex    // guards repos and created, which create_private extends while serving
	repos   map[string]bool // "owner/name"
	owners  map[string]bool // "owner/*"
	created map[string]bool // the part of repos that create_private added
	perms   map[string]string
}

func newScope(c config.Client) *scope {
	if len(c.Repos) == 0 && len(c.Perms) == 0 {
		return nil
	}
	sc := &scope{repos: map[string]bool{}, created: map[string]bool{}, owners: map[string]bool{}, perms: c.Perms}
	for _, r := range c.Repos {
		if o, n, _ := strings.Cut(r, "/"); n == "*" {
			sc.owners[o] = true
		} else {
			sc.repos[r] = true
		}
	}
	return sc
}

// limited reports whether the client has a repository allowlist.
func (sc *scope) limited() bool {
	if sc == nil {
		return false
	}
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return len(sc.repos)+len(sc.owners) > 0
}

// add allows one more, created, repository ("owner/name", lowercase).
func (sc *scope) add(full string) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if !sc.repos[full] {
		sc.repos[full], sc.created[full] = true, true
	}
}

// list returns the configured repositories, "owner/*" for a whole owner, sorted. A created one must be asked for by name.
func (sc *scope) list() []string {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	var out []string
	for r := range sc.repos {
		if !sc.created[r] {
			out = append(out, r)
		}
	}
	for o := range sc.owners {
		out = append(out, o+"/*")
	}
	sort.Strings(out)
	return out
}

func (sc *scope) allows(owner, repo string) bool {
	owner, repo = strings.ToLower(owner), strings.ToLower(repo)
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.owners[owner] || sc.repos[owner+"/"+repo]
}

// names returns the repository names to narrow an owner's token to: none when the owner is allowed whole.
// GitHub refuses a whole token when one named repository is gone, so created repositories never share one with the
// configured ones: a request about a created repository (refs, "owner/name") gets a token for its refs alone.
func (sc *scope) names(owner string, refs []string) []string {
	owner = strings.ToLower(owner)
	if sc == nil {
		return nil
	}
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	if sc.owners[owner] {
		return nil
	}
	var own, out []string
	created := false
	for _, r := range refs {
		r = strings.ToLower(r)
		if o, n, _ := strings.Cut(r, "/"); o == owner && sc.repos[r] {
			own = append(own, n)
			created = created || sc.created[r]
		}
	}
	if created {
		sort.Strings(own)
		return own
	}
	for r := range sc.repos {
		if o, n, _ := strings.Cut(r, "/"); o == owner && !sc.created[r] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// refsOf names the repository of a REST or github.com request as names wants it.
func refsOf(api bool, path string) []string {
	f := repoOfWeb
	if api {
		f = repoOfAPI
	}
	if o, n, ok := f(path); ok {
		return []string{o + "/" + n}
	}
	return nil
}

// repoOfAPI names the repository an API path is about. ok is false for paths that name none
// (GraphQL, /user, /orgs/...), which a limited client may not use; /rate_limit is the one exception.
func repoOfAPI(path string) (owner, repo string, ok bool) {
	seg := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for _, s := range seg {
		if s == ".." || s == "." {
			return "", "", false
		}
	}
	if len(seg) >= 3 && seg[0] == "repos" && seg[1] != "" && seg[2] != "" {
		return seg[1], seg[2], true
	}
	return "", "", false
}

// repoOfWeb names the repository of a github.com path: /owner/name[.git]/...
func repoOfWeb(path string) (owner, repo string, ok bool) {
	seg := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for _, s := range seg {
		if s == ".." || s == "." {
			return "", "", false
		}
	}
	if len(seg) >= 2 && seg[0] != "" && seg[1] != "" {
		return seg[0], strings.TrimSuffix(seg[1], ".git"), true
	}
	return "", "", false
}

// inScope reports whether a limited client may send r. An unlimited client always may.
func (s *Server) inScope(cl *client, api bool, r *http.Request) bool {
	if !cl.scope.limited() {
		return true
	}
	if api && r.URL.Path == "/rate_limit" {
		return true
	}
	f := repoOfWeb
	if api {
		f = repoOfAPI
	}
	o, n, ok := f(r.URL.Path)
	return ok && cl.scope.allows(o, n)
}

// restricted reports a client whose writes are limited: none at all, or only the permissions in perms.
func (c *client) restricted() bool {
	return !c.canWrite || c.scope != nil && len(c.scope.perms) > 0
}

// readOnlyToken is the read credential's token for a restricted client: every permission at read, narrowed to the
// client's repositories, so GitHub enforces "read" whatever ghgate made of the request. A PAT cannot be narrowed.
func (s *Server) readOnlyToken(ctx context.Context, cl *client, owner string, refs []string) (tok, label string, err error) {
	ro, ok := s.read.(creds.ReadOnlySource)
	if !ok {
		return s.read.Token(ctx, owner)
	}
	var names []string
	if cl.scope.limited() && owner != "" {
		names = cl.scope.names(owner, refs)
	}
	tok, label, _, err = ro.TokenReadOnly(ctx, owner, names)
	return
}

// readToken uses the read credential. A restricted client gets a read-only token. A limited client's read is
// narrowed to that client's repositories when the credential is an App, so even a GraphQL body cannot reach
// another repo.
func (s *Server) readToken(ctx context.Context, in *apiReq) (tok, label string, err error) {
	if in != nil && in.cl != nil && in.cl.restricted() {
		return s.readOnlyToken(ctx, in.cl, in.owner, in.refs())
	}
	if in != nil && in.cl != nil && in.cl.scope.limited() && in.owner != "" {
		if ss, ok := s.read.(creds.ScopedSource); ok {
			tok, label, _, err = ss.TokenScoped(ctx, in.owner, in.cl.scope.names(in.owner, in.refs()), nil)
			return
		}
	}
	return s.read.Token(ctx, in.owner)
}

// writeToken is the write credential's token for cl: narrowed to the client's repositories and permissions when
// the credential is an App, the plain token otherwise. A client with app_write and no scope gets the scoped_write
// App's plain installation token.
func (s *Server) writeToken(ctx context.Context, cl *client, owner string, refs []string) (tok, label string, err error) {
	// git fetch comes through here too: where the read credential can be narrowed, a client that cannot write
	// gets the read-only token for it.
	if _, ok := s.read.(creds.ReadOnlySource); ok && cl != nil && !cl.canWrite {
		return s.readOnlyToken(ctx, cl, owner, refs)
	}
	if cl != nil && cl.scope != nil {
		if ss, ok := s.scopedW.(creds.ScopedSource); ok {
			tok, label, _, err = ss.TokenScoped(ctx, owner, cl.scope.names(owner, refs), cl.scope.perms)
			return
		}
		return s.scopedW.Token(ctx, owner)
	}
	if cl != nil && cl.appWrite {
		return s.scopedW.Token(ctx, owner)
	}
	return s.write.Token(ctx, owner)
}

// userKeyword finds a GraphQL viewer selection ("viewer {", "me: viewer{"), not fields such as viewerCanUpdate.
var userKeyword = regexp.MustCompile(`(^|[^A-Za-z0-9_])viewer\s*[{(]`)

// userOnly reports whether a request can only be answered for a user: an installation token gets 403 on
// /user, /user/..., /notifications and on GraphQL viewer (ghgate#2). gql is the request body of POST /graphql.
func userOnly(path string, gqlBody []byte) bool {
	switch {
	case path == "/user" || path == "/notifications" || strings.HasPrefix(path, "/user/") || strings.HasPrefix(path, "/notifications/"):
		return true
	case len(gqlBody) > 0:
		var q struct {
			Query string `json:"query"`
		}
		return json.Unmarshal(gqlBody, &q) == nil && userKeyword.MatchString(q.Query)
	}
	return false
}

type vendReq struct {
	Repos       []string          `json:"repos"`
	Permissions map[string]string `json:"permissions"`
}

var permRank = map[string]int{"read": 1, "write": 2, "admin": 3}

// handleVend answers POST /v1/token: a short-lived installation token for a consumer that cannot use the proxy
// (a git pull job, a CI step). The request may ask for less than the client's scope, never more.
func (s *Server) handleVend(w http.ResponseWriter, r *http.Request) {
	rc := &rec{client: "-", outcome: "bypass", bypass: "vend"}
	sw := &statusWriter{ResponseWriter: w}
	defer func() {
		s.stats.record(rc.client, rc.outcome, rc.calls, rc.refused, sw.bytes, rc.bypass)
		s.log.Info("request", "client", rc.client, "method", r.Method, "host", "ghgate", "path", r.URL.Path, "status", sw.status, "cache", rc.outcome)
	}()
	cl, ok := s.authenticate(r)
	if !ok {
		rc.refused = true
		writeJSON(sw, http.StatusUnauthorized, map[string]string{"message": "ghgate: missing or unknown client token"})
		return
	}
	rc.client = cl.name
	if r.Method != http.MethodPost {
		s.refuse(sw, rc, http.StatusMethodNotAllowed, "ghgate: POST /v1/token")
		return
	}
	ss, isApp := s.scopedW.(creds.ScopedSource)
	if !cl.canWrite || !cl.scope.limited() || !isApp {
		s.refuse(sw, rc, http.StatusForbidden, "ghgate: token vending needs a client with can_write and a repos allowlist, and an App write credential")
		return
	}
	var req vendReq
	if err := json.NewDecoder(http.MaxBytesReader(sw, r.Body, 1<<16)).Decode(&req); err != nil && r.ContentLength != 0 {
		s.refuse(sw, rc, http.StatusBadRequest, "ghgate: body must be JSON {\"repos\":[\"owner/name\"],\"permissions\":{\"contents\":\"read\"}}")
		return
	}
	if len(req.Repos) == 0 {
		req.Repos = cl.scope.list()
	}
	owner, names := "", []string{}
	for _, full := range req.Repos {
		o, n, _ := strings.Cut(strings.ToLower(strings.TrimSpace(full)), "/")
		if o == "" || n == "" || (owner != "" && o != owner) {
			s.refuse(sw, rc, http.StatusBadRequest, "ghgate: repos must be owner/name, all of one owner")
			return
		}
		if n == "*" && !cl.scope.owners[o] || n != "*" && !cl.scope.allows(o, n) {
			s.refuse(sw, rc, http.StatusForbidden, "ghgate: "+full+" is outside this client's repos")
			return
		}
		owner = o
		if n == "*" {
			names = nil
			continue
		}
		if names != nil {
			names = append(names, n)
		}
	}
	perms := cl.scope.perms
	if len(req.Permissions) > 0 {
		if len(cl.scope.perms) == 0 {
			s.refuse(sw, rc, http.StatusForbidden, "ghgate: this client has no perms ceiling to narrow")
			return
		}
		perms = map[string]string{}
		for k, v := range req.Permissions {
			if permRank[v] == 0 || permRank[v] > permRank[cl.scope.perms[k]] {
				s.refuse(sw, rc, http.StatusForbidden, "ghgate: permission "+k+":"+v+" is above this client's perms")
				return
			}
			perms[k] = v
		}
	}
	tok, _, exp, err := ss.TokenScoped(r.Context(), owner, names, perms)
	if err != nil {
		writeJSON(sw, http.StatusBadGateway, map[string]string{"message": "ghgate: write credential unavailable"})
		return
	}
	rc.calls = 1
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(sw, http.StatusOK, map[string]any{"token": tok, "expires_at": exp.UTC().Format(time.RFC3339), "owner": owner, "repositories": names, "permissions": perms})
}
