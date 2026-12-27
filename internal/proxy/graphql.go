package proxy

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/Egoushka/ghgate/internal/route"
)

// nodeTable remembers which repository a GitHub GraphQL node id belongs to. A mutation such as
// mergePullRequest or updatePullRequest names only an opaque id; gh fetched that id in a repository
// query (or a REST response) just before, so the response teaches the table. It only picks the owner
// whose installation token is used; the token itself is narrowed to the allowed repositories.
type nodeTable struct {
	mu sync.RWMutex
	m  map[string]string // node id -> "owner/repo" (lowercase)
}

const maxNodeIDs = 8192

func newNodeTable() *nodeTable { return &nodeTable{m: map[string]string{}} }

func (t *nodeTable) get(id string) (string, bool) {
	t.mu.RLock()
	r, ok := t.m[id]
	t.mu.RUnlock()
	return r, ok
}

func (t *nodeTable) put(id, repo string) {
	if id == "" || len(id) > 512 || repo == "" {
		return
	}
	t.mu.Lock()
	if len(t.m) >= maxNodeIDs {
		t.m = map[string]string{}
	}
	t.m[id] = repo
	t.mu.Unlock()
}

// gqlTokens is GraphQL lexing sufficient to find repository(owner:..., name:...) fields and string
// literals. It skips comments, handles quoted and block strings, and never executes anything.
type gqlTok struct {
	kind byte // 'n' name, 's' string, 'p' punctuation/other
	val  string
}

func lexGraphQL(doc string) ([]gqlTok, bool) {
	var out []gqlTok
	for i := 0; i < len(doc); {
		c := doc[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case c == '#':
			// GitHub ends a comment at \n only, so a lone \r would hide from this reader what GitHub runs: refuse it.
			for i < len(doc) && doc[i] != '\n' {
				if doc[i] == '\r' && (i+1 == len(doc) || doc[i+1] != '\n') {
					return nil, false
				}
				i++
			}
		case strings.HasPrefix(doc[i:], `"""`):
			j := route.BlockStringEnd(doc, i+3)
			if j < 0 {
				return nil, false
			}
			out = append(out, gqlTok{'s', doc[i+3 : j]})
			i = j + 3
		case c == '"':
			j := i + 1
			for j < len(doc) && doc[j] != '"' {
				if doc[j] == '\\' {
					j++
				}
				if j >= len(doc) || doc[j] == '\n' || doc[j] == '\r' {
					return nil, false
				}
				j++
			}
			if j >= len(doc) {
				return nil, false
			}
			var s string
			if err := json.Unmarshal([]byte(doc[i:j+1]), &s); err != nil {
				return nil, false
			}
			out = append(out, gqlTok{'s', s})
			i = j + 1
		case isNameStart(c):
			j := i + 1
			for j < len(doc) && isNameChar(doc[j]) {
				j++
			}
			out = append(out, gqlTok{'n', doc[i:j]})
			i = j
		case c >= '0' && c <= '9' || c == '-' && i+1 < len(doc) && doc[i+1] >= '0' && doc[i+1] <= '9':
			j := i + 1
			for j < len(doc) && (isNameChar(doc[j]) || doc[j] == '.') {
				j++
			}
			out = append(out, gqlTok{'p', doc[i:j]})
			i = j
		case c < 0x80:
			out = append(out, gqlTok{'p', string(c)})
			i++
		default:
			i++
		}
	}
	return out, true
}

func isNameStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isNameChar(c byte) bool {
	return isNameStart(c) || c >= '0' && c <= '9'
}

// gqlRequest is what a GraphQL request body names: explicit repository(owner,name) references and
// candidate node ids from its string literals/variables.
type gqlRequest struct {
	ok         bool
	unresolved bool // a repository(...) field whose owner/name could not be resolved to strings
	schemaOnly bool // one query that asks about GitHub's schema and nothing else
	refs       map[string]bool
	ids        []string
}

func parseGraphQLRequest(body []byte) gqlRequest {
	out := gqlRequest{refs: map[string]bool{}}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		return out
	}
	var vars map[string]any
	if raw, ok := root["variables"]; ok && len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &vars); err != nil {
			return out
		}
	}
	var doc string
	if raw, ok := root["query"]; ok {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return out
		}
	}
	toks, ok := lexGraphQL(doc)
	if !ok {
		return out
	}
	out.ok = true
	out.schemaOnly = isSchemaOnly(toks)
	for _, t := range toks {
		if t.kind == 's' {
			out.ids = append(out.ids, t.val)
		}
	}
	for _, v := range vars {
		collectJSONStrings(v, &out.ids)
	}
	for i := 0; i < len(toks); i++ {
		if toks[i].kind != 'n' || toks[i].val != "repository" || i+1 >= len(toks) || toks[i+1].kind != 'p' || toks[i+1].val != "(" {
			continue
		}
		end := matchDelim(toks, i+1, '(', ')')
		if end < 0 {
			out.unresolved = true
			break
		}
		owner, name, ok := repositoryArgs(toks[i+2:end], vars)
		if !ok {
			out.unresolved = true
		} else {
			out.refs[strings.ToLower(owner+"/"+name)] = true
		}
		i = end
	}
	return out
}

// isSchemaOnly reports whether the document is one query whose top-level fields are all __type, __schema or __typename.
// Its answer is GitHub's public schema and never a repository's data. gh asks such a question before `gh issue list --search`.
// Variables, directives, fragments and a second operation make it false, so nothing is resolved elsewhere.
func isSchemaOnly(toks []gqlTok) bool {
	is := func(i int, val string) bool { return i < len(toks) && toks[i].kind == 'p' && toks[i].val == val }
	i := 0
	if len(toks) > 0 && toks[0].kind == 'n' {
		if toks[0].val != "query" {
			return false
		}
		i++
		if i < len(toks) && toks[i].kind == 'n' {
			i++
		}
	}
	if !is(i, "{") || matchDelim(toks, i, '{', '}') != len(toks)-1 {
		return false
	}
	for _, t := range toks {
		if t.kind == 'p' && (t.val == "." || t.val == "$" || t.val == "@") {
			return false
		}
	}
	fields := 0
	for i++; i < len(toks)-1; fields++ {
		if toks[i].kind == 'n' && is(i+1, ":") {
			i += 2 // an alias
		}
		if toks[i].kind != 'n' || toks[i].val != "__type" && toks[i].val != "__schema" && toks[i].val != "__typename" {
			return false
		}
		i++
		for _, d := range []string{"()", "{}"} {
			if is(i, d[:1]) {
				end := matchDelim(toks, i, d[0], d[1])
				if end < 0 {
					return false
				}
				i = end + 1
			}
		}
	}
	return fields > 0
}

// matchDelim returns the index of the matching close token for an open token at start.
func matchDelim(toks []gqlTok, start int, open, close byte) int {
	depth := 0
	for i := start; i < len(toks); i++ {
		if toks[i].kind != 'p' || len(toks[i].val) != 1 {
			continue
		}
		switch toks[i].val[0] {
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// repositoryArgs reads owner and name from the top-level arguments of repository(...). Both may be
// string literals or variables holding strings.
func repositoryArgs(args []gqlTok, vars map[string]any) (owner, name string, ok bool) {
	depth := 0
	var gotOwner, gotName bool
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t.kind == 'p' && len(t.val) == 1 {
			switch t.val[0] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			}
			continue
		}
		if depth != 0 || t.kind != 'n' || i+1 >= len(args) || args[i+1].kind != 'p' || args[i+1].val != ":" {
			continue
		}
		key := t.val
		i += 2
		if i >= len(args) {
			return "", "", false
		}
		var val string
		var good bool
		if args[i].kind == 'p' && args[i].val == "$" && i+1 < len(args) && args[i+1].kind == 'n' {
			i++
			if raw, exists := vars[args[i].val]; exists {
				val, good = raw.(string)
			}
		} else if args[i].kind == 'p' && (args[i].val == "[" || args[i].val == "{") {
			// Skip a nested value; owner/name are scalars.
			open := args[i].val[0]
			close := byte(']')
			if open == '{' {
				close = '}'
			}
			end := matchDelim(args, i, open, close)
			if end < 0 {
				return "", "", false
			}
			i = end
		} else if args[i].kind == 's' {
			val, good = args[i].val, true
		}
		if key == "owner" {
			owner, gotOwner = val, good && val != ""
		} else if key == "name" {
			name, gotName = val, good && val != ""
		}
	}
	return owner, name, gotOwner && gotName
}

func collectJSONStrings(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, e := range x {
			collectJSONStrings(e, out)
		}
	case map[string]any:
		for _, e := range x {
			collectJSONStrings(e, out)
		}
	}
}

const limitedGraphQLMsg = "ghgate: this client token is limited to its allowed repositories, and this GraphQL request names none it can verify or names one outside them"

// scopeGraphQL decides the owner and repositories a GraphQL request names. For a limited client it
// refuses a request that cannot be tied to allowed repositories of one owner; for an unlimited client
// it only supplies a derived owner (empty falls back to default_owner) and repositories for learning.
func (s *Server) scopeGraphQL(cl *client, body []byte) (owner string, refs []string, reason string) {
	req := parseGraphQLRequest(body)
	bound := cl != nil && cl.scope != nil && cl.scope.limited()
	if !req.ok || req.unresolved {
		if bound {
			return "", nil, limitedGraphQLMsg
		}
		return "", nil, ""
	}
	if bound && req.schemaOnly {
		// It names no repository because it reads none; it still runs with a token narrowed to this client's own.
		if l := cl.scope.list(); len(l) > 0 {
			o, _, _ := strings.Cut(l[0], "/")
			return o, nil, ""
		}
		return "", nil, limitedGraphQLMsg
	}
	refsSet := map[string]bool{}
	for r := range req.refs {
		refsSet[r] = true
	}
	for _, id := range req.ids {
		if r, ok := s.nodes.get(id); ok {
			refsSet[r] = true
		}
	}
	owners := map[string]bool{}
	for r := range refsSet {
		if o, _, ok := strings.Cut(r, "/"); ok && o != "" {
			owners[o] = true
		}
		refs = append(refs, r)
	}
	sort.Strings(refs)
	if bound {
		if len(refs) == 0 || len(owners) != 1 {
			return "", nil, limitedGraphQLMsg
		}
		for r := range refsSet {
			o, n, _ := strings.Cut(r, "/")
			if !cl.scope.allows(o, n) {
				return "", nil, limitedGraphQLMsg
			}
		}
		o, _, _ := strings.Cut(refs[0], "/")
		return o, refs, ""
	}
	if len(owners) == 1 {
		for o := range owners {
			return o, refs, ""
		}
	}
	return "", refs, ""
}

// learnNodeIDs stores node ids from a successful response so a later id-only GraphQL request can be
// scoped. GraphQL responses map every id field to the one repository the query named; REST responses
// map node_id fields to the repository in the request path.
func (s *Server) learnNodeIDs(uri string, refs []string, status int, hdr http.Header, body []byte) {
	if status/100 != 2 || len(body) == 0 || len(body) > 4<<20 || !json.Valid(body) {
		return
	}
	if ce := hdr.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return
	}
	if len(refs) == 1 {
		collectJSONField(body, "id", func(id string) { s.nodes.put(id, refs[0]) })
		return
	}
	if len(refs) > 1 {
		return
	}
	p := repoPrefix(uri)
	if p == "" {
		return
	}
	repo := strings.TrimPrefix(p, "/repos/")
	collectJSONField(body, "node_id", func(id string) { s.nodes.put(id, repo) })
}

func collectJSONField(body []byte, field string, fn func(string)) {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return
	}
	var walk func(any)
	walk = func(x any) {
		switch y := x.(type) {
		case map[string]any:
			for k, e := range y {
				if k == field {
					if s, ok := e.(string); ok {
						fn(s)
						continue
					}
				}
				walk(e)
			}
		case []any:
			for _, e := range y {
				walk(e)
			}
		}
	}
	walk(v)
}
