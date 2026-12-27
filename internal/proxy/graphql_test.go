package proxy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Egoushka/ghgate/internal/config"
)

func TestParseGraphQLRequestFindsRepositories(t *testing.T) {
	cases := []struct {
		name string
		body string
		refs []string
		bad  bool
	}{
		{
			"variables",
			`{"query":"query Q($owner: String!, $repo: String!) { repository(owner: $owner, name: $repo) { id } }","variables":{"owner":"Acme","repo":"Site"}}`,
			[]string{"acme/site"}, false,
		},
		{
			"literals with comment and string lookalike",
			`{"query":"# repository(owner:\"bad\", name:\"x\")\nquery { a(x: \"repository(owner:\\\"bad\\\", name:\\\"y\\\")\") repository(name: \"Site\", owner: \"Acme\", followRenames: false) { id } }"}`,
			[]string{"acme/site"}, false,
		},
		{
			"two repositories",
			`{"query":"query { a: repository(owner: \"acme\", name: \"site\") { id } b: repository(owner: $o, name: $n) { id } }","variables":{"o":"nytka-app","n":"research"}}`,
			[]string{"acme/site", "nytka-app/research"}, false,
		},
		{
			"unresolved variable",
			`{"query":"query Q($o: String!) { repository(owner: $o, name: \"site\") { id } }","variables":{}}`,
			nil, true,
		},
		{
			"not a repository query",
			`{"query":"query { viewer { login } }"}`,
			nil, false,
		},
	}
	for _, c := range cases {
		r := parseGraphQLRequest([]byte(c.body))
		if !r.ok || r.unresolved != c.bad {
			t.Errorf("%s: ok=%v unresolved=%v", c.name, r.ok, r.unresolved)
			continue
		}
		got := map[string]bool{}
		for k := range r.refs {
			got[k] = true
		}
		if len(got) != len(c.refs) {
			t.Errorf("%s: refs %v, want %v", c.name, got, c.refs)
			continue
		}
		for _, want := range c.refs {
			if !got[want] {
				t.Errorf("%s: refs %v, want %s", c.name, got, want)
			}
		}
	}
}

func gqlScopedHarness(t *testing.T) (*harness, *mintLog) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "app.pem")
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	ml := &mintLog{}
	h := newHarness(t, func(c *config.Config) {
		app := func() *config.Cred { return &config.Cred{App: &config.App{ID: 77, KeyFile: keyFile}} }
		c.Read, c.Write, c.ScopedWrite = app(), app(), app()
		c.DefaultOwner = "egoushka"
		c.Clients = append(c.Clients, config.Client{Name: "scoped", TokenSHA256: hashOf(t, clientScoped), CanWrite: true,
			Repos: []string{"acme/site", "nytka-app/research", "globex/*"}, Perms: map[string]string{"contents": "write", "pull_requests": "read"}})
	})
	h.api.fn = func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/app/installations":
			io.WriteString(w, `[{"id":11,"account":{"login":"acme"},"permissions":{"contents":"write","metadata":"read"}},{"id":22,"account":{"login":"nytka-app"},"permissions":{"contents":"write","metadata":"read"}},{"id":33,"account":{"login":"egoushka"},"permissions":{"contents":"write","metadata":"read"}},{"id":44,"account":{"login":"globex"},"permissions":{"contents":"write","metadata":"read"}}]`)
		case strings.HasSuffix(r.URL.Path, "/access_tokens"):
			b, _ := io.ReadAll(r.Body)
			n := len(ml.all()) + 1
			ml.add(r.URL.Path + " " + string(b))
			fmt.Fprintf(w, `{"token":"inst-%d-%d","expires_at":%q}`, n, n, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		case r.URL.Path == "/repos/acme/site":
			io.WriteString(w, `{"id":1,"node_id":"R_rest_site","name":"site"}`)
		case r.URL.Path == "/graphql":
			b, _ := io.ReadAll(r.Body)
			s := string(b)
			id := "R_acme_site"
			if strings.Contains(strings.ToLower(s), "nytka") || strings.Contains(s, "R_nytka_research") {
				id = "R_nytka_research"
			}
			if strings.Contains(s, "PR_acme_site") {
				id = "PR_acme_site"
			}
			fmt.Fprintf(w, `{"data":{"repository":{"id":%q},"node":{"id":%q}}}`, id, id)
		default:
			io.WriteString(w, `{}`)
		}
	}
	return h, ml
}

func gqlBody(query string, vars map[string]any) string {
	m := map[string]any{"query": query}
	if vars != nil {
		m["variables"] = vars
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func TestBoundGraphQLRequiresAllowedRepositoryAndNarrowsTokens(t *testing.T) {
	h, ml := gqlScopedHarness(t)
	c := h.client()
	api := "https://api.github.com"

	before := h.api.count()
	for _, body := range []string{
		gqlBody(`query { viewer { login } }`, nil),
		gqlBody(`query Q($o: String!, $n: String!) { repository(owner: $o, name: $n) { id } }`, map[string]any{"o": "acme", "n": "other"}),
		gqlBody(`query { repository(owner: "acme", name: "site") { id } viewer { login } }`, nil),
		gqlBody(`query { repository(owner: "acme", name: "site") { id } repository(owner: "nytka-app", name: "research") { id } }`, nil),
		gqlBody(`mutation($id: ID!) { mergePullRequest(input: {pullRequestId: $id}) { clientMutationId } }`, map[string]any{"id": "UNKNOWN_NODE_ID"}),
	} {
		resp, out := h.do(c, clientScoped, "POST", api+"/graphql", body)
		if resp.StatusCode != 403 || !strings.Contains(out, "limited to its allowed repositories") {
			t.Errorf("body %s: %d %s", body, resp.StatusCode, out)
		}
	}
	if h.api.count() != before {
		t.Fatalf("refused GraphQL reached upstream: %d requests", h.api.count()-before)
	}
	if len(ml.all()) != 0 {
		t.Fatalf("refused GraphQL minted tokens: %v", ml.all())
	}
	if resp, _ := h.do(c, clientScoped, "GET", api+"/graphql", ""); resp.StatusCode != 403 {
		t.Fatalf("GET /graphql by a limited client: %d", resp.StatusCode)
	}

	// An allowed repository query runs with an App token narrowed to the client's repo names.
	resp, _ := h.do(c, clientScoped, "POST", api+"/graphql",
		gqlBody(`query Q($owner: String!, $repo: String!) { repository(owner: $owner, name: $repo) { id } }`, map[string]any{"owner": "acme", "repo": "site"}))
	if resp.StatusCode != 200 {
		t.Fatalf("allowed query: %d", resp.StatusCode)
	}
	mints := ml.all()
	if len(mints) != 1 || !strings.Contains(mints[0], `"repositories":["site"]`) || strings.Contains(mints[0], "pull_requests") {
		t.Fatalf("read mint should narrow the repository only: %v", mints)
	}
	reqs := h.api.all()
	last := reqs[len(reqs)-1]
	if last.Path != "/graphql" || last.Method != "POST" || !strings.HasPrefix(last.Auth, "Bearer inst-") {
		t.Fatalf("upstream GraphQL: %+v", last)
	}

	// The response taught the repository node id: a node-id mutation now routes to that repository and
	// uses a narrowed write token with the client's permissions.
	resp, _ = h.do(c, clientScoped, "POST", api+"/graphql",
		gqlBody(`mutation($input: UpdatePullRequestInput!) { updatePullRequest(input: $input) { clientMutationId } }`, map[string]any{"input": map[string]any{"pullRequestId": "R_acme_site"}}))
	if resp.StatusCode != 200 {
		t.Fatalf("node mutation: %d", resp.StatusCode)
	}
	mints = ml.all()
	if len(mints) != 2 || !strings.Contains(mints[1], `"repositories":["site"]`) || !strings.Contains(mints[1], `"pull_requests":"read"`) {
		t.Fatalf("write mint: %v", mints)
	}

	// A REST repository read teaches its node_id the same way; a later id-only mutation routes
	// back to that repository.
	if resp, _ := h.do(c, clientScoped, "GET", api+"/repos/acme/site", ""); resp.StatusCode != 200 {
		t.Fatalf("REST repo read: %d", resp.StatusCode)
	}
	resp, _ = h.do(c, clientScoped, "POST", api+"/graphql",
		gqlBody(`mutation($id: ID!) { mergePullRequest(input: {pullRequestId: $id}) { clientMutationId } }`, map[string]any{"id": "R_rest_site"}))
	if resp.StatusCode != 200 {
		t.Fatalf("REST-learned node mutation: %d", resp.StatusCode)
	}
}

func TestSchemaOnlyQueryIsToldFromAQueryForData(t *testing.T) {
	yes := []string{
		`query SearchType_enumValues{SearchType: __type(name: "SearchType"){enumValues(includeDeprecated: true){name}}}`,
		`{ __schema { queryType { name } } }`,
		`query { a: __type(name: "Issue") { fields { name } } b: __type(name: "PullRequest") { fields { name } } __typename }`,
	}
	no := []string{
		``, `{}`, `query`, `{ __type(name: "Issue") { name }`,
		`{ viewer { login } }`,
		`{ __typename viewer { login } }`,
		`{ __type: viewer { login } }`,
		`{ x: viewer { login } __typename }`,
		`{ search(query: "repo:acme/other", type: ISSUE, first: 1) { issueCount } __typename }`,
		`query { __typename ...F } fragment F on Query { viewer { login } }`,
		`query { __typename ... on Query { viewer { login } } }`,
		`query A { __typename } query B { viewer { login } }`,
		`query A($n: String!) { __type(name: $n) { name } }`,
		`mutation { __typename }`, `subscription { __typename }`,
	}
	for _, q := range yes {
		if !parseGraphQLRequest([]byte(gqlBody(q, nil))).schemaOnly {
			t.Errorf("schema question taken for a data query: %s", q)
		}
	}
	for _, q := range no {
		if parseGraphQLRequest([]byte(gqlBody(q, nil))).schemaOnly {
			t.Errorf("data query taken for a schema question: %s", q)
		}
	}
}

// GitHub reads a comment to the \n, past a lone \r; what follows the \r must not look like structure here.
func TestALoneCarriageReturnInACommentIsRefused(t *testing.T) {
	for _, q := range []string{
		"{ __typename #\r { \n repository(owner:\"other\",name:\"x\") { name } \n #\r }\n }",
		"{ __typename #\r { \n search(query:\"x\",type:REPOSITORY,first:1) { repositoryCount } \n #\r }\n }",
		"{ __typename } #\r",
	} {
		if r := parseGraphQLRequest([]byte(gqlBody(q, nil))); r.ok || r.schemaOnly {
			t.Errorf("read as a sound document (ok %v, schemaOnly %v): %q", r.ok, r.schemaOnly, q)
		}
	}
	if !parseGraphQLRequest([]byte(gqlBody("{ __typename # why\r\n }", nil))).schemaOnly {
		t.Error("a comment that ends in \\r\\n is an ordinary one")
	}
	const tok = "client-lone-cr-0005"
	h := newHarness(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.Client{Name: "lone-cr", TokenSHA256: hashOf(t, tok), Repos: []string{"acme/site"}})
	})
	before := h.api.count()
	resp, out := h.do(h.clientAs(tok), tok, "POST", "https://api.github.com/graphql",
		gqlBody("{ __typename #\r { \n repository(owner:\"other\",name:\"x\") { name } \n #\r }\n }", nil))
	if resp.StatusCode != 403 || h.api.count() != before {
		t.Fatalf("hidden repository question: %d %s", resp.StatusCode, out)
	}
}

func TestBoundClientMayAskForTheSchemaWithANarrowedToken(t *testing.T) {
	h, ml := gqlScopedHarness(t)
	resp, out := h.do(h.client(), clientScoped, "POST", "https://api.github.com/graphql",
		gqlBody(`query SearchType_enumValues{SearchType: __type(name: "SearchType"){enumValues(includeDeprecated: true){name}}}`, nil))
	if resp.StatusCode != 200 {
		t.Fatalf("schema question: %d %s", resp.StatusCode, out)
	}
	if mints := ml.all(); len(mints) != 1 || !strings.Contains(mints[0], `"repositories":["site"]`) {
		t.Fatalf("the token should be narrowed to the client's repository: %v", mints)
	}
}

func TestBoundGraphQLRefusesPATAndMalformedBodies(t *testing.T) {
	const tok = "client-pat-scoped-0004"
	h := newHarness(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.Client{Name: "pat-scoped", TokenSHA256: hashOf(t, tok), CanWrite: true, Repos: []string{"acme/site"}})
	})
	c := h.clientAs(tok)
	api := "https://api.github.com"
	before := h.api.count()
	for _, body := range []string{
		gqlBody(`query { repository(owner: "acme", name: "site") { id } }`, nil),
		gqlBody(`mutation { addStar(input: {starrableId: "R_1"}) { clientMutationId } }`, nil),
		`{"query":`,
	} {
		resp, out := h.do(c, tok, "POST", api+"/graphql", body)
		if resp.StatusCode != 403 || !strings.Contains(out, "limited to its allowed repositories") {
			t.Errorf("body %q: %d %s", body, resp.StatusCode, out)
		}
	}
	if h.api.count() != before {
		t.Fatalf("refused GraphQL reached upstream: %d", h.api.count()-before)
	}
	// REST reads of an allowed repository still use the PAT read credential for a PAT-limited client.
	resp, _ := h.do(c, tok, "GET", api+"/repos/acme/site", "")
	if resp.StatusCode != 200 {
		t.Fatalf("allowed REST read: %d", resp.StatusCode)
	}
	if reqs := h.api.all(); len(reqs) == 0 || reqs[len(reqs)-1].Auth != "Bearer "+patRead {
		t.Fatalf("PAT read upstream: %+v", reqs)
	}
}

func TestUnboundGraphQLUsesTheOwnerNamedInVariables(t *testing.T) {
	h, ml := gqlScopedHarness(t)
	resp, _ := h.do(h.client(), clientWrite, "POST", "https://api.github.com/graphql",
		gqlBody(`query Q($owner: String!, $repo: String!) { repository(owner: $owner, name: $repo) { id } }`, map[string]any{"owner": "nytka-app", "repo": "research"}))
	if resp.StatusCode != 200 {
		t.Fatalf("query: %d", resp.StatusCode)
	}
	mints := ml.all()
	if len(mints) != 1 || !strings.Contains(mints[0], "/installations/22/access_tokens") {
		t.Fatalf("unbound query should use nytka-app's installation, minted %v", mints)
	}
}
