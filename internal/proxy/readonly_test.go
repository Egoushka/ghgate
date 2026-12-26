package proxy

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Egoushka/ghgate/internal/config"
	"github.com/Egoushka/ghgate/internal/route"
)

const (
	roClient    = "client-readonly-token-0009"
	permsClient = "client-permsonly-token-0010"
	bareClient  = "client-barepermits-token-0011"
)

// The document hides a mutation behind the block-string escape \""": the GraphQL grammar keeps the string open
// there, so what looks like a comment is string content and "mutation M" is a real operation.
const hidden = `query Q{repository(owner:"acme",name:"site"){object(expression:"""\""""){id}}}#"""){id}}} mutation M{createIssue(input:{repositoryId:"R_1",title:"x"}){clientMutationId}}`

func roQuery(q string) string {
	b, _ := json.Marshal(map[string]string{"query": q})
	return string(b)
}

type mints struct {
	mu sync.Mutex
	l  []string
}

func roHarness(t *testing.T) (*harness, *mints) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "app.pem")
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	app := &config.Cred{App: &config.App{ID: 77, KeyFile: keyFile}}
	m := &mints{}
	h := newHarness(t, func(c *config.Config) {
		c.Read, c.ScopedWrite = app, app
		c.Clients = append(c.Clients,
			config.Client{Name: "ro", TokenSHA256: hashOf(t, roClient), Repos: []string{"acme/site"}},
			config.Client{Name: "perms", TokenSHA256: hashOf(t, permsClient), CanWrite: true, Repos: []string{"acme/*"}, Perms: map[string]string{"contents": "read"}},
			config.Client{Name: "bare", TokenSHA256: hashOf(t, bareClient), CanWrite: true, Perms: map[string]string{"contents": "read"}})
	})
	fn := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/app/installations":
			io.WriteString(w, `[{"id":11,"account":{"login":"acme"},"permissions":{"administration":"write","contents":"write","secrets":"write","workflows":"write","metadata":"read"}}]`)
		case strings.HasSuffix(r.URL.Path, "/access_tokens"):
			b, _ := io.ReadAll(r.Body)
			m.mu.Lock()
			m.l = append(m.l, string(b))
			n := len(m.l)
			m.mu.Unlock()
			fmt.Fprintf(w, `{"token":"inst-%d","expires_at":%q}`, n, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		default:
			io.WriteString(w, `{}`)
		}
	}
	h.api.fn, h.web.fn = fn, fn
	return h, m
}

func wantReadOnly(t *testing.T, what string, m *mints) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.l) == 0 {
		t.Fatalf("%s: no token was minted", what)
	}
	for _, body := range m.l {
		var req struct {
			Permissions map[string]string `json:"permissions"`
		}
		if json.Unmarshal([]byte(body), &req) != nil || len(req.Permissions) == 0 {
			t.Fatalf("%s: mint request has no permissions list, so the token holds every App permission: %q", what, body)
		}
		for name, level := range req.Permissions {
			if level != "read" || name == "workflows" {
				t.Fatalf("%s: mint asked for %s=%s", what, name, level)
			}
		}
	}
}

func TestReadOnlyClientTokenIsReadOnlyAtGitHub(t *testing.T) {
	for _, c := range []struct{ name, who, method, url, body string }{
		{"rest read", roClient, "GET", "https://api.github.com/repos/acme/site", ""},
		{"graphql query", roClient, "POST", "https://api.github.com/graphql", roQuery(`query { repository(owner:"acme",name:"site"){ id } }`)},
		{"git fetch", roClient, "GET", "https://github.com/acme/site.git/info/refs?service=git-upload-pack", ""},
		{"perms client, graphql query", permsClient, "POST", "https://api.github.com/graphql", roQuery(`query { repository(owner:"acme",name:"site"){ id } }`)},
		{"perms client, rest read", permsClient, "GET", "https://api.github.com/repos/acme/site", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, m := roHarness(t)
			resp, body := h.do(h.clientAs(c.who), c.who, c.method, c.url, c.body)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d %s", resp.StatusCode, body)
			}
			wantReadOnly(t, c.name, m)
		})
	}
}

func TestHiddenMutationIsClassifiedAsMutation(t *testing.T) {
	if !route.DocumentHasMutation(hidden) {
		t.Fatal("a mutation after an escaped block string passes as a query")
	}
}

func TestHiddenMutationIsNotForwarded(t *testing.T) {
	h, _ := roHarness(t)
	q, _ := json.Marshal(map[string]string{"query": hidden, "operationName": "M"})
	resp, _ := h.do(h.clientAs(roClient), roClient, "POST", "https://api.github.com/graphql", string(q))
	for _, r := range h.api.all() {
		if r.Path == "/graphql" {
			t.Fatalf("status %d: the mutation reached the upstream", resp.StatusCode)
		}
	}
	if resp.StatusCode != 403 {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
}

func TestGraphQLQueryStringIsRefused(t *testing.T) {
	h, _ := roHarness(t)
	resp, _ := h.do(h.clientAs(roClient), roClient, "POST", `https://api.github.com/graphql?query=mutation%7Bx%7D`, roQuery(`query { repository(owner:"acme",name:"site"){ id } }`))
	if resp.StatusCode != 400 || h.api.count() != 0 {
		t.Fatalf("status %d, %d upstream requests", resp.StatusCode, h.api.count())
	}
}

func TestRequestTargetOutsideThePathIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	conn, err := net.Dial("tcp", h.proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte("x:" + clientWrite))
	fmt.Fprintf(conn, "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", auth)
	res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"})
	if err != nil || res.StatusCode != 200 {
		t.Fatal("connect", err)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: h.srv.CA().Pool(), ServerName: "api.github.com"})
	fmt.Fprintf(tc, "GET x:@other.host HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token %s\r\nConnection: close\r\n\r\n", clientWrite)
	res, err = http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 400 || h.api.count() != 0 {
		t.Fatalf("status %d, %d upstream requests", res.StatusCode, h.api.count())
	}
}

// A client limited by permissions alone, with no repository list, must not be answered with the user credential:
// that credential cannot be narrowed to the client's permissions.
func TestPermsClientWithoutReposNeverGetsUserCredential(t *testing.T) {
	for _, c := range []struct{ method, url, body string }{
		{"POST", "https://api.github.com/graphql", roQuery(`query { viewer { login } }`)},
		{"POST", "https://api.github.com/graphql", roQuery(`mutation { addStar(input:{starrableId:"R_1"}){ starrable { viewer { login } } } }`)},
		{"GET", "https://api.github.com/user/repos", ""},
		{"POST", "https://api.github.com/user/repos", `{"name":"x"}`},
	} {
		h, _ := roHarness(t)
		h.do(h.client(), bareClient, c.method, c.url, c.body)
		for _, r := range h.api.all() {
			if strings.Contains(r.Auth, patWrite) || strings.Contains(r.Auth, patRead) {
				t.Errorf("%s %s: forwarded with the user credential", c.method, c.url)
			}
		}
	}
}
