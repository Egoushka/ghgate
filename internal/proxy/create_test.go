package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Egoushka/ghgate/internal/config"
)

const createURL = "https://api.github.com/user/repos"

func createHarness(t *testing.T, state string, owner string) *harness {
	h := newHarness(t, func(c *config.Config) {
		c.Clients[1].Repos = []string{"acme/one"}
		c.Clients[1].CreatePrivate = owner
		if state != "" {
			c.StateDir = state
		}
	})
	h.api.fn = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/user/repos" {
			b, _ := io.ReadAll(r.Body)
			switch {
			case strings.Contains(string(b), `"name":"taken"`):
				w.WriteHeader(422)
				io.WriteString(w, `{"message":"Repository creation failed.","errors":[{"message":"name already exists on this account"}]}`)
			case strings.Contains(string(b), `"name":"leaky"`):
				w.WriteHeader(201)
				io.WriteString(w, `{"full_name":"Acme/leaky","private":false}`)
			case strings.Contains(string(b), `"name":"elsewhere"`):
				w.WriteHeader(201)
				io.WriteString(w, `{"full_name":"other/elsewhere","private":true}`)
			default:
				w.WriteHeader(201)
				io.WriteString(w, `{"id":7,"full_name":"Acme/Fresh","private":true,"html_url":"https://github.com/Acme/Fresh","temp_clone_token":"SECRETCLONE"}`)
			}
			return
		}
		w.WriteHeader(200)
		io.WriteString(w, `{}`)
	}
	return h
}

func TestCreatePrivateRepoOpensOnlyThatRepoAndSurvivesARestart(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	h := createHarness(t, state, "Acme")
	if r, _ := h.get(clientWrite, "/repos/acme/fresh"); r.StatusCode != 403 {
		t.Fatalf("before creation: %d, want 403", r.StatusCode)
	}
	r, body := h.do(h.client(), clientWrite, "POST", createURL, `{"name":"Fresh","private":true,"description":"d"}`)
	if r.StatusCode != 201 || !strings.Contains(body, "https://github.com/Acme/Fresh") {
		t.Fatalf("create: %d %s", r.StatusCode, body)
	}
	if strings.Contains(body, "SECRETCLONE") {
		t.Error("the clone token was passed to the client")
	}
	if lastAuth(h) != "Bearer "+patWrite {
		t.Error("creation did not use the write credential")
	}
	if r, _ := h.get(clientWrite, "/repos/Acme/Fresh"); r.StatusCode != 200 {
		t.Errorf("the created repository is refused: %d", r.StatusCode)
	}
	if r, _ := h.get(clientWrite, "/repos/acme/other"); r.StatusCode != 403 {
		t.Errorf("another repository opened: %d", r.StatusCode)
	}
	if r, _ := h.get(clientWrite, "/repos/acme/fresh"); r.StatusCode != 200 {
		t.Errorf("names are not case-insensitive: %d", r.StatusCode)
	}
	again := createHarness(t, state, "Acme")
	if r, _ := again.get(clientWrite, "/repos/acme/fresh"); r.StatusCode != 200 {
		t.Errorf("forgotten after a restart: %d", r.StatusCode)
	}
	// Taking the setting away takes the created repositories away too.
	off := createHarness(t, state, "")
	if r, _ := off.get(clientWrite, "/repos/acme/fresh"); r.StatusCode != 403 {
		t.Errorf("still open with create_private removed: %d", r.StatusCode)
	}
}

func TestCreateRepoRefusals(t *testing.T) {
	h := createHarness(t, "", "acme")
	for name, body := range map[string]string{
		"public":           `{"name":"x","private":false}`,
		"private missing":  `{"name":"x"}`,
		"visibility field": `{"name":"x","private":true,"visibility":"public"}`,
		"unknown field":    `{"name":"x","private":true,"team_id":1}`,
		"path in name":     `{"name":"../x","private":true}`,
		"dots":             `{"name":"..","private":true}`,
		"no name":          `{"private":true}`,
		"two values":       `{"name":"x","private":true}{"name":"y","private":false}`,
		"later duplicate":  `{"name":"x","private":true,"private":false}`,
		"not json":         `name=x`,
	} {
		before := h.api.count()
		if r, _ := h.do(h.client(), clientWrite, "POST", createURL, body); r.StatusCode != 400 {
			t.Errorf("%s: %d, want 400", name, r.StatusCode)
		}
		if h.api.count() != before {
			t.Errorf("%s reached upstream", name)
		}
	}
	good := `{"name":"x","private":true}`
	for _, c := range []struct{ method, url string }{
		{"GET", createURL}, {"POST", createURL + "/"}, {"POST", "https://api.github.com/orgs/acme/repos"}, {"POST", "https://api.github.com/user/keys"},
	} {
		before := h.api.count()
		if r, _ := h.do(h.client(), clientWrite, c.method, c.url, good); r.StatusCode != 403 || h.api.count() != before {
			t.Errorf("%s %s: %d, want 403 and nothing upstream", c.method, c.url, r.StatusCode)
		}
	}
	off := createHarness(t, "", "")
	if r, _ := off.do(off.client(), clientWrite, "POST", createURL, good); r.StatusCode != 403 || off.api.count() != 0 {
		t.Errorf("without create_private: %d, want 403", r.StatusCode)
	}
}

func TestCreateRepoOpensNothingWhenGitHubDoesNotCreateIt(t *testing.T) {
	h := createHarness(t, "", "acme")
	for name, want := range map[string]int{"taken": 422, "leaky": 502, "elsewhere": 502} {
		if r, _ := h.do(h.client(), clientWrite, "POST", createURL, `{"name":"`+name+`","private":true}`); r.StatusCode != want {
			t.Errorf("%s: %d, want %d", name, r.StatusCode, want)
		}
		if r, _ := h.get(clientWrite, "/repos/acme/"+name); r.StatusCode != 403 {
			t.Errorf("%s opened: %d", name, r.StatusCode)
		}
	}
	if r, _ := h.get(clientWrite, "/repos/other/elsewhere"); r.StatusCode != 403 {
		t.Errorf("another owner's repository opened: %d", r.StatusCode)
	}
}

func TestCreatePrivateConfigNeedsABoundWriterAndAPAT(t *testing.T) {
	base := func() *config.Config {
		return &config.Config{StateDir: t.TempDir(), Write: &config.Cred{PatEnv: "W"}, Read: &config.Cred{PatEnv: "R"},
			Clients: []config.Client{{Name: "c", TokenSHA256: sha("t"), CanWrite: true, Repos: []string{"acme/one"}, CreatePrivate: "Acme"}}}
	}
	if err := base().Normalize(); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	for name, mod := range map[string]func(*config.Config){
		"read-only": func(c *config.Config) { c.Clients[0].CanWrite = false },
		"no repos":  func(c *config.Config) { c.Clients[0].Repos = nil },
		"bad owner": func(c *config.Config) { c.Clients[0].CreatePrivate = "acme/*" },
		"app write": func(c *config.Config) { c.Write = &config.Cred{App: &config.App{ID: 1, KeyEnv: "K"}} },
	} {
		c := base()
		mod(c)
		if c.Normalize() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// goneApp mints like GitHub: one name that does not exist refuses the whole token. The token names its repositories.
type goneApp struct{ gone bool }

func (a *goneApp) Token(context.Context, string) (string, string, error) { return "WHOLE", "app", nil }
func (a *goneApp) TokenScoped(_ context.Context, _ string, repos []string, _ map[string]string) (string, string, time.Time, error) {
	if a.gone && strings.Contains(strings.Join(repos, ","), "fresh") {
		return "", "", time.Time{}, errors.New("422")
	}
	return "for:" + strings.Join(repos, ","), "app", time.Now().Add(time.Hour), nil
}

func TestACreatedRepoNeverSharesATokenWithTheOthers(t *testing.T) {
	h := createHarness(t, "", "acme")
	app := &goneApp{}
	h.srv.read, h.srv.scopedW = app, app
	if r, _ := h.do(h.client(), clientWrite, "POST", createURL, `{"name":"Fresh","private":true}`); r.StatusCode != 201 {
		t.Fatalf("create: %d", r.StatusCode)
	}
	const api = "https://api.github.com"
	gql := func(name string) string {
		return `{"query":"{ repository(owner:\"acme\", name:\"` + name + `\"){ id } }"}`
	}
	check := func(method, url, body, want string, code int) {
		t.Helper()
		r, _ := h.do(h.client(), clientWrite, method, url, body)
		if r.StatusCode != code || code == 200 && !strings.Contains(url, "github.com/a") && lastAuth(h) != "Bearer "+want {
			t.Errorf("%s %s: %d with %q, want %d with %q", method, url, r.StatusCode, lastAuth(h), code, want)
		}
	}
	check("GET", api+"/repos/Acme/Fresh?x=1", "", "for:fresh", 200)
	check("POST", api+"/repos/Acme/Fresh/issues", `{}`, "for:fresh", 200)
	check("POST", api+"/graphql", gql("fresh"), "for:fresh", 200)
	check("GET", api+"/repos/acme/fr%65sh", "", "for:fresh", 200)
	check("GET", api+"/repos/acme/one", "", "for:one", 200)
	check("POST", api+"/repos/acme/one/issues", `{}`, "for:one", 200)
	check("POST", api+"/graphql", gql("one"), "for:one", 200)
	check("GET", "https://github.com/acme/fresh.git/info/refs?service=git-receive-pack", "", "", 200)
	app.gone = true
	check("POST", api+"/repos/acme/one/issues", `{}`, "for:one", 200)
	check("POST", api+"/repos/acme/fresh/issues", `{}`, "", 502)
	check("GET", "https://github.com/acme/one.git/info/refs?service=git-receive-pack", "", "", 200)
	check("GET", "https://github.com/acme/fresh.git/info/refs?service=git-receive-pack", "", "", 502)
}

func TestABrokenCreatedFileKeepsTheGatewayUp(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	os.MkdirAll(state, 0o700)
	os.WriteFile(filepath.Join(state, "created-repos.json"), []byte("{"), 0o600)
	h := createHarness(t, state, "acme")
	if r, _ := h.get(clientWrite, "/repos/acme/one"); r.StatusCode != 200 {
		t.Errorf("configured repository: %d", r.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(state, "created-repos.json.bad")); err != nil {
		t.Errorf("the broken file was not kept: %v", err)
	}
	if r, _ := h.do(h.client(), clientWrite, "POST", createURL, `{"name":"Fresh","private":true}`); r.StatusCode != 201 {
		t.Errorf("create after a broken file: %d", r.StatusCode)
	}
	if r, body := h.do(h.client(), clientWrite, "POST", createURL, `{"name":"taken","private":true}`); r.StatusCode != 422 || !strings.Contains(body, "already exists") {
		t.Errorf("GitHub's reason is lost: %d %s", r.StatusCode, body)
	}
}
