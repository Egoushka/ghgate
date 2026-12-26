package doctor

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	secretEnvPAT   = "ghp_PlantedEnvPatSecret0123456789abcdef"
	secretFilePAT  = "ghp_PlantedFilePatSecret0123456789abcde"
	secretOther    = "hunter2-planted-unrelated-secret"
	secretHash     = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
	secretURLCreds = "planted-user:planted-pass"
)

func writeConfig(t *testing.T, dir string, cfg map[string]any) string {
	t.Helper()
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "ghgate.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func appKeyPEM(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

func baseConfig(home string, extra map[string]any) map[string]any {
	c := map[string]any{
		"listen":    "127.0.0.1:0",
		"admin":     "127.0.0.1:0",
		"state_dir": filepath.Join(home, "state"),
		"clients":   []map[string]any{{"name": "c", "token_sha256": secretHash}},
	}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

func run(t *testing.T, o Options) (string, int) {
	t.Helper()
	var out bytes.Buffer
	o.Out = &out
	o.Health = func(string) error { return fmt.Errorf("not running") }
	code := Run(o)
	return out.String(), code
}

// A planted secret in the environment or in a config-referenced file must never reach the report.
func TestReportNeverContainsPlantedSecrets(t *testing.T) {
	home := t.TempDir()
	patFile := filepath.Join(home, "pat")
	if err := os.WriteFile(patFile, []byte(secretFilePAT+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(home, "app.pem")
	keyPEM := appKeyPEM(t)
	if err := os.WriteFile(keyFile, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := baseConfig(home, map[string]any{
		"read":          map[string]any{"app": map[string]any{"id": 1, "key_file": keyFile}},
		"write":         map[string]any{"pat_file": patFile},
		"scoped_write":  map[string]any{"app": map[string]any{"id": 2, "key_env": "GHGATE_APP_KEY"}},
		"default_owner": "acme",
		"upstream_api":  "http://" + secretURLCreds + "@build-box.tail1234.ts.net:8080",
		"upstream_web":  "http://10.1.2.3:9000 and 100.101.102.101 and 192.168.1.9 and vault.lab",
	})
	path := writeConfig(t, home, cfg)
	environ := []string{
		"HOME=" + home,
		"PATH=/usr/bin:/bin",
		"GHGATE_PAT=" + secretEnvPAT,
		"GITHUB_TOKEN=" + secretOther,
		"SOME_API_KEY=" + secretOther + "-key",
		"GHGATE_APP_KEY=" + keyPEM,
	}
	out, _ := run(t, Options{ConfigPath: path, Environ: environ, Home: home, Version: "v0.1.0", Commit: strings.Repeat("a", 40)})

	for _, s := range []string{secretEnvPAT, secretFilePAT, secretOther, secretHash, secretURLCreds, "tail1234", "BEGIN RSA", "10.1.2.3", "100.101.102.101", "192.168.1.9", "vault.lab", home} {
		if strings.Contains(out, s) {
			t.Errorf("report contains %q:\n%s", s, out)
		}
	}
	for _, want := range []string{"## Tool", "## Platform", "## Configuration", "## Checks", "ghgate", "v0.1.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q", want)
		}
	}
}

func TestRedactorCases(t *testing.T) {
	r := NewRedactor("/home/someone", []string{"MY_SECRET=abcdefgh"})
	for in, gone := range map[string]string{
		"open /home/someone/x/y: denied":             "/home/someone",
		"token ghp_abcdefghijklmnopqrstuvwxyz012345": "ghp_abc",
		"https://u:p4ss@example.com/x":               "p4ss",
		"value abcdefgh here":                        "abcdefgh",
		"dial 172.16.5.4:80":                         "172.16.5.4",
		"host nas.home.arpa":                         "nas.home.arpa",
		"Authorization: Bearer abcdef0123456789xyz":  "abcdef0123456789xyz",
	} {
		if got := r.String(in); strings.Contains(got, gone) {
			t.Errorf("%q -> %q still has %q", in, got, gone)
		}
	}
	if got := r.String("open /home/someone/x"); got != "open ~/x" {
		t.Errorf("home path: got %q", got)
	}
	if got := r.String("example.com 8.8.8.8 100.63.1.1"); got != "example.com 8.8.8.8 100.63.1.1" {
		t.Errorf("public text changed: %q", got)
	}
}

func TestExitCodeFollowsChecks(t *testing.T) {
	home := t.TempDir()
	cfg := baseConfig(home, map[string]any{"read": map[string]any{"pat_env": "GHGATE_PAT"}})
	path := writeConfig(t, home, cfg)

	out, code := run(t, Options{ConfigPath: path, Environ: []string{"GHGATE_PAT=" + secretEnvPAT}, Home: home})
	if code != 0 {
		t.Fatalf("all checks should pass, exit %d:\n%s", code, out)
	}
	if strings.Contains(out, "- fail:") {
		t.Errorf("unexpected failure line:\n%s", out)
	}

	out, code = run(t, Options{ConfigPath: path, Environ: []string{}, Home: home})
	if code != 1 || !strings.Contains(out, "- fail: read credential resolves") {
		t.Errorf("an unset credential must fail with exit 1, got %d:\n%s", code, out)
	}

	out, code = run(t, Options{ConfigPath: filepath.Join(home, "missing.json"), Environ: []string{}, Home: home})
	if code != 1 || !strings.Contains(out, "- fail: config loads and validates") {
		t.Errorf("a missing config must fail with exit 1, got %d:\n%s", code, out)
	}
}

// Errors from the config loader echo values back; the report must still hold none of them.
func TestErrorMessagesAreRedacted(t *testing.T) {
	home := t.TempDir()
	cfg := baseConfig(home, map[string]any{
		"read":    map[string]any{"pat_env": "GHGATE_PAT"},
		"clients": []map[string]any{{"name": "c", "token_sha256": secretHash, "repos": []string{secretEnvPAT, "vault.lab/x"}}},
	})
	path := writeConfig(t, home, cfg)
	out, code := run(t, Options{ConfigPath: path, Environ: []string{"GHGATE_PAT=" + secretFilePAT}, Home: home})
	if code != 1 || !strings.Contains(out, "- fail: config loads and validates") {
		t.Fatalf("a bad client repo must fail the config check, got %d:\n%s", code, out)
	}
	for _, s := range []string{secretEnvPAT, secretFilePAT, "vault.lab"} {
		if strings.Contains(strings.ToLower(out), strings.ToLower(s)) {
			t.Errorf("report contains %q:\n%s", s, out)
		}
	}
}
