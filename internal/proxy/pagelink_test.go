package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Egoushka/ghgate/internal/config"
)

// GitHub's next-page link names the repository by number. A limited client could read page one of a list and
// was refused page two, so `gh api --paginate` failed on every list of more than one page.
func TestALimitedClientFollowsTheNextPage(t *testing.T) {
	const tok = "client-page-token-0003"
	h := newHarness(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.Client{Name: "limited", TokenSHA256: hashOf(t, tok), Repos: []string{"acme/site"}})
	})
	h.api.fn = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		if r.URL.Query().Get("page") == "" {
			w.Header().Set("Link", `<https://api.github.com/repositories/42/issues?per_page=1&page=2>; rel="next", <https://api.github.com/repositories/42/issues?per_page=1&page=9>; rel="last"`)
		}
		w.Write([]byte("[]"))
	}
	want := `<https://api.github.com/repos/acme/site/issues?per_page=1&page=2>; rel="next", <https://api.github.com/repos/acme/site/issues?per_page=1&page=9>; rel="last"`
	for range 2 { // the second answer comes from the cache
		res, _ := h.get(tok, "/repos/acme/site/issues?per_page=1")
		if got := res.Header.Get("Link"); got != want {
			t.Fatalf("Link = %s", got)
		}
	}
	next := strings.TrimPrefix(strings.SplitN(want, ">", 2)[0], "<https://api.github.com")
	if res, body := h.get(tok, next); res.StatusCode != 200 {
		t.Fatalf("next page: %d %s", res.StatusCode, body)
	}
	if res, _ := h.get(tok, "/repositories/42/issues"); res.StatusCode != http.StatusForbidden {
		t.Fatalf("a path that names a repository only by number: %d, want 403", res.StatusCode)
	}
}

func TestLinksOfARequestThatNamesNoRepositoryAreLeftAlone(t *testing.T) {
	in := []string{`<https://api.github.com/repositories/42/issues?page=2>; rel="next"`}
	if got := namedLinks(in, ""); got[0] != in[0] {
		t.Fatalf("got %s", got[0])
	}
	if got := namedLinks(in, "acme/site"); in[0] == got[0] || !strings.Contains(in[0], "/repositories/42/") {
		t.Fatalf("the shared header was changed, or the link was not: %s, %s", in[0], got[0])
	}
	deep := []string{`<https://api.github.com/repositories/42/contents/repositories/5/x?page=2>; rel="next"`}
	if got := namedLinks(deep, "acme/site"); got[0] != `<https://api.github.com/repos/acme/site/contents/repositories/5/x?page=2>; rel="next"` {
		t.Fatalf("got %s", got[0])
	}
}
