package proxy

import (
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Egoushka/ghgate/internal/config"
)

// statsAfter waits until n requests of the client are counted: the handler counts
// one after its reply is sent, so a test that asks at once can be too early.
func statsAfter(h *harness, client string, n int64) ClientStats {
	end := time.Now().Add(5 * time.Second)
	for {
		st := h.srv.stats.snapshot()[client]
		if int64(st.Requests) >= n || time.Now().After(end) {
			return st
		}
		time.Sleep(time.Millisecond)
	}
}

func TestStatsBytesAndSavedRevalidated(t *testing.T) {
	h := newHarness(t, nil)
	h.api.fn = etagHandler("first-body")
	c := h.client()
	target := "https://api.github.com/repos/o/r/issues"
	for i := 0; i < 2; i++ {
		if r, b := h.do(c, clientRead, "GET", target, ""); r.StatusCode != 200 || b != "first-body" {
			t.Fatalf("request %d: %d %q", i, r.StatusCode, b)
		}
	}
	st := statsAfter(h, "reader", 2)
	if st.Requests != 2 || st.Cache["miss"] != 1 || st.Cache["revalidated"] != 1 {
		t.Fatalf("counts: %+v", st)
	}
	if st.CacheBytes["miss"] != 10 || st.CacheBytes["revalidated"] != 10 || st.BytesSaved != 10 {
		t.Fatalf("bytes: %+v", st)
	}
}

func TestStatsBytesAndSavedFresh(t *testing.T) {
	h := newHarnessOpt(t, func(c *config.Config) { c.FreshForMS = 60000 }, nil)
	h.api.fn = etagHandler("first-body")
	c := h.client()
	target := "https://api.github.com/repos/o/r/issues"
	for i := 0; i < 2; i++ {
		if r, b := h.do(c, clientRead, "GET", target, ""); r.StatusCode != 200 || b != "first-body" {
			t.Fatalf("request %d: %d %q", i, r.StatusCode, b)
		}
	}
	st := statsAfter(h, "reader", 2)
	if st.Cache["miss"] != 1 || st.Cache["fresh"] != 1 || st.UpstreamCalls != 1 {
		t.Fatalf("counts: %+v", st)
	}
	if st.CacheBytes["miss"] != 10 || st.CacheBytes["fresh"] != 10 || st.BytesSaved != 10 {
		t.Fatalf("bytes: %+v", st)
	}
}

func TestStatsBytesAndSavedStale(t *testing.T) {
	h := newHarness(t, nil)
	var down bool
	h.api.fn = func(w http.ResponseWriter, r *http.Request) {
		if down {
			w.WriteHeader(503)
			return
		}
		etagHandler("cached-body")(w, r)
	}
	c := h.client()
	target := "https://api.github.com/repos/o/r/issues"
	h.do(c, clientRead, "GET", target, "")
	down = true
	if r, b := h.do(c, clientRead, "GET", target, ""); r.StatusCode != 200 || b != "cached-body" {
		t.Fatalf("stale: %d %q", r.StatusCode, b)
	}
	st := statsAfter(h, "reader", 2)
	if st.Cache["miss"] != 1 || st.Cache["stale"] != 1 || st.UpstreamCalls != 2 {
		t.Fatalf("counts: %+v", st)
	}
	if st.CacheBytes["miss"] != 11 || st.CacheBytes["stale"] != 11 || st.BytesSaved != 11 {
		t.Fatalf("bytes: %+v", st)
	}
}

func TestStatsBytesAndSavedCoalesced(t *testing.T) {
	h := newHarness(t, nil)
	const body = "shared-body"
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	h.api.fn = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/warm" {
			return
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("ETag", `"v1"`)
		io.WriteString(w, body)
	}
	c1, c2 := h.client(), h.client()
	h.do(c1, clientRead, "GET", "https://api.github.com/warm", "")
	h.do(c2, clientRead, "GET", "https://api.github.com/warm", "")
	h.srv.stats = newStats()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, c := range []*http.Client{c1, c2} {
		wg.Add(1)
		go func(c *http.Client) {
			defer wg.Done()
			<-start
			if r, b := h.do(c, clientRead, "GET", "https://api.github.com/repos/o/r/pulls", ""); r.StatusCode != 200 || b != body {
				t.Errorf("response: %d %q", r.StatusCode, b)
			}
		}(c)
	}
	close(start)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("upstream was never reached")
	}
	time.Sleep(200 * time.Millisecond) // let the second request join the first flight
	close(release)
	wg.Wait()
	st := statsAfter(h, "reader", 2)
	if st.Cache["miss"] != 1 || st.Cache["coalesced"] != 1 || st.UpstreamCalls != 1 {
		t.Fatalf("counts: %+v", st)
	}
	if st.CacheBytes["miss"] != int64(len(body)) || st.CacheBytes["coalesced"] != int64(len(body)) || st.BytesSaved != int64(len(body)) {
		t.Fatalf("bytes: %+v", st)
	}
}

func TestStatsBypassReasons(t *testing.T) {
	t.Run("write", func(t *testing.T) {
		h := newHarness(t, nil)
		h.api.fn = func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }
		c := h.client()
		r, b := h.do(c, clientWrite, "POST", "https://api.github.com/repos/o/r/issues", `{}`)
		if r.StatusCode != 200 || b != "ok" || r.Header.Get("X-Ghgate-Cache") != "bypass" {
			t.Fatalf("response: %d %q %q", r.StatusCode, b, r.Header.Get("X-Ghgate-Cache"))
		}
		st := statsAfter(h, "writer", 1)
		if st.Cache["bypass"] != 1 || st.CacheBytes["bypass"] != 2 || st.BypassReasons["write"] != 1 || st.BytesSaved != 0 {
			t.Fatalf("stats: %+v", st)
		}
	})

	t.Run("graphql_query", func(t *testing.T) {
		h := newHarness(t, nil)
		h.api.fn = func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"data":{}}`) }
		c := h.client()
		r, b := h.do(c, clientWrite, "POST", "https://api.github.com/graphql", `{"query":"query { viewer { login } }"}`)
		if r.StatusCode != 200 || r.Header.Get("X-Ghgate-Cache") != "bypass" {
			t.Fatalf("response: %d %q", r.StatusCode, r.Header.Get("X-Ghgate-Cache"))
		}
		st := statsAfter(h, "writer", 1)
		if st.Cache["bypass"] != 1 || st.CacheBytes["bypass"] != int64(len(b)) || st.BypassReasons["graphql_query"] != 1 {
			t.Fatalf("stats: %+v", st)
		}
	})

	t.Run("web", func(t *testing.T) {
		h := newHarness(t, nil)
		h.web.fn = func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "refs") }
		c := h.client()
		r, b := h.do(c, clientWrite, "GET", "https://github.com/o/r.git/info/refs?service=git-upload-pack", "")
		if r.StatusCode != 200 || b != "refs" || r.Header.Get("X-Ghgate-Cache") != "bypass" {
			t.Fatalf("response: %d %q %q", r.StatusCode, b, r.Header.Get("X-Ghgate-Cache"))
		}
		st := statsAfter(h, "writer", 1)
		if st.Cache["bypass"] != 1 || st.CacheBytes["bypass"] != 4 || st.BypassReasons["web"] != 1 {
			t.Fatalf("stats: %+v", st)
		}
	})

	t.Run("read_only", func(t *testing.T) {
		h := newHarness(t, nil)
		c := h.client()
		r, b := h.do(c, clientRead, "POST", "https://api.github.com/repos/o/r/issues", `{}`)
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("response: %d %q", r.StatusCode, r.Header.Get("X-Ghgate-Cache"))
		}
		st := statsAfter(h, "reader", 1)
		if st.Cache["bypass"] != 1 || st.CacheBytes["bypass"] != int64(len(b)) || st.BypassReasons["read_only"] != 1 || st.Refusals != 1 || st.UpstreamCalls != 0 {
			t.Fatalf("stats: %+v", st)
		}
	})
}
