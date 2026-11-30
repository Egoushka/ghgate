package proxy

import (
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
)

// A cached read is served stale, with its age, while GitHub answers 503 or 403 with a reset; a write is refused, never faked.
func TestStaleReadWhenUpstreamDown(t *testing.T) {
	for name, down := range map[string]func(http.ResponseWriter){
		"503":       func(w http.ResponseWriter) { w.WriteHeader(503) },
		"403-reset": func(w http.ResponseWriter) { w.Header().Set("X-RateLimit-Remaining", "0"); w.WriteHeader(403) },
		"429-retry": func(w http.ResponseWriter) { w.Header().Set("Retry-After", "60"); w.WriteHeader(429) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			var out atomic.Bool
			h.api.fn = func(w http.ResponseWriter, r *http.Request) {
				if out.Load() {
					down(w)
					return
				}
				etagHandler("cached-body")(w, r)
			}
			c := h.client()
			if _, b := h.do(c, clientRead, "GET", "https://api.github.com/repos/o/r/issues", ""); b != "cached-body" {
				t.Fatalf("warm: %q", b)
			}
			out.Store(true)
			r, b := h.do(c, clientRead, "GET", "https://api.github.com/repos/o/r/issues", "")
			if r.StatusCode != 200 || b != "cached-body" || r.Header.Get("X-Ghgate-Cache") != "stale" || r.Header.Get("X-Ghgate-Stale") != "true" {
				t.Fatalf("stale read: %d %q %q", r.StatusCode, b, r.Header.Get("X-Ghgate-Cache"))
			}
			if _, err := strconv.Atoi(r.Header.Get("X-Ghgate-Stale-Age")); err != nil {
				t.Fatalf("no age: %q", r.Header.Get("X-Ghgate-Stale-Age"))
			}
			// no cached copy: the failure passes through
			r2, _ := h.do(c, clientRead, "GET", "https://api.github.com/repos/o/r/pulls", "")
			if r2.StatusCode == 200 {
				t.Fatalf("uncached read served 200")
			}
			// a write is never answered from the cache
			rw, bw := h.do(c, clientWrite, "POST", "https://api.github.com/repos/o/r/issues", `{"title":"x"}`)
			if rw.StatusCode == 200 || rw.StatusCode == 201 || rw.Header.Get("X-Ghgate-Stale") != "" {
				t.Fatalf("write faked: %d %q", rw.StatusCode, bw)
			}
		})
	}
	_ = io.EOF
}
