package floor

import (
	"net/http"
	"testing"
	"time"
)

func hdr(rem, limit, reset, res string) http.Header {
	h := http.Header{}
	h.Set("X-RateLimit-Remaining", rem)
	h.Set("X-RateLimit-Limit", limit)
	h.Set("X-RateLimit-Reset", reset)
	h.Set("X-RateLimit-Resource", res)
	return h
}

func TestFloorScalesToSmallBuckets(t *testing.T) {
	tr := New()
	now := time.Unix(1000, 0)
	tr.Observe("app", hdr("27", "30", "2000", "search"))
	if _, ok := tr.Check("app", "search", 300, now); !ok {
		t.Fatal("search with 27 of 30 left must pass a 300 floor")
	}
	tr.Observe("app", hdr("2", "30", "2000", "search"))
	if _, ok := tr.Check("app", "search", 300, now); ok {
		t.Fatal("search with 2 of 30 left must be refused")
	}
	tr.Observe("app", hdr("299", "5000", "2000", "core"))
	if _, ok := tr.Check("app", "core", 300, now); ok {
		t.Fatal("core keeps the full floor")
	}
}
