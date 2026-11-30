package budgetevent

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPublishesOnceAfterReset(t *testing.T) {
	got := make(chan [3]string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- [3]string{r.URL.Path, r.Header.Get("X-Events-Subject"), r.Header.Get("X-Events-Signature") + "|" + string(b)}
	}))
	defer srv.Close()
	var delay time.Duration
	timers := 0
	var fire func()
	now := time.Unix(1000, 0)
	n := &Notifier{URL: srv.URL, Source: "ghgate", Secret: []byte("s3"), Now: func() time.Time { return now },
		After: func(d time.Duration, f func()) { timers++; delay, fire = d, f }}
	n.Exhausted("pat", "core", 1060)
	if delay != 60*time.Second+Settle {
		t.Fatalf("delay %v", delay)
	}
	n.Exhausted("pat", "core", 1060) // a second refusal in the same window: no second timer
	if timers != 1 || len(got) != 0 {
		t.Fatal("published before the reset")
	}
	fire()
	r := <-got
	mac := hmac.New(sha256.New, []byte("s3"))
	body := `{"credential":"pat","reset":1060,"resource":"core"}`
	mac.Write([]byte(body))
	if r[0] != "/publish/ghgate" || r[1] != "gh.budget.reset" || r[2] != "sha256="+hex.EncodeToString(mac.Sum(nil))+"|"+body {
		t.Fatalf("got %v", r)
	}
	n.Exhausted("pat", "core", 5000) // the next window is a new event
	if delay != 4000*time.Second+Settle {
		t.Fatalf("next window delay %v", delay)
	}
}

func TestNilNotifierAndBusDownAreHarmless(t *testing.T) {
	var n *Notifier
	n.Exhausted("a", "core", 1)
	var logged string
	m := &Notifier{URL: "http://127.0.0.1:1", Source: "ghgate", Log: func(msg string, _ ...any) { logged = msg },
		After: func(_ time.Duration, f func()) { f() }}
	m.Exhausted("a", "core", 1)
	if logged == "" {
		t.Fatal("a failed post is logged")
	}
}
