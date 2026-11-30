// Package budgetevent publishes "gh.budget.reset" on the homelab event bus when a rate-limit bucket that ghgate
// refused calls for has reset, so a waiting agent is woken by the event instead of sleeping on a timer.
//
// It posts to the bus ingress (POST <url>/publish/<source>): the body is the payload, X-Events-Subject names the
// subject, X-Events-Signature is "sha256=" + the HMAC-SHA256 of the body under the source's own secret.
// A failed post is logged by the caller's logger and dropped: the bus is a convenience, never a gate.
package budgetevent

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const DefaultSubject = "gh.budget.reset"

// Settle is how long after GitHub's reset instant the event is sent, so the new window is really open.
const Settle = 2 * time.Second

type Notifier struct {
	URL, Source, Subject string
	Secret               []byte
	HC                   *http.Client
	Log                  func(msg string, args ...any)
	Now                  func() time.Time
	After                func(d time.Duration, f func())

	mu      sync.Mutex
	pending map[string]int64
}

// Exhausted notes that `resource` of credential `cred` is refusing calls until `reset` (unix seconds). One event
// per bucket and window, however many calls were refused.
func (n *Notifier) Exhausted(cred, resource string, reset int64) {
	if n == nil {
		return
	}
	key := cred + "/" + resource
	n.mu.Lock()
	if n.pending == nil {
		n.pending = map[string]int64{}
	}
	if n.pending[key] == reset {
		n.mu.Unlock()
		return
	}
	n.pending[key] = reset
	n.mu.Unlock()
	now := time.Now
	if n.Now != nil {
		now = n.Now
	}
	after := func(d time.Duration, f func()) { time.AfterFunc(d, f) }
	if n.After != nil {
		after = n.After
	}
	after(max(time.Unix(reset, 0).Sub(now()), 0)+Settle, func() {
		n.mu.Lock()
		if n.pending[key] == reset {
			delete(n.pending, key)
		}
		n.mu.Unlock()
		if err := n.publish(cred, resource, reset); err != nil && n.Log != nil {
			n.Log("budget event not published", "err", err.Error(), "resource", resource)
		}
	})
}

func (n *Notifier) publish(cred, resource string, reset int64) error {
	body, _ := json.Marshal(map[string]any{"resource": resource, "credential": cred, "reset": reset})
	mac := hmac.New(sha256.New, n.Secret)
	mac.Write(body)
	subject := n.Subject
	if subject == "" {
		subject = DefaultSubject
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(n.URL, "/")+"/publish/"+n.Source, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Events-Subject", subject)
	req.Header.Set("X-Events-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("Content-Type", "application/json")
	hc := n.HC
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 1<<10))
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("ingress answered %d", res.StatusCode)
	}
	return nil
}
