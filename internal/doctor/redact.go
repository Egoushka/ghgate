package doctor

import (
	"os"
	"regexp"
	"sort"
	"strings"
)

var (
	pemBlock   = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]+-----.*?(-----END [A-Z ]+-----|$)`)
	urlCreds   = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`)
	knownToken = regexp.MustCompile(`\b(?:gh[pousr]_|github_pat_|glpat-|sk-|xox[abprs]-|AKIA)[A-Za-z0-9_-]{8,}`)
	bearer     = regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}`)
	// A long unbroken run of token characters that mixes digits with letters, or is hex or base64, is treated as a secret.
	longRun    = regexp.MustCompile(`[A-Za-z0-9_+/=-]{32,}`)
	privateIP  = regexp.MustCompile(`\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2})\b`)
	privateDNS = regexp.MustCompile(`(?i)\b(?:[a-z0-9_-]+\.)*[a-z0-9_-]+\.(?:lab|ts\.net|local|lan|internal|home\.arpa|corp|intranet)\b`)
)

// Redactor removes what must not appear in a pasted report.
type Redactor struct {
	home    string
	literal []string // exact secret values, host names
}

// NewRedactor collects the exact values to remove: every environment variable whose name looks like a secret, plus extra.
func NewRedactor(home string, environ []string, extra ...string) *Redactor {
	r := &Redactor{home: strings.TrimRight(home, "/")}
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if ok && v != "" && secretName(k) {
			r.literal = append(r.literal, v)
		}
	}
	for _, v := range extra {
		if v != "" {
			r.literal = append(r.literal, v)
		}
	}
	if h, err := os.Hostname(); err == nil && h != "" && h != "localhost" {
		r.literal = append(r.literal, h)
	}
	sort.Slice(r.literal, func(i, j int) bool { return len(r.literal[i]) > len(r.literal[j]) })
	return r
}

// Add registers another exact value to remove (for example a file's contents read during a check).
func (r *Redactor) Add(v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	r.literal = append(r.literal, v)
	sort.Slice(r.literal, func(i, j int) bool { return len(r.literal[i]) > len(r.literal[j]) })
}

func secretName(k string) bool {
	k = strings.ToUpper(k)
	for _, w := range []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "PRIVATE"} {
		if strings.Contains(k, w) {
			return true
		}
	}
	for _, part := range strings.Split(k, "_") {
		if part == "KEY" || part == "PAT" || part == "AUTH" {
			return true
		}
	}
	return false
}

// String redacts one piece of text.
func (r *Redactor) String(s string) string {
	if r.home != "" && r.home != "/" {
		s = strings.ReplaceAll(s, r.home, "~")
	}
	for _, v := range r.literal {
		s = strings.ReplaceAll(s, v, "<redacted>")
	}
	s = pemBlock.ReplaceAllString(s, "<redacted>")
	s = urlCreds.ReplaceAllString(s, "${1}<redacted>@")
	s = knownToken.ReplaceAllString(s, "<redacted>")
	s = bearer.ReplaceAllString(s, "$1 <redacted>")
	s = longRun.ReplaceAllStringFunc(s, func(m string) string {
		if strings.ContainsAny(m[:1], "/~.") {
			return m // a file path, not a secret
		}
		return "<redacted>"
	})
	s = privateIP.ReplaceAllString(s, "<private-address>")
	s = privateDNS.ReplaceAllString(s, "<private-host>")
	return s
}

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }
