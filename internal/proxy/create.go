package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// createReq is everything a client may say about a repository it creates. The upstream body is built again from
// it, so a field that is not here, or a duplicate key, never reaches GitHub.
type createReq struct {
	Name        string `json:"name"`
	Private     bool   `json:"private"`
	Description string `json:"description,omitempty"`
	AutoInit    bool   `json:"auto_init,omitempty"`
}

var newRepoName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// createsRepo reports whether r is the one request create_private adds to a limited client.
func createsRepo(cl *client, r *http.Request) bool {
	return cl.create != "" && r.Method == http.MethodPost && r.URL.Path == "/user/repos"
}

// handleCreate creates a private repository for a limited client with the write credential (an installation token
// cannot create one for a user) and adds it to that client's repositories.
func (s *Server) handleCreate(w *statusWriter, r *http.Request, cl *client, t target, rc *rec) {
	rc.outcome = "bypass"
	rc.bypass = "create"
	var in createReq
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	dec.DisallowUnknownFields()
	err := dec.Decode(&in)
	if err == nil {
		if _, more := dec.Token(); !errors.Is(more, io.EOF) {
			err = errors.New("trailing data")
		}
	}
	if err != nil || !in.Private || !newRepoName.MatchString(in.Name) || strings.Trim(in.Name, ".") == "" {
		s.refuse(w, rc, http.StatusBadRequest, "ghgate: this client creates private repositories only: {\"name\":\"...\",\"private\":true} and optionally description and auto_init")
		return
	}
	// A client that hangs up must not leave a repository nobody recorded.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	tok, label, err := s.write.Token(ctx, cl.create)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"message": "ghgate: write credential unavailable"})
		return
	}
	if _, ok := s.floor.Check(label, "core", s.cfg.WriteFloor, time.Now()); !ok {
		s.refuse(w, rc, http.StatusTooManyRequests, "ghgate: the core rate limit of the write credential is at its floor")
		return
	}
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.base+"/user/repos", bytes.NewReader(body))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"message": "ghgate: bad request"})
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+tok)
	setUA(req.Header)
	t0 := time.Now()
	resp, err := s.hc.Do(req)
	rc.calls++
	rc.upMS = time.Since(t0).Milliseconds()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"message": "ghgate: upstream request failed"})
		return
	}
	defer resp.Body.Close()
	s.floor.Observe(label, resp.Header)
	// The answer is reduced to these fields: GitHub's own may carry temp_clone_token.
	var out struct {
		Message string `json:"message,omitempty"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors,omitempty"`
		ID       int64  `json:"id,omitempty"`
		NodeID   string `json:"node_id,omitempty"`
		FullName string `json:"full_name,omitempty"`
		Private  bool   `json:"private"`
		HTMLURL  string `json:"html_url,omitempty"`
		CloneURL string `json:"clone_url,omitempty"`
	}
	derr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	if resp.StatusCode != http.StatusCreated {
		msg := "GitHub: " + out.Message
		for _, e := range out.Errors {
			msg += " " + e.Message
		}
		writeJSON(w, resp.StatusCode, map[string]string{"message": msg})
		return
	}
	owner, name, _ := strings.Cut(strings.ToLower(out.FullName), "/")
	if derr != nil || !out.Private || owner != cl.create || !newRepoName.MatchString(name) {
		writeJSON(w, http.StatusBadGateway, map[string]string{"message": "ghgate: GitHub's answer is not a private repository of " + cl.create + "; it was not added to this client"})
		return
	}
	if err := s.rememberCreated(cl, owner+"/"+name); err != nil {
		s.log.Error("created repository not saved: it is refused again after a restart", "client", cl.name, "err", err)
	}
	s.cache.InvalidateAll()
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) createdPath() string { return filepath.Join(s.cfg.StateDir, "created-repos.json") }

func (s *Server) readCreated() (map[string][]string, error) {
	all := map[string][]string{}
	b, err := os.ReadFile(s.createdPath())
	if errors.Is(err, os.ErrNotExist) {
		return all, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &all)
	}
	return all, err
}

// loadCreated gives each client with create_private the repositories it created under that owner.
func (s *Server) loadCreated() error {
	all, err := s.readCreated()
	if err != nil {
		// Never a reason to keep every client out: set the file aside and go on with the configured repositories.
		s.log.Error("created-repos.json is unreadable: created repositories are refused", "err", err, "kept_as", s.createdPath()+".bad")
		return os.Rename(s.createdPath(), s.createdPath()+".bad")
	}
	for i := range s.clients {
		cl := &s.clients[i]
		for _, full := range all[cl.name] {
			if o, n, _ := strings.Cut(full, "/"); cl.create != "" && o == cl.create && newRepoName.MatchString(n) {
				cl.scope.add(full)
			}
		}
	}
	return nil
}

func (s *Server) rememberCreated(cl *client, full string) error {
	s.createdMu.Lock()
	defer s.createdMu.Unlock()
	cl.scope.add(full)
	all, err := s.readCreated()
	if err != nil {
		return err
	}
	all[cl.name] = append(all[cl.name], full)
	sort.Strings(all[cl.name])
	b, _ := json.MarshalIndent(all, "", "  ")
	tmp := s.createdPath() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, s.createdPath())
}
