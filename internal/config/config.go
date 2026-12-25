// Package config loads and validates ghgate's JSON configuration.
package config

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type Client struct {
	Name        string `json:"name"`
	TokenSHA256 string `json:"token_sha256"`
	CanWrite    bool   `json:"can_write"`
	// Repos limits the client to these repositories ("owner/name", or "owner/*" for every repository of an
	// owner). Empty means no limit. A limited client gets 403 for anything that does not name an allowed repository.
	Repos []string `json:"repos,omitempty"`
	// Perms narrows the installation tokens minted for this client's writes and for /v1/token
	// (GitHub permission name -> read|write|admin). Only an App write credential can honour it.
	Perms map[string]string `json:"perms,omitempty"`
	// AppWrite sends this client's writes through scoped_write (the App) although it has no repos or perms, so an
	// unlimited client can draw on the App's own rate limit. Requests only a user can make (/user, /notifications,
	// GraphQL viewer) still use the write credential. Needs scoped_write and default_owner.
	AppWrite bool `json:"app_write,omitempty"`
	// CreatePrivate names the user this limited client may create private repositories for (POST /user/repos, made
	// with the write PAT, whose user it must be). A created repository joins the client's repos and is kept in
	// state_dir/created-repos.json.
	CreatePrivate string `json:"create_private,omitempty"`
}

type App struct {
	ID      int64  `json:"id"`
	KeyFile string `json:"key_file,omitempty"`
	KeyEnv  string `json:"key_env,omitempty"`
}

// Events is the bus ingress (POST <url>/publish/<source>); the HMAC secret is read from the env var named by SecretEnv.
type Events struct {
	URL       string `json:"url"`
	Source    string `json:"source"`
	SecretEnv string `json:"secret_env"`
	Subject   string `json:"subject,omitempty"`
}

type Cred struct {
	PatFile string `json:"pat_file,omitempty"`
	PatEnv  string `json:"pat_env,omitempty"`
	App     *App   `json:"app,omitempty"`
}

type Config struct {
	Listen         string   `json:"listen"`
	Admin          string   `json:"admin"`
	StateDir       string   `json:"state_dir"`
	InterceptHosts []string `json:"intercept_hosts"`
	TunnelOthers   *bool    `json:"tunnel_others"`
	Clients        []Client `json:"clients"`
	Read           *Cred    `json:"read"`
	Write          *Cred    `json:"write"`
	// ScopedWrite is the App credential for clients that carry repos or perms; the rest use Write (a PAT may stay
	// there for clients that need user-scoped endpoints). Omitted: those clients use Write too.
	ScopedWrite  *Cred  `json:"scoped_write"`
	CacheMB      int    `json:"cache_mb"`
	MaxEntryMB   int    `json:"max_entry_mb"`
	MaxBuffers   int    `json:"max_inflight_buffers"`
	DefaultOwner string `json:"default_owner"`
	FreshForMS   int    `json:"fresh_for_ms"`
	Floor        int    `json:"floor"`
	WriteFloor   int    `json:"write_floor"`
	// Events publishes "gh.budget.reset" on the homelab event bus when a bucket ghgate refused calls for has reset.
	Events *Events `json:"events,omitempty"`
	// UpstreamAPI and UpstreamWeb override where api.github.com and github.com
	// are really reached; tests point them at httptest servers.
	UpstreamAPI string `json:"upstream_api"`
	UpstreamWeb string `json:"upstream_web"`
}

func (c *Config) TunnelOthersOn() bool { return c.TunnelOthers != nil && *c.TunnelOthers }

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := c.Normalize(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Normalize fills defaults and validates.
func (c *Config) Normalize() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8899"
	}
	if c.Admin == "" {
		c.Admin = "127.0.0.1:8898"
	}
	if c.StateDir == "" {
		c.StateDir = "state"
	}
	if len(c.InterceptHosts) == 0 {
		c.InterceptHosts = []string{"api.github.com", "github.com"}
	}
	for i, h := range c.InterceptHosts {
		c.InterceptHosts[i] = strings.ToLower(strings.TrimSpace(h))
	}
	if c.CacheMB <= 0 {
		c.CacheMB = 256
	}
	if c.MaxEntryMB <= 0 {
		c.MaxEntryMB = 8
	}
	if c.MaxBuffers <= 0 {
		c.MaxBuffers = 64
	}
	c.DefaultOwner = strings.ToLower(strings.TrimSpace(c.DefaultOwner))
	if c.Floor == 0 {
		c.Floor = 300
	}
	if c.WriteFloor == 0 {
		c.WriteFloor = 50
	}
	if c.Write == nil && c.Read == nil {
		return errors.New("config: at least one of read or write credentials is required")
	}
	if c.Write == nil {
		c.Write = c.Read
	}
	if c.Read == nil {
		c.Read = c.Write
	}
	creds := []*Cred{c.Read, c.Write}
	if c.ScopedWrite != nil {
		creds = append(creds, c.ScopedWrite)
		if c.ScopedWrite.App == nil {
			return errors.New("config: scoped_write must be an app")
		}
	}
	for _, cr := range creds {
		if err := cr.validate(); err != nil {
			return err
		}
	}
	scoped := c.Write
	if c.ScopedWrite != nil {
		scoped = c.ScopedWrite
	}
	if len(c.Clients) == 0 {
		return errors.New("config: at least one client is required")
	}
	for i, cl := range c.Clients {
		b, err := hex.DecodeString(cl.TokenSHA256)
		if cl.Name == "" || err != nil || len(b) != 32 {
			return fmt.Errorf("config: client %q needs a name and a 64-hex token_sha256", cl.Name)
		}
		for j, r := range cl.Repos {
			r = strings.ToLower(strings.TrimSpace(r))
			if !repoPat.MatchString(r) {
				return fmt.Errorf("config: client %q: repo %q must be owner/name or owner/*", cl.Name, r)
			}
			c.Clients[i].Repos[j] = r
		}
		for k, v := range cl.Perms {
			if !permName.MatchString(k) || (v != "read" && v != "write" && v != "admin") {
				return fmt.Errorf("config: client %q: permission %q:%q must be a GitHub permission name with read, write or admin", cl.Name, k, v)
			}
		}
		if cl.AppWrite && (c.ScopedWrite == nil || c.DefaultOwner == "") {
			return fmt.Errorf("config: client %q has app_write, which needs scoped_write and default_owner", cl.Name)
		}
		if cl.CreatePrivate != "" {
			o := strings.ToLower(strings.TrimSpace(cl.CreatePrivate))
			if !ownerPat.MatchString(o) || !cl.CanWrite || len(cl.Repos) == 0 || c.Write.App != nil {
				return fmt.Errorf("config: client %q: create_private must be a user name and needs can_write, repos and a PAT write credential", cl.Name)
			}
			c.Clients[i].CreatePrivate = o
		}
		if len(cl.Perms) > 0 && scoped.App == nil {
			return fmt.Errorf("config: client %q has perms, which only an App write credential can honour", cl.Name)
		}
	}
	return nil
}

var (
	repoPat  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*/([a-z0-9._-]+|\*)$`)
	ownerPat = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	permName = regexp.MustCompile(`^[a-z_]+$`)
)

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (cr *Cred) validate() error {
	n := 0
	for _, set := range []bool{cr.PatFile != "", cr.PatEnv != "", cr.App != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("config: a credential needs exactly one of pat_file, pat_env or app")
	}
	if cr.PatEnv != "" && !envName.MatchString(cr.PatEnv) {
		return errors.New("config: pat_env must be an environment variable name")
	}
	if cr.App == nil {
		return nil
	}
	if cr.App.ID == 0 {
		return errors.New("config: app needs id")
	}
	if (cr.App.KeyFile == "") == (cr.App.KeyEnv == "") {
		return errors.New("config: app needs exactly one of key_file or key_env")
	}
	if cr.App.KeyEnv != "" && !envName.MatchString(cr.App.KeyEnv) {
		return errors.New("config: key_env must be an environment variable name")
	}
	return nil
}
