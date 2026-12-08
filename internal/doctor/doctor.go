// Package doctor prints one paste-able markdown report of how ghgate is installed and configured, for a bug report.
// It reads local files and the environment and opens no connection except to this machine's own listeners. It never
// prints a setting's value: the whole report passes through a Redactor before it is written.
package doctor

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Egoushka/ghgate/internal/config"
	"github.com/Egoushka/ghgate/internal/creds"
)

// Options carries everything Run reads from outside, so a test can plant its own.
type Options struct {
	Out        io.Writer
	ConfigPath string
	Version    string
	Commit     string
	Environ    []string
	Home       string
	// Health asks the running ghgate on the admin address whether it is healthy.
	Health func(admin string) error
}

type check struct {
	name string
	err  error
	note string
}

// Run writes the report and returns the exit code: 0 when every check passed, 1 when one failed.
func Run(o Options) int {
	if o.Environ == nil {
		o.Environ = os.Environ()
	}
	env := envLookup(o.Environ)
	red := NewRedactor(o.Home, o.Environ)

	var checks []check
	var conf []string

	cfg, cerr := config.Load(o.ConfigPath)
	_, statErr := os.Stat(o.ConfigPath)
	conf = append(conf, fmt.Sprintf("- config file: %s", yesNo(statErr == nil, "found", "not found")))
	checks = append(checks, check{name: "config loads and validates", err: cerr, note: "ok"})
	if cfg != nil {
		conf = append(conf, settings(cfg)...)
		for _, c := range []struct {
			name string
			cr   *config.Cred
		}{{"read", cfg.Read}, {"write", cfg.Write}, {"scoped_write", cfg.ScopedWrite}} {
			if c.cr == nil || (c.name == "write" && cfg.Write == cfg.Read) {
				continue
			}
			err := credential(c.cr, env, red)
			checks = append(checks, check{name: c.name + " credential resolves", err: err, note: credKind(c.cr)})
		}
		checks = append(checks, check{name: "state_dir usable", err: stateDir(cfg.StateDir), note: "private, or creatable"})
		running := o.Health != nil && o.Health(cfg.Admin) == nil
		checks = append(checks, check{name: "listen address free or ghgate running", err: addr(cfg.Listen, running), note: yesNo(running, "ghgate is answering on admin", "free")})
		checks = append(checks, check{name: "admin address free or ghgate running", err: addr(cfg.Admin, running), note: yesNo(running, "ghgate is answering on admin", "free")})
	}

	// Tool and Platform come from the binary itself, never from the user's files or environment, so they are written as is
	// (a pseudo-version would otherwise look like a token).
	fmt.Fprintf(o.Out, "## Tool\n\n- name: ghgate\n- version: %s\n- commit: %s\n\n", orUnknown(o.Version), orUnknown(short(o.Commit)))
	fmt.Fprintf(o.Out, "## Platform\n\n- os: %s\n- arch: %s\n- runtime: %s\n\n", runtime.GOOS, runtime.GOARCH, runtime.Version())
	var b bytes.Buffer
	fmt.Fprintf(&b, "## Configuration\n\nNames and whether set; values are never printed.\n\n%s\n\n", strings.Join(conf, "\n"))
	fmt.Fprintf(&b, "## Checks\n\n")
	failed := false
	for _, c := range checks {
		if c.err != nil {
			failed = true
			fmt.Fprintf(&b, "- fail: %s: %s\n", c.name, oneLine(c.err.Error()))
		} else {
			fmt.Fprintf(&b, "- ok: %s: %s\n", c.name, c.note)
		}
	}
	io.WriteString(o.Out, red.String(b.String()))
	if failed {
		return 1
	}
	return 0
}

func settings(c *config.Config) []string {
	set := func(name string, on bool) string { return fmt.Sprintf("- %s: %s", name, yesNo(on, "set", "unset")) }
	return []string{
		set("listen", c.Listen != ""), set("admin", c.Admin != ""), set("state_dir", c.StateDir != ""),
		set("intercept_hosts", len(c.InterceptHosts) > 0), set("tunnel_others", c.TunnelOthersOn()),
		set("default_owner", c.DefaultOwner != ""), set("clients", len(c.Clients) > 0),
		fmt.Sprintf("- read: %s", credKind(c.Read)), fmt.Sprintf("- write: %s", credKind(c.Write)),
		fmt.Sprintf("- scoped_write: %s", credKind(c.ScopedWrite)),
		set("events", c.Events != nil), set("upstream_api", c.UpstreamAPI != ""), set("upstream_web", c.UpstreamWeb != ""),
	}
}

func credKind(c *config.Cred) string {
	switch {
	case c == nil:
		return "unset"
	case c.PatEnv != "":
		return "set (pat_env)"
	case c.PatFile != "":
		return "set (pat_file)"
	case c.App != nil && c.App.KeyEnv != "":
		return "set (app, key_env)"
	case c.App != nil:
		return "set (app, key_file)"
	}
	return "unset"
}

// credential proves the secret is reachable without printing it, and teaches the redactor its value.
func credential(c *config.Cred, env func(string) string, red *Redactor) error {
	switch {
	case c.PatEnv != "":
		v := env(c.PatEnv)
		red.Add(v)
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("the environment variable named by pat_env is not set or empty")
		}
	case c.PatFile != "":
		b, err := os.ReadFile(c.PatFile)
		red.Add(string(b))
		if err != nil {
			return fmt.Errorf("pat_file cannot be read: %w", unwrap(err))
		}
		if strings.TrimSpace(string(b)) == "" {
			return errors.New("pat_file is empty")
		}
	case c.App != nil && c.App.KeyEnv != "":
		v := env(c.App.KeyEnv)
		red.Add(v)
		if strings.TrimSpace(v) == "" {
			return errors.New("the environment variable named by key_env is not set or empty")
		}
		pem := strings.TrimSpace(v)
		if !strings.Contains(pem, "-----BEGIN") {
			dec, err := base64.StdEncoding.DecodeString(pem)
			if err != nil {
				return errors.New("key_env is neither PEM nor base64")
			}
			pem = string(dec)
		}
		if _, err := creds.ParseKey([]byte(pem)); err != nil {
			return errors.New("key_env does not hold a usable App private key")
		}
	case c.App != nil:
		b, err := os.ReadFile(c.App.KeyFile)
		red.Add(string(b))
		if err != nil {
			return fmt.Errorf("app key_file cannot be read: %w", unwrap(err))
		}
		if _, err := creds.ParseKey(b); err != nil {
			return errors.New("key_file does not hold a usable App private key")
		}
	}
	return nil
}

func stateDir(dir string) error {
	fi, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		parent := filepath.Dir(dir)
		f, terr := os.CreateTemp(parent, ".ghgate-doctor-*")
		if terr != nil {
			return fmt.Errorf("state_dir does not exist and cannot be created: %w", unwrap(terr))
		}
		name := f.Name()
		f.Close()
		os.Remove(name)
		return nil
	}
	if err != nil {
		return unwrap(err)
	}
	if !fi.IsDir() {
		return errors.New("state_dir is not a directory")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("state_dir has mode %o; it must not be group- or world-accessible", fi.Mode().Perm())
	}
	return nil
}

func addr(a string, running bool) error {
	l, err := net.Listen("tcp", a)
	if err == nil {
		l.Close()
		return nil
	}
	if running {
		return nil
	}
	return fmt.Errorf("cannot listen: %w", unwrap(err))
}

// unwrap drops the path-bearing wrapper from an *os.PathError so a message names the problem, not the file.
func unwrap(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		return oe.Err
	}
	return err
}

func envLookup(environ []string) func(string) string {
	m := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return func(k string) string { return m[k] }
}

func yesNo(c bool, y, n string) string {
	if c {
		return y
	}
	return n
}

func orUnknown(s string) string { return yesNo(s != "", s, "unknown") }

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
