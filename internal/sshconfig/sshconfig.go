// Package sshconfig reads the service user's OpenSSH client configuration so
// hosts defined there can be imported as ShellGate connections. It implements
// the subset of ssh_config(5) that matters for connecting: Host patterns
// (wildcards and negation), Include, first-obtained-value-wins semantics,
// HostName/User/Port/IdentityFile/ProxyJump, ProxyCommand when it only relays
// through an HTTP / SOCKS5 proxy, and the common %-tokens.
// Match blocks are skipped; the file is never modified.
package sshconfig

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Host is the resolved configuration for one alias.
type Host struct {
	Alias         string   `json:"alias"`
	HostName      string   `json:"hostname"`
	Port          int      `json:"port"`
	User          string   `json:"user"`
	IdentityFiles []string `json:"identity_files,omitempty"` // expanded paths, in config order
	ProxyJump     string   `json:"proxy_jump,omitempty"`
	ProxyCommand  string   `json:"proxy_command,omitempty"` // shown so the user knows; only proxy relays are supported
	Proxy         string   `json:"proxy,omitempty"`         // HTTP / SOCKS5 proxy recognized in ProxyCommand (see ProxyFromCommand)
	Source        string   `json:"source"`                  // file the Host block came from
}

type block struct {
	patterns []string
	opts     map[string][]string // lowercased keyword -> values in order
	source   string
}

// Config is a parsed ssh_config with its included files.
type Config struct {
	blocks []block
}

// DefaultPath returns the config file of the current user.
func DefaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".ssh", "config")
}

// Load parses the file at path. A missing file yields an empty config.
func Load(path string) (*Config, error) {
	c := &Config{}
	if path == "" {
		return c, nil
	}
	if err := c.parseFile(path, 0); err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return nil, err
	}
	return c, nil
}

func (c *Config) parseFile(path string, depth int) error {
	if depth > 8 {
		return fmt.Errorf("ssh_config: Include nesting too deep at %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	// Options before the first Host line apply to every host.
	cur := &block{patterns: []string{"*"}, opts: map[string][]string{}, source: path}
	c.blocks = append(c.blocks, *cur)
	curIdx := len(c.blocks) - 1
	inMatch := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, vals := splitLine(line)
		if key == "" {
			continue
		}
		switch key {
		case "host":
			inMatch = false
			c.blocks = append(c.blocks, block{patterns: vals, opts: map[string][]string{}, source: path})
			curIdx = len(c.blocks) - 1
		case "match":
			// Conditional blocks depend on runtime state; skip their options.
			inMatch = true
		case "include":
			for _, pat := range vals {
				p := expandHome(pat)
				if !filepath.IsAbs(p) {
					p = filepath.Join(filepath.Dir(path), p)
				}
				matches, _ := filepath.Glob(p)
				for _, m := range matches {
					if err := c.parseFile(m, depth+1); err != nil && !os.IsNotExist(err) {
						return err
					}
				}
			}
		default:
			if inMatch {
				continue
			}
			b := &c.blocks[curIdx]
			b.opts[key] = append(b.opts[key], vals...)
		}
	}
	return sc.Err()
}

// splitLine separates "Keyword value" / "Keyword=value" into a lowercase key
// and its whitespace-separated (optionally quoted) values.
func splitLine(line string) (string, []string) {
	var key string
	rest := line
	if i := strings.IndexAny(line, " \t="); i >= 0 {
		key = strings.ToLower(line[:i])
		rest = strings.TrimLeft(line[i:], " \t=")
	} else {
		return strings.ToLower(line), nil
	}
	var vals []string
	for rest != "" {
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			break
		}
		if rest[0] == '"' {
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				vals = append(vals, rest[1:])
				break
			}
			vals = append(vals, rest[1:1+end])
			rest = rest[end+2:]
			continue
		}
		j := strings.IndexAny(rest, " \t")
		if j < 0 {
			vals = append(vals, rest)
			break
		}
		vals = append(vals, rest[:j])
		rest = rest[j:]
	}
	return key, vals
}

// Aliases lists concrete host aliases (no wildcards, no negations) in file order.
func (c *Config) Aliases() []string {
	seen := map[string]bool{}
	var out []string
	for _, b := range c.blocks {
		for _, p := range b.patterns {
			if strings.ContainsAny(p, "*?!") || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// Resolve computes the effective settings for an alias the way ssh does:
// blocks are scanned in order, the first value seen for a keyword wins, and
// IdentityFile entries accumulate.
func (c *Config) Resolve(alias string) Host {
	h := Host{Alias: alias, HostName: alias, Port: 22}
	seen := map[string]bool{}
	for _, b := range c.blocks {
		if !matchPatterns(b.patterns, alias) {
			continue
		}
		if !seen["_source"] && contains(b.patterns, alias) {
			h.Source = b.source
			seen["_source"] = true
		}
		for key, vals := range b.opts {
			if len(vals) == 0 {
				continue
			}
			switch key {
			case "identityfile":
				h.IdentityFiles = append(h.IdentityFiles, vals...)
				continue
			case "hostname", "user", "port", "proxyjump", "proxycommand":
				if seen[key] {
					continue
				}
				seen[key] = true
			default:
				continue
			}
			v := vals[0]
			switch key {
			case "hostname":
				h.HostName = v
			case "user":
				h.User = v
			case "port":
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					h.Port = n
				}
			case "proxyjump":
				h.ProxyJump = strings.Join(vals, ",")
			case "proxycommand":
				h.ProxyCommand = strings.Join(vals, " ")
			}
		}
	}
	if h.Source == "" && len(c.blocks) > 0 {
		h.Source = c.blocks[0].source
	}
	if h.User == "" {
		h.User = currentUser()
	}
	// In HostName, %h is the alias as typed; in IdentityFile it is the
	// resolved host name (same as ssh).
	h.HostName = expandTokens(h.HostName, alias, alias, h)
	if strings.EqualFold(h.ProxyJump, "none") {
		h.ProxyJump = ""
	}
	if strings.EqualFold(h.ProxyCommand, "none") {
		h.ProxyCommand = ""
	}
	if h.ProxyCommand != "" {
		h.Proxy, _ = ProxyFromCommand(h.ProxyCommand)
	}
	var files []string
	for _, f := range h.IdentityFiles {
		if strings.EqualFold(f, "none") {
			files = nil
			continue
		}
		files = append(files, expandHome(expandTokens(f, alias, h.HostName, h)))
	}
	h.IdentityFiles = files
	return h
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// matchPatterns applies ssh_config Host matching: any positive pattern must
// match and no negated pattern may match.
func matchPatterns(patterns []string, alias string) bool {
	matched := false
	for _, p := range patterns {
		if strings.HasPrefix(p, "!") {
			if glob(p[1:], alias) {
				return false
			}
			continue
		}
		if glob(p, alias) {
			matched = true
		}
	}
	return matched
}

// glob matches * and ? without treating other characters specially.
func glob(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	switch pattern[0] {
	case '*':
		for i := 0; i <= len(s); i++ {
			if glob(pattern[1:], s[i:]) {
				return true
			}
		}
		return false
	case '?':
		return s != "" && glob(pattern[1:], s[1:])
	default:
		return s != "" && s[0] == pattern[0] && glob(pattern[1:], s[1:])
	}
}

// expandTokens substitutes the %-tokens ssh allows in HostName and IdentityFile.
func expandTokens(v, alias, hostValue string, h Host) string {
	if !strings.Contains(v, "%") {
		return v
	}
	r := strings.NewReplacer("%%", "%", "%h", hostValue, "%n", alias, "%r", h.User, "%p", strconv.Itoa(h.Port), "%u", currentUser(), "%d", homeDir())
	return r.Replace(v)
}

func expandHome(p string) string {
	if p == "~" {
		return homeDir()
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(homeDir(), p[2:])
	}
	return p
}

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return h
}

func currentUser() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	if u := os.Getenv("LOGNAME"); u != "" {
		return u
	}
	return ""
}

// ExistingIdentityFile returns the first configured identity file that exists.
func (h Host) ExistingIdentityFile() string {
	for _, f := range h.IdentityFiles {
		if st, err := os.Stat(f); err == nil && !st.IsDir() {
			return f
		}
	}
	return ""
}
