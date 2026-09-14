package service

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/sshconfig"
	"github.com/self/shellgate/internal/term"
)

// SSHConfigHost is one importable entry of the service user's ssh_config.
type SSHConfigHost struct {
	sshconfig.Host
	IdentityFile string `json:"identity_file,omitempty"` // first configured key that exists on disk
	ConnectionID string `json:"connection_id,omitempty"` // set when already imported
	Importable   bool   `json:"importable"`
	Reason       string `json:"reason,omitempty"` // why it cannot be imported
}

type SSHConfigListing struct {
	Path   string          `json:"path"`
	Exists bool            `json:"exists"`
	Hosts  []SSHConfigHost `json:"hosts"`
}

func (s *Service) loadSSHConfig() (*sshconfig.Config, error) {
	return sshconfig.Load(s.cfg.SSHConfig)
}

// ListSSHConfigHosts resolves every concrete Host alias of the ssh_config.
func (s *Service) ListSSHConfigHosts() (SSHConfigListing, error) {
	out := SSHConfigListing{Path: s.cfg.SSHConfig, Hosts: []SSHConfigHost{}}
	if _, err := os.Stat(s.cfg.SSHConfig); err == nil {
		out.Exists = true
	}
	cfg, err := s.loadSSHConfig()
	if err != nil {
		return out, errf(400, "invalid", "read ssh_config: %v", err)
	}
	conns, err := s.store.ListConnections()
	if err != nil {
		return out, err
	}
	byAlias := map[string]string{}
	for _, c := range conns {
		if c.SSH != nil && c.SSH.Alias != "" {
			byAlias[c.SSH.Alias] = c.ID
		}
	}
	for _, alias := range cfg.Aliases() {
		h := SSHConfigHost{Host: cfg.Resolve(alias), Importable: true}
		h.IdentityFile = h.ExistingIdentityFile()
		h.ConnectionID = byAlias[alias]
		if h.ProxyCommand != "" {
			h.Importable = false
			h.Reason = "ProxyCommand 不受支持"
		} else if h.HostName == "" {
			h.Importable = false
			h.Reason = "缺少 HostName"
		}
		out.Hosts = append(out.Hosts, h)
	}
	return out, nil
}

type ImportResult struct {
	Imported []model.Connection `json:"imported"`
	Errors   map[string]string  `json:"errors"`
}

// ImportSSHConfigHosts creates or refreshes one connection per alias. The
// identity file is referenced by path and read at connect time, so keys stay
// where the user already manages them.
func (s *Service) ImportSSHConfigHosts(aliases []string) (ImportResult, error) {
	res := ImportResult{Imported: []model.Connection{}, Errors: map[string]string{}}
	listing, err := s.ListSSHConfigHosts()
	if err != nil {
		return res, err
	}
	hosts := map[string]SSHConfigHost{}
	for _, h := range listing.Hosts {
		hosts[h.Alias] = h
	}
	conns, err := s.store.ListConnections()
	if err != nil {
		return res, err
	}
	existing := map[string]model.Connection{}
	for _, c := range conns {
		if c.SSH != nil && c.SSH.Alias != "" {
			existing[c.SSH.Alias] = c
		}
	}
	now := time.Now()
	for _, alias := range aliases {
		h, ok := hosts[alias]
		if !ok {
			res.Errors[alias] = "ssh_config 中没有这个 Host"
			continue
		}
		if !h.Importable {
			res.Errors[alias] = h.Reason
			continue
		}
		sc := &model.SSHConfig{Host: h.HostName, Port: h.Port, User: h.User, IdentityFile: h.IdentityFile, ProxyJump: h.ProxyJump, Alias: alias, AuthMethod: "password"}
		if sc.IdentityFile != "" {
			sc.AuthMethod = "key"
		} else if len(h.IdentityFiles) > 0 {
			sc.IdentityFile = h.IdentityFiles[0] // configured but missing: keep the path so the user sees it
			sc.AuthMethod = "key"
		}
		c, found := existing[alias]
		if found {
			sc.HostKey = c.SSH.HostKey
			c.SSH = sc
			c.Name = alias
		} else {
			c = model.Connection{ID: secret.RandomID("con_"), Name: alias, Kind: model.KindSSH, SSH: sc, CreatedAt: now, UpdatedAt: now}
		}
		if err := s.store.PutConnection(c, nil); err != nil {
			res.Errors[alias] = err.Error()
			continue
		}
		s.Audit(model.AuditEvent{Type: "connection.import", Agent: "human", Detail: map[string]any{"id": c.ID, "alias": alias, "target": fmt.Sprintf("%s@%s:%d", sc.User, sc.Host, sc.Port), "proxy_jump": sc.ProxyJump, "updated": found}})
		s.publish(Event{Kind: "connection", ID: c.ID})
		saved, err := s.GetConnection(c.ID)
		if err == nil {
			res.Imported = append(res.Imported, saved)
		}
	}
	return res, nil
}

// resolveJumps turns a ProxyJump spec ("[user@]host[:port],...") into hops,
// looking each host up in ssh_config for its real address, user and key.
func (s *Service) resolveJumps(spec string, fallback model.SSHConfig) ([]term.JumpHost, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.EqualFold(spec, "none") {
		return nil, nil
	}
	cfg, err := s.loadSSHConfig()
	if err != nil {
		return nil, err
	}
	var hops []term.JumpHost
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var user string
		if i := strings.LastIndex(part, "@"); i >= 0 {
			user, part = part[:i], part[i+1:]
		}
		host, port := part, 0
		if h, p, err := splitHostPort(part); err == nil {
			host, port = h, p
		}
		r := cfg.Resolve(host)
		hop := term.JumpHost{Host: r.HostName, Port: r.Port, User: r.User, IdentityFile: r.ExistingIdentityFile()}
		if user != "" {
			hop.User = user
		}
		if port != 0 {
			hop.Port = port
		}
		if hop.IdentityFile == "" {
			hop.IdentityFile = fallback.IdentityFile
		}
		if hop.Host == "" {
			return nil, fmt.Errorf("proxy jump %q: cannot resolve host", part)
		}
		hops = append(hops, hop)
	}
	return hops, nil
}

// splitHostPort accepts host:port and [v6]:port; a bare host is an error.
func splitHostPort(s string) (string, int, error) {
	i := strings.LastIndex(s, ":")
	if i < 0 || strings.Count(s, ":") > 1 && !strings.HasPrefix(s, "[") {
		return "", 0, fmt.Errorf("no port")
	}
	host := strings.Trim(s[:i], "[]")
	p, err := strconv.Atoi(s[i+1:])
	if err != nil || p <= 0 {
		return "", 0, fmt.Errorf("bad port")
	}
	return host, p, nil
}
