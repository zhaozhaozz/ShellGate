package service

import (
	"fmt"
	"os"
	"slices"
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
		if h.ProxyCommand != "" && h.Proxy == "" {
			h.Importable = false
			h.Reason = "ProxyCommand 不受支持（只识别经 HTTP / SOCKS5 代理转发的写法：nc -X 5|connect -x、ncat --proxy、connect -S|-H、corkscrew）"
		} else if h.Proxy != "" && h.ProxyJump != "" {
			h.Importable = false
			h.Reason = "同时设置了 ProxyJump 和 ProxyCommand"
		} else if h.HostName == "" {
			h.Importable = false
			h.Reason = "缺少 HostName"
		}
		out.Hosts = append(out.Hosts, h)
	}
	return out, nil
}

// SyncResult summarises one reconciliation of ssh_config into connections.
type SyncResult struct {
	Path     string            `json:"path"`
	Added    []string          `json:"added"`
	Updated  []string          `json:"updated"`
	Removed  []string          `json:"removed"`
	Errors   map[string]string `json:"errors"`
	SyncedAt time.Time         `json:"synced_at"`
}

// SyncSSHConfig mirrors the importable ssh_config hosts into connections:
// one connection per alias (created or refreshed), and alias-bound
// connections whose Host vanished are removed. Keys are never copied; the
// connection references the identity file path. Saved credentials and the
// accepted host key of an existing connection are kept.
func (s *Service) SyncSSHConfig() (SyncResult, error) {
	res := SyncResult{Path: s.cfg.SSHConfig, Added: []string{}, Updated: []string{}, Removed: []string{}, Errors: map[string]string{}, SyncedAt: time.Now()}
	listing, err := s.ListSSHConfigHosts()
	if err != nil {
		return res, err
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
	wanted := map[string]bool{}
	now := time.Now()
	for _, h := range listing.Hosts {
		if !h.Importable {
			res.Errors[h.Alias] = h.Reason
			continue
		}
		wanted[h.Alias] = true
		sc := &model.SSHConfig{Host: h.HostName, Port: h.Port, User: h.User, IdentityFile: h.IdentityFile, ProxyJump: h.ProxyJump, Alias: h.Alias, AuthMethod: "password"}
		if sc.IdentityFile != "" {
			sc.AuthMethod = "key"
		} else if len(h.IdentityFiles) > 0 {
			sc.IdentityFile = h.IdentityFiles[0] // configured but missing: keep the path so the user sees it
			sc.AuthMethod = "key"
		}
		c, found := existing[h.Alias]
		// A proxy in the file's ProxyCommand becomes (or reuses) a global
		// proxy and is owned by the file; without one, the proxy choice made
		// in ShellGate is kept.
		if h.Proxy != "" {
			pid, err := s.configProxy(h.Proxy, h.Alias)
			if err != nil {
				res.Errors[h.Alias] = err.Error()
				continue
			}
			sc.ProxyID, sc.ProxyFromConfig = pid, true
		} else if found && !c.SSH.ProxyFromConfig {
			sc.ProxyID = c.SSH.ProxyID
		}
		if found {
			// Settings made in ShellGate survive refreshes: the managed key,
			// and the jump connections unless the file now sets ProxyJump.
			sc.KeyID = c.SSH.KeyID
			if sc.ProxyJump == "" {
				sc.JumpIDs = c.SSH.JumpIDs
			}
		}
		if found {
			o := c.SSH
			if o.Host == sc.Host && o.Port == sc.Port && o.User == sc.User && o.IdentityFile == sc.IdentityFile && o.ProxyJump == sc.ProxyJump &&
				o.ProxyID == sc.ProxyID && o.ProxyFromConfig == sc.ProxyFromConfig && slices.Equal(o.JumpIDs, sc.JumpIDs) && o.AuthMethod == sc.AuthMethod && c.Name == h.Alias {
				continue
			}
			sc.HostKey = o.HostKey
			c.SSH = sc
			c.Name = h.Alias
			res.Updated = append(res.Updated, h.Alias)
		} else {
			c = model.Connection{ID: secret.RandomID("con_"), Name: h.Alias, Kind: model.KindSSH, SSH: sc, CreatedAt: now, UpdatedAt: now}
			res.Added = append(res.Added, h.Alias)
		}
		if err := s.store.PutConnection(c, nil); err != nil {
			res.Errors[h.Alias] = err.Error()
			continue
		}
		s.Audit(model.AuditEvent{Type: "connection.sync", Agent: "system", Detail: map[string]any{"id": c.ID, "alias": h.Alias, "target": fmt.Sprintf("%s@%s:%d", sc.User, sc.Host, sc.Port), "proxy_jump": sc.ProxyJump, "proxy": h.Proxy, "updated": found}})
		s.publish(Event{Kind: "connection", ID: c.ID})
	}
	for alias, c := range existing {
		if wanted[alias] {
			continue
		}
		if err := s.store.DeleteConnection(c.ID); err != nil {
			res.Errors[alias] = err.Error()
			continue
		}
		res.Removed = append(res.Removed, alias)
		s.Audit(model.AuditEvent{Type: "connection.sync_remove", Agent: "system", Detail: map[string]any{"id": c.ID, "alias": alias}})
		s.publish(Event{Kind: "connection", ID: c.ID})
	}
	s.syncMu.Lock()
	s.lastSync = res
	s.syncMu.Unlock()
	return res, nil
}

// LastSSHConfigSync reports the most recent reconciliation.
func (s *Service) LastSSHConfigSync() SyncResult {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	return s.lastSync
}

// sshConfigFingerprint changes whenever the resolved host list changes, so
// the watcher only reconciles after an actual edit of the config (or of a
// file it includes).
func (s *Service) sshConfigFingerprint() string {
	listing, err := s.ListSSHConfigHosts()
	if err != nil {
		return "err:" + err.Error()
	}
	var b strings.Builder
	for _, h := range listing.Hosts {
		fmt.Fprintf(&b, "%s|%s|%d|%s|%s|%s|%s|%v\n", h.Alias, h.HostName, h.Port, h.User, h.IdentityFile, h.ProxyJump, h.ProxyCommand, h.Importable)
	}
	return b.String()
}

// watchSSHConfig re-syncs when the config changes (polling; the file set can
// include globbed Include files, so mtimes alone are not enough).
func (s *Service) watchSSHConfig(interval time.Duration) {
	last := s.sshConfigFingerprint()
	t := time.NewTicker(interval)
	defer t.Stop()
	for range t.C {
		fp := s.sshConfigFingerprint()
		if fp == last {
			continue
		}
		last = fp
		if res, err := s.SyncSSHConfig(); err != nil {
			s.logger.Warn("ssh_config sync failed", "err", err)
		} else if len(res.Added)+len(res.Updated)+len(res.Removed) > 0 {
			s.logger.Info("ssh_config synced", "added", res.Added, "updated", res.Updated, "removed", res.Removed)
		}
	}
}

// resolveJumps turns a ProxyJump spec ("[user@]host[:port],...") into hops,
// looking each host up in ssh_config for its real address, user and key.
func (s *Service) resolveJumps(spec string, fallback model.SSHConfig, fallbackKey model.KeyMaterial) ([]term.JumpHost, error) {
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
			// No key in ssh_config for the hop: reuse the target's managed key, then its identity file.
			if fallbackKey.PrivateKey != "" {
				hop.PrivateKey, hop.Passphrase = fallbackKey.PrivateKey, fallbackKey.Passphrase
			} else {
				hop.IdentityFile = fallback.IdentityFile
			}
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
