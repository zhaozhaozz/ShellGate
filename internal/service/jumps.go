package service

import (
	"errors"
	"fmt"
	"strings"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/term"
)

// checkJumps validates a jump chain chosen from saved connections: existing
// SSH connections, not the connection itself, no repeats, and not together
// with a ProxyJump spec.
func (s *Service) checkJumps(selfID string, sc *model.SSHConfig) error {
	if sc == nil || len(sc.JumpIDs) == 0 {
		return nil
	}
	if strings.TrimSpace(sc.ProxyJump) != "" {
		return errf(400, "invalid", "跳板只能用一种方式：选择已有连接，或 ProxyJump 写法")
	}
	seen := map[string]bool{}
	for _, id := range sc.JumpIDs {
		if id == selfID && selfID != "" {
			return errf(400, "invalid", "连接不能把自己作为跳板")
		}
		if seen[id] {
			return errf(400, "invalid", "跳板 %s 重复", id)
		}
		seen[id] = true
		j, err := s.GetConnection(id)
		if err != nil {
			return errf(400, "invalid", "跳板连接 %s 不存在", id)
		}
		if j.Kind != model.KindSSH || j.SSH == nil {
			return errf(400, "invalid", "跳板「%s」不是 SSH 连接", j.Name)
		}
	}
	return nil
}

// jumpsFromConnections turns the chosen jump connections into hops, each
// with that connection's own credential: saved password / key, managed key
// pair, then key file. names describes the chain for the connect log.
func (s *Service) jumpsFromConnections(ids []string) (hops []term.JumpHost, names []string, err error) {
	for _, id := range ids {
		j, err := s.GetConnection(id)
		if errors.Is(err, ErrNotFound) {
			return nil, nil, fmt.Errorf("跳板连接 %s 已不存在，请编辑连接重新选择", id)
		}
		if err != nil {
			return nil, nil, err
		}
		if j.SSH == nil {
			return nil, nil, fmt.Errorf("跳板「%s」不是 SSH 连接", j.Name)
		}
		cred, err := s.loadCredential(j.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("跳板「%s」：%w", j.Name, err)
		}
		hop := term.JumpHost{Host: j.SSH.Host, Port: j.SSH.Port, User: j.SSH.User, Password: cred.Password, PrivateKey: cred.PrivateKey, Passphrase: cred.Passphrase}
		if hop.PrivateKey == "" && j.SSH.KeyID != "" {
			if km, kerr := s.keyMaterial(j.SSH.KeyID); kerr == nil {
				hop.PrivateKey, hop.Passphrase = km.PrivateKey, km.Passphrase
			}
		}
		if hop.PrivateKey == "" {
			hop.IdentityFile = j.SSH.IdentityFile
		}
		hops = append(hops, hop)
		names = append(names, fmt.Sprintf("「%s」%s@%s:%d", j.Name, j.SSH.User, j.SSH.Host, j.SSH.Port))
	}
	return hops, names, nil
}

// jumpUsers lists the connections that use id as a jump host.
func (s *Service) jumpUsers(id string) ([]string, error) {
	conns, err := s.store.ListConnections()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range conns {
		if c.SSH == nil {
			continue
		}
		for _, j := range c.SSH.JumpIDs {
			if j == id {
				out = append(out, c.Name)
				break
			}
		}
	}
	return out, nil
}
