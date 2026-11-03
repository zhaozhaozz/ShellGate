package service

import (
	"errors"
	"strings"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/store"
)

func (s *Service) sealGrantToken(id, token string) ([]byte, error) {
	// Bind the encrypted payload to its grant as well as the installation key.
	return s.box.Seal([]byte(id + "\x00" + token))
}

// GrantTicket returns credentials only through the human API. Reading a
// ticket uses session metadata and never opens or reconnects a shell.
func (s *Service) GrantTicket(id string) (GrantResult, error) {
	g, err := s.GetGrant(id)
	if err != nil {
		return GrantResult{}, err
	}
	sealed, err := s.store.GrantToken(id)
	if err != nil {
		return GrantResult{}, err
	}
	if len(sealed) == 0 {
		return GrantResult{}, errf(409, "token_unavailable", "此旧授权只保存了令牌摘要，无法还原原密码。使用原令牌访问后会自动补存，也可以重新生成接入凭证。")
	}
	plain, err := s.box.Unseal(sealed)
	if err != nil {
		return GrantResult{}, errf(500, "token_unreadable", "无法解密此授权的接入凭证，请检查服务密钥")
	}
	boundID, token, ok := strings.Cut(string(plain), "\x00")
	matched, matchErr := s.store.GetGrantByTokenHash(secret.Hash(token))
	if !ok || boundID != id || matchErr != nil || matched.ID != id {
		return GrantResult{}, errf(500, "token_unreadable", "此授权的接入凭证与记录不匹配")
	}
	v, _, err := s.store.GetSession(g.SessionID)
	if err != nil {
		return GrantResult{}, err
	}
	if sess := s.session(g.SessionID); sess != nil {
		v = sess.View()
	}
	s.Audit(model.AuditEvent{Type: "grant.ticket", Agent: "human", SessionID: g.SessionID, Detail: map[string]any{"grant_id": id}})
	return s.ticket(g, v, token), nil
}

// RegenerateGrantTicket is an explicit upgrade for legacy records only.
// Merely opening a ticket never changes an existing password.
func (s *Service) RegenerateGrantTicket(id string) (GrantResult, error) {
	g, err := s.GetGrant(id)
	if err != nil {
		return GrantResult{}, err
	}
	if g.Status != "active" {
		return GrantResult{}, errf(409, "invalid", "已失效的授权不能重新生成凭证")
	}
	if g.TokenSaved {
		return GrantResult{}, errf(409, "token_saved", "此授权已保存接入凭证，请重新查看")
	}
	if _, _, err := s.store.GetSession(g.SessionID); err != nil {
		return GrantResult{}, err
	}
	token, hash := secret.NewToken("sg_")
	sealed, err := s.sealGrantToken(id, token)
	if err != nil {
		return GrantResult{}, err
	}
	if err := s.store.RegenerateGrantToken(id, hash, sealed, time.Now()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return GrantResult{}, errf(409, "grant_changed", "授权已更新或已失效，请重新查看")
		}
		return GrantResult{}, err
	}
	s.Audit(model.AuditEvent{Type: "grant.token_regenerate", Agent: "human", SessionID: g.SessionID, Detail: map[string]any{"grant_id": id}})
	s.publish(Event{Kind: "grant", ID: id, SessionID: g.SessionID})
	return s.GrantTicket(id)
}
