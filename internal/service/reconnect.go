package service

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/session"
	"github.com/self/shellgate/internal/term"
)

func (s *Service) connectLock(id string) *sync.Mutex {
	lock, _ := s.connectLocks.LoadOrStore(id, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

// reconnectForAgent opens at most one new shell for concurrent accesses.
// It restores transport only: commands and interactive input are never replayed.
func (s *Service) reconnectForAgent(sess *session.Session, p Principal) error {
	if state := sess.State(); state == model.SessionRunning || state == model.SessionTerminated {
		return nil
	}
	lock := s.connectLock(sess.ID())
	lock.Lock()
	defer lock.Unlock()
	if sess.State() != model.SessionDisconnected {
		return nil
	}
	if _, err := s.PrincipalForGrant(p.Grant.ID); err != nil {
		return err
	}
	if err := sess.BeginReconnect(false); err != nil {
		return mapSessionErr(err)
	}
	v := sess.View()
	var b term.Backend
	var err error
	if v.Kind == model.KindLocal {
		lc := model.LocalConfig{}
		if saved := sess.LocalConfig(); saved != nil {
			lc = *saved
		}
		if v.ConnectionID != "" {
			var c model.Connection
			c, err = s.GetConnection(v.ConnectionID)
			if err == nil && c.Local != nil {
				lc = *c.Local
			} else if err == nil {
				err = errors.New("原连接类型已更改，无法重连")
			}
		}
		if err == nil {
			b, err = term.StartLocal(term.LocalOptions{Shell: lc.Shell, Dir: lc.Dir, Env: lc.Env, Cols: v.Cols, Rows: v.Rows})
		}
	} else {
		var c model.Connection
		c, err = s.GetConnection(v.ConnectionID)
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			b, err = s.dialSessionSSH(ctx, sess, c, nil, nil, func(string, ...any) {})
		}
	}
	if err != nil {
		sess.Fail(err.Error())
		s.Audit(model.AuditEvent{Type: "session.reconnect_fail", SessionID: sess.ID(), Agent: p.Label(), Detail: map[string]any{"error": err.Error()}})
		return errf(409, "reconnect_failed", "自动重连失败，请用户在 ShellGate 界面检查连接或完成认证")
	}
	if !sess.Attach(b) {
		return errf(409, "session_not_running", "会话已被用户终止，请用户重新连接")
	}
	s.Audit(model.AuditEvent{Type: "session.reconnect", SessionID: sess.ID(), Agent: p.Label(), Detail: map[string]any{"automatic": true}})
	return s.persistSession(sess)
}
