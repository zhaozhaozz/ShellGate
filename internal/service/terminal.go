package service

import (
	"errors"

	"github.com/self/shellgate/internal/store"
)

// TerminalHistory is human-only, and does not restore or reconnect a session.
func (s *Service) TerminalHistory(id string, before, after *int64) (store.TerminalPage, error) {
	if _, _, err := s.store.GetSession(id); errors.Is(err, store.ErrNotFound) {
		return store.TerminalPage{}, ErrNotFound
	} else if err != nil {
		return store.TerminalPage{}, err
	}
	return s.store.TerminalHistory(id, before, after)
}
