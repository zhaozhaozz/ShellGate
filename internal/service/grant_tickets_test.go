package service

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/secret"
)

func legacyTicketGrant(t *testing.T, s *Service, g model.Grant) (model.Grant, string) {
	t.Helper()
	g.ID = secret.RandomID("grant_")
	g.TokenSaved = false
	token, hash := secret.NewToken("sg_")
	if err := s.store.CreateGrant(g, hash, nil); err != nil {
		t.Fatal(err)
	}
	return g, token
}

func TestGrantTicketsSurviveRestartWithoutOpeningSessions(t *testing.T) {
	dir := t.TempDir()
	s := reconnectService(t, dir)
	s.cfg.SSHListen = ":2222"
	v, created := reconnectGrant(t, s, dir)
	sealed, err := s.store.GrantToken(created.Grant.ID)
	if err != nil || len(sealed) == 0 || bytes.Contains(sealed, []byte(created.Token)) {
		t.Fatal("grant token was not stored encrypted")
	}
	list, err := s.ListGrants(v.ID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(list)
	if bytes.Contains(encoded, []byte(created.Token)) || bytes.Contains(encoded, []byte("token_enc")) {
		t.Fatal("grant metadata exposes credentials")
	}
	s.Shutdown(context.Background())
	restarted := reconnectService(t, dir)
	restarted.cfg.SSHListen = ":2222"
	for range 2 {
		got, err := restarted.GrantTicket(created.Grant.ID)
		if err != nil || got.Token != created.Token || got.Notes != created.Notes || !got.Grant.ExpiresAt.Equal(*created.Grant.ExpiresAt) {
			t.Fatalf("saved ticket did not survive restart: %v", err)
		}
		if !strings.Contains(got.Notes.SSH, created.Token) {
			t.Fatal("SSH password did not match the saved token")
		}
		if restarted.session(v.ID) != nil {
			t.Fatal("viewing a ticket restored or opened a session")
		}
	}
	name := "renamed-agent"
	if _, err := restarted.UpdateGrant(created.Grant.ID, GrantUpdate{AgentName: &name}); err != nil {
		t.Fatal(err)
	}
	got, err := restarted.GrantTicket(created.Grant.ID)
	if err != nil || got.Grant.AgentName != name {
		t.Fatal("ticket returned stale grant settings")
	}
	if _, err := restarted.RevokeGrant(created.Grant.ID); err != nil {
		t.Fatal(err)
	}
	got, err = restarted.GrantTicket(created.Grant.ID)
	if err != nil || got.Token != created.Token || !strings.Contains(got.Notes.MCP, "已撤销") {
		t.Fatal("revoked grant history is not readable with its current status")
	}
	if _, err := restarted.AuthenticateAgent(created.Token); err == nil {
		t.Fatal("reading revoked history restored access")
	}
}

func TestLegacyGrantTokensAreSavedAfterSuccessfulAuthentication(t *testing.T) {
	dir := t.TempDir()
	s := reconnectService(t, dir)
	_, created := reconnectGrant(t, s, dir)
	g, token := legacyTicketGrant(t, s, created.Grant)
	_, err := s.GrantTicket(g.ID)
	requireServiceCode(t, err, "token_unavailable")
	if _, err := s.AuthenticateAgent(token); err != nil {
		t.Fatal(err)
	}
	got, err := s.GrantTicket(g.ID)
	if err != nil || got.Token != token {
		t.Fatal("legacy authentication did not preserve the original token")
	}
}

func TestRegeneratingLegacyTicketPreservesGrantAndDoesNotRepeat(t *testing.T) {
	dir := t.TempDir()
	s := reconnectService(t, dir)
	_, created := reconnectGrant(t, s, dir)
	g, old := legacyTicketGrant(t, s, created.Grant)
	got, err := s.RegenerateGrantTicket(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Token == old || got.Grant.ID != g.ID || got.Grant.SessionID != g.SessionID || got.Grant.ExecutionMode != g.ExecutionMode || !got.Grant.ExpiresAt.Equal(*g.ExpiresAt) {
		t.Fatal("regeneration changed grant settings or failed to replace the token")
	}
	if _, err := s.AuthenticateAgent(old); err == nil {
		t.Fatal("old credential still authenticates")
	}
	if _, err := s.AuthenticateAgent(got.Token); err != nil {
		t.Fatal(err)
	}
	_, err = s.RegenerateGrantTicket(g.ID)
	requireServiceCode(t, err, "token_saved")
	// A delayed request authenticated with the old token must not overwrite it.
	stale, _ := s.sealGrantToken(g.ID, old)
	if err := s.store.CacheGrantToken(g.ID, secret.Hash(old), stale); err != nil {
		t.Fatal(err)
	}
	current, err := s.GrantTicket(g.ID)
	if err != nil || current.Token != got.Token {
		t.Fatal("stale authentication overwrote the new token")
	}
	for _, status := range []string{"expired", "revoked"} {
		bad := created.Grant
		past := time.Now().Add(-time.Minute)
		if status == "expired" {
			bad.ExpiresAt = &past
		} else {
			bad.RevokedAt = &past
		}
		bad, _ = legacyTicketGrant(t, s, bad)
		_, err := s.RegenerateGrantTicket(bad.ID)
		requireServiceCode(t, err, "invalid")
	}
}

func TestGrantTicketRejectsCorruptOrMismatchedCiphertext(t *testing.T) {
	dir := t.TempDir()
	s := reconnectService(t, dir)
	_, created := reconnectGrant(t, s, dir)
	for _, payload := range [][]byte{[]byte("broken ciphertext"), nil} {
		g, token := legacyTicketGrant(t, s, created.Grant)
		if payload == nil {
			payload, _ = s.sealGrantToken("another-grant", token)
		}
		if err := s.store.CacheGrantToken(g.ID, secret.Hash(token), payload); err != nil {
			t.Fatal(err)
		}
		_, err := s.GrantTicket(g.ID)
		requireServiceCode(t, err, "token_unreadable")
	}
}
