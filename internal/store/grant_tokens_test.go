package store

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/self/shellgate/internal/model"
)

func TestGrantTokenMigrationAndConditionalUpdates(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec(`ALTER TABLE grants DROP COLUMN token_enc`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO grants(id,session_id,agent_name,token_hash,capabilities,created_at) VALUES('old','session','legacy','old-hash','[]',?)`, ts(time.Now())); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.migrate(); err != nil {
			t.Fatal(err)
		}
	}
	g, err := s.GetGrantByTokenHash("old-hash")
	if err != nil || g.TokenSaved {
		t.Fatal("migration changed the legacy credential")
	}
	if err := s.RegenerateGrantToken(g.ID, "new-hash", []byte("sealed"), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.CacheGrantToken(g.ID, "old-hash", []byte("stale")); err != nil {
		t.Fatal(err)
	}
	got, err := s.GrantToken(g.ID)
	if err != nil || !bytes.Equal(got, []byte("sealed")) {
		t.Fatal("stale token overwrote the saved value")
	}
	if err := s.RegenerateGrantToken(g.ID, "third-hash", []byte("other"), time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatal("replaced a saved credential")
	}
	for _, name := range []string{"expired", "revoked"} {
		past := time.Now().Add(-time.Minute)
		blocked := model.Grant{ID: name, SessionID: "session", AgentName: name, CreatedAt: time.Now()}
		if name == "expired" {
			blocked.ExpiresAt = &past
		} else {
			blocked.RevokedAt = &past
		}
		if err := s.CreateGrant(blocked, name, nil); err != nil {
			t.Fatal(err)
		}
		if err := s.RegenerateGrantToken(name, name+"-new", []byte("sealed"), time.Now()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("regenerated %s grant", name)
		}
	}
}
