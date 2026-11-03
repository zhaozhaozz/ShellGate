package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/self/shellgate/internal/model"
)

func TestAgentOperationsBelongToTheirGrant(t *testing.T) {
	dir := t.TempDir()
	s := reconnectService(t, dir)
	v, owner := reconnectGrant(t, s, dir)
	other, err := s.CreateGrant(GrantInput{SessionID: v.ID, AgentName: "other"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.AuthenticateAgent(owner.Token)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := s.AuthenticateAgent(other.Token)
	if err != nil {
		t.Fatal(err)
	}
	op, err := s.AgentAssist(p, v.ID, AssistInput{Message: "owner's manual step"})
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]func(Principal, string) error{
		"get":    func(p Principal, id string) error { _, err := s.AgentOp(p, id); return err },
		"output": func(p Principal, id string) error { _, err := s.AgentOpOutput(p, id, true); return err },
		"wait": func(p Principal, id string) error {
			_, err := s.AgentWaitOp(context.Background(), p, id, time.Millisecond)
			return err
		},
	}
	for name, check := range checks {
		t.Run(name, func(t *testing.T) {
			if err := check(p, op.ID); err != nil {
				t.Fatalf("owner cannot access operation: %v", err)
			}
			for _, id := range []string{op.ID, "op_missing"} {
				if err := check(stranger, id); !errors.Is(err, ErrNotFound) {
					t.Fatalf("other grant accessing %s: got %v, want not found", id, err)
				}
			}
		})
	}
	// Human operation history remains session-wide.
	sess, err := s.Session(v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := sess.Op(op.ID); !ok || got.Kind != model.OpAssist {
		t.Fatal("human operation history lost the owner's request")
	}
}
