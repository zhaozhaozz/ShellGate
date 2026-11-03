package session

import (
	"io"
	"testing"

	"github.com/self/shellgate/internal/model"
)

type unopenedBackend struct{ closed bool }

func (*unopenedBackend) Read([]byte) (int, error)    { return 0, io.EOF }
func (*unopenedBackend) Write(p []byte) (int, error) { return len(p), nil }
func (*unopenedBackend) Resize(int, int) error       { return nil }
func (b *unopenedBackend) Close() error              { b.closed = true; return nil }
func (*unopenedBackend) Wait() error                 { return nil }
func (*unopenedBackend) Describe() string            { return "unused" }

func TestLateConnectCannotReviveStoppedSession(t *testing.T) {
	for _, terminate := range []bool{false, true} {
		s := New(Params{ID: "session"})
		if terminate {
			s.Terminate()
		} else {
			s.Disconnect()
		}
		want := s.State()
		b := &unopenedBackend{}
		if s.Attach(b) || !b.closed || s.State() != want {
			t.Fatalf("late attach: closed=%v, state=%s, want %s", b.closed, s.State(), want)
		}
		if err := s.BeginReconnect(false); terminate && err == nil {
			t.Fatal("automatic reconnect revived a terminated session")
		}
		if terminate {
			if err := s.BeginReconnect(true); err != nil {
				t.Fatal(err)
			}
			if s.View().Controller != model.ControlHuman {
				t.Fatal("human must control a resumed termination")
			}
		}
	}
}
