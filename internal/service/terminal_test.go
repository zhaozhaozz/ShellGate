package service

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/self/shellgate/internal/model"
)

func waitTerminalText(t *testing.T, s *Service, id, text string) {
	t.Helper()
	sess, err := s.Session(id)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for {
		wake := sess.Ring().Wait()
		b, _, _ := sess.Ring().ReadFrom(0, 0)
		if bytes.Contains(b, []byte(text)) {
			return
		}
		select {
		case <-wake:
		case <-deadline:
			t.Fatalf("terminal did not display %q", text)
		}
	}
}

func TestTerminalRecordingReplaysAfterRestartAndNeverReconnectsOnRead(t *testing.T) {
	dir := t.TempDir()
	s := reconnectService(t, dir)
	v, err := s.OpenLocal(OpenInput{Name: "archive", Local: &model.LocalConfig{Shell: "/bin/bash", Dir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	waitTerminalText(t, s, v.ID, "shell 钩子已就绪")
	if err := s.HumanInput(v.ID, []byte("printf 'saved-%s\\n' output\r")); err != nil {
		t.Fatal(err)
	}
	waitTerminalText(t, s, v.ID, "saved-output")
	if _, err := s.TerminateSession(v.ID); err != nil {
		t.Fatal(err)
	}
	s.Shutdown(context.Background())
	restarted := reconnectService(t, dir)
	p, err := restarted.TerminalHistory(v.ID, nil, nil)
	if err != nil || len(p.Records) == 0 {
		t.Fatalf("history after restart: %v", err)
	}
	if restarted.session(v.ID) != nil {
		t.Fatal("reading history instantiated a session")
	}
	var input, output strings.Builder
	for _, r := range p.Records {
		if r.Kind == "input" {
			input.Write(r.Data)
		} else {
			output.Write(r.Data)
		}
	}
	if !strings.Contains(input.String(), "printf 'saved-%s") || !strings.Contains(output.String(), "saved-output") {
		t.Fatal("input or output was lost")
	}
	sess, err := restarted.Session(v.ID)
	if err != nil || sess.State() != model.SessionTerminated {
		t.Fatalf("opening history revived a shell: %v", err)
	}
	b, _, _ := sess.Ring().ReadFrom(0, 0)
	if !bytes.Contains(b, []byte("saved-output")) {
		t.Fatal("opening the old terminal did not replay its saved output")
	}
	if _, err := restarted.Reconnect(v.ID, nil); err != nil {
		t.Fatal(err)
	}
	waitTerminalText(t, restarted, v.ID, "已重新连接")
	p, err = restarted.TerminalHistory(v.ID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var after strings.Builder
	for _, r := range p.Records {
		if r.Kind == "output" {
			after.Write(r.Data)
		}
	}
	if !strings.Contains(after.String(), "saved-output") || !strings.Contains(after.String(), "已重新连接") {
		t.Fatal("reconnecting replaced the old recording")
	}
}
