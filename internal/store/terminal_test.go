package store

import (
	"bytes"
	"reflect"
	"slices"
	"testing"
)

func TestTerminalHistorySurvivesReopenAndPagesWithoutGaps(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var output []byte
	for i := range 35 {
		data := bytes.Repeat([]byte{byte('a' + i%26), '\n'}, 12000)
		output = append(output, data...)
		if err := s.AppendTerminal("one", "output", "shell", data); err != nil {
			t.Fatal(err)
		}
		if err := s.AppendTerminal("one", "input", "human", []byte("next\r")); err != nil {
			t.Fatal(err)
		}
		if err := s.AppendTerminal("other", "output", "shell", []byte("private")); err != nil {
			t.Fatal(err)
		}
	}
	// A write larger than a record is split atomically, including binary bytes.
	large := bytes.Repeat([]byte{0, 255, 27, 10}, 20000)
	output = append(output, large...)
	if err := s.AppendTerminal("one", "output", "shell", large); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var forward []TerminalRecord
	after := int64(0)
	for pages := 0; ; pages++ {
		if pages > 100 {
			t.Fatal("history did not advance")
		}
		p, err := s.TerminalHistory("one", nil, &after)
		if err != nil || p.StartedAt == nil || len(p.Records) == 0 {
			t.Fatalf("page: %+v %v", p, err)
		}
		forward = append(forward, p.Records...)
		after = p.Records[len(p.Records)-1].ID
		if !p.HasLater {
			break
		}
	}
	var reverse []TerminalRecord
	var before *int64
	for pages := 0; ; pages++ {
		if pages > 100 {
			t.Fatal("history did not move backwards")
		}
		p, err := s.TerminalHistory("one", before, nil)
		if err != nil || len(p.Records) == 0 {
			t.Fatalf("page: %+v %v", p, err)
		}
		for i := len(p.Records) - 1; i >= 0; i-- {
			reverse = append(reverse, p.Records[i])
		}
		x := p.Records[0].ID
		before = &x
		if !p.HasEarlier {
			break
		}
	}
	slices.Reverse(reverse)
	if !reflect.DeepEqual(forward, reverse) {
		t.Fatal("paging skipped or duplicated records")
	}
	var actual []byte
	for _, r := range forward {
		if r.Kind == "output" {
			actual = append(actual, r.Data...)
		}
	}
	if !bytes.Equal(actual, output) {
		t.Fatal("recorded output changed or included another session")
	}
	tail, err := s.TerminalTail("one", 4096)
	if err != nil || !bytes.Equal(tail, output[len(output)-4096:]) {
		t.Fatal("tail included input, lost ordering or exceeded its limit")
	}
	if err := s.migrate(); err != nil {
		t.Fatal("migration is not repeatable", err)
	}
}
