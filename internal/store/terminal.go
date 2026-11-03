package store

import (
	"bytes"
	"fmt"
	"slices"
	"time"
)

const terminalChunkBytes = 32 << 10
const terminalPageBytes = 128 << 10

// TerminalRecord keeps input separate from PTY output: replaying both into a
// terminal would echo commands twice (and could execute terminal control keys).
type TerminalRecord struct {
	ID     int64     `json:"id"`
	Kind   string    `json:"kind"` // input | output
	Source string    `json:"source"`
	Data   []byte    `json:"data"` // JSON base64 preserves arbitrary terminal bytes
	TS     time.Time `json:"ts"`
}

type TerminalPage struct {
	Records    []TerminalRecord `json:"records"`
	HasEarlier bool             `json:"has_earlier"`
	HasLater   bool             `json:"has_later"`
	StartedAt  *time.Time       `json:"started_at,omitempty"`
}

// AppendTerminal is synchronous and never uses the droppable audit queue.
// Chunking bounds both a page's memory use and individual SQLite values.
func (s *Store) AppendTerminal(sessionID, kind, source string, data []byte) error {
	if kind != "input" && kind != "output" {
		return fmt.Errorf("invalid terminal record kind")
	}
	if len(data) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := ts(time.Now())
	for len(data) > 0 {
		n := min(len(data), terminalChunkBytes)
		if _, err := tx.Exec(`INSERT INTO terminal_records(session_id,kind,source,data,ts) VALUES(?,?,?,?,?)`, sessionID, kind, source, data[:n], now); err != nil {
			return err
		}
		data = data[n:]
	}
	return tx.Commit()
}

// TerminalHistory returns the latest page by default. after=0 starts at the
// beginning; other cursors are exclusive, always scoped to this session.
func (s *Store) TerminalHistory(sessionID string, before, after *int64) (TerminalPage, error) {
	p := TerminalPage{Records: []TerminalRecord{}}
	query := `SELECT id,kind,source,data,ts FROM terminal_records WHERE session_id=?`
	args := []any{sessionID}
	forward := after != nil
	if forward {
		query += ` AND id>? ORDER BY id ASC LIMIT 128`
		args = append(args, *after)
	} else {
		if before != nil {
			query += ` AND id<?`
			args = append(args, *before)
		}
		query += ` ORDER BY id DESC LIMIT 128`
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return p, err
	}
	used := 0
	for rows.Next() {
		var r TerminalRecord
		var stamp string
		if err := rows.Scan(&r.ID, &r.Kind, &r.Source, &r.Data, &stamp); err != nil {
			rows.Close()
			return p, err
		}
		if used+len(r.Data) > terminalPageBytes {
			break
		}
		r.TS = mustTS(stamp)
		p.Records = append(p.Records, r)
		used += len(r.Data)
	}
	err = rows.Err()
	rows.Close() // the store has one connection; release it before querying bounds
	if err != nil {
		return p, err
	}
	if !forward {
		slices.Reverse(p.Records)
	}
	var first, last int64
	var stamp string
	if err := s.db.QueryRow(`SELECT
		coalesce((SELECT id FROM terminal_records WHERE session_id=? ORDER BY id LIMIT 1),0),
		coalesce((SELECT id FROM terminal_records WHERE session_id=? ORDER BY id DESC LIMIT 1),0),
		coalesce((SELECT ts FROM terminal_records WHERE session_id=? ORDER BY id LIMIT 1),'')`, sessionID, sessionID, sessionID).Scan(&first, &last, &stamp); err != nil {
		return p, err
	}
	if stamp != "" {
		t := mustTS(stamp)
		p.StartedAt = &t
	}
	if len(p.Records) > 0 {
		p.HasEarlier = p.Records[0].ID > first
		p.HasLater = p.Records[len(p.Records)-1].ID < last
	}
	return p, nil
}

// TerminalTail seeds the bounded live buffer after a restart. Older records
// remain in SQLite and can be browsed without loading the entire transcript.
func (s *Store) TerminalTail(sessionID string, limit int) ([]byte, error) {
	rows, err := s.db.Query(`SELECT data FROM terminal_records WHERE session_id=? AND kind='output' ORDER BY id DESC`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var chunks [][]byte
	size := 0
	for size < limit && rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		chunks = append(chunks, b)
		size += len(b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(chunks)
	b := bytes.Join(chunks, nil)
	if len(b) > limit {
		b = b[len(b)-limit:]
	}
	return b, nil
}
