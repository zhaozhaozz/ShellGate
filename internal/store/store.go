// Package store persists configuration, grants, policy rules, session history,
// op history and the audit log in one SQLite database. Resume settings and
// input ownership and terminal recordings survive restarts; processes do not.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/secret"
)

var ErrNotFound = errors.New("not found")

type Store struct{ db *sql.DB }

func Open(dataDir string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", filepath.Join(dataDir, "shellgate.db"))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS connections (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, config TEXT NOT NULL,
  credential BLOB, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, connection_id TEXT, kind TEXT NOT NULL, target TEXT NOT NULL,
  state TEXT NOT NULL, created_at TEXT NOT NULL, ended_at TEXT);
CREATE TABLE IF NOT EXISTS terminal_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
  kind TEXT NOT NULL, source TEXT NOT NULL, data BLOB NOT NULL, ts TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS terminal_records_session ON terminal_records(session_id, id);
CREATE INDEX IF NOT EXISTS terminal_records_output ON terminal_records(session_id, id) WHERE kind='output';
CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL, agent_name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
  capabilities TEXT NOT NULL, require_approval INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
  ssh_public_key TEXT NOT NULL DEFAULT '', expires_at TEXT, created_at TEXT NOT NULL, revoked_at TEXT, last_used_at TEXT);
CREATE INDEX IF NOT EXISTS grants_session ON grants(session_id);
CREATE TABLE IF NOT EXISTS rules (
  id TEXT PRIMARY KEY, ord INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, agent TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '', grant_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '',
  cwd TEXT NOT NULL DEFAULT '', pattern TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', expires_at TEXT, source TEXT NOT NULL DEFAULT 'policy',
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS proxies (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, password BLOB, is_default INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'user', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS connection_policies (
  id TEXT PRIMARY KEY, config TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ops (
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL, grant_id TEXT NOT NULL, agent_name TEXT NOT NULL, kind TEXT NOT NULL,
  command TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '', state TEXT NOT NULL, decision TEXT,
  exit_code INTEGER, error TEXT NOT NULL DEFAULT '', output_len INTEGER NOT NULL DEFAULT 0, truncated INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT);
CREATE INDEX IF NOT EXISTS ops_session ON ops(session_id, created_at);
CREATE TABLE IF NOT EXISTS keys (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL, public_key TEXT NOT NULL, fingerprint TEXT NOT NULL,
  source TEXT NOT NULL, path TEXT NOT NULL DEFAULT '', has_passphrase INTEGER NOT NULL DEFAULT 0,
  passphrase_saved INTEGER NOT NULL DEFAULT 0, private_enc BLOB NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS web_sessions (
  token_hash TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, type TEXT NOT NULL, session_id TEXT NOT NULL DEFAULT '',
  agent TEXT NOT NULL DEFAULT '', op_id TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS audit_session ON audit(session_id, ts);
`)
	if err != nil {
		return err
	}
	for _, c := range [][2]string{{"grant_id", "TEXT NOT NULL DEFAULT ''"}, {"cwd", "TEXT NOT NULL DEFAULT ''"}} {
		if err := s.addColumn("rules", c[0], c[1]); err != nil {
			return err
		}
	}
	if err := s.addColumn("grants", "execution_mode", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.addColumn("grants", "token_enc", "BLOB"); err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE grants SET execution_mode=CASE WHEN require_approval=1 THEN 'ask' ELSE 'policy' END WHERE execution_mode=''`); err != nil {
		return err
	}
	if err := s.addColumn("sessions", "resume_config", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return err
	}
	return s.migrateConnectionProxies()
}

// addColumn adds a column that an earlier version's table lacks.
func (s *Store) addColumn(table, col, decl string) error {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, table, col).Scan(&n); err != nil || n > 0 {
		return err
	}
	_, err := s.db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + col + ` ` + decl)
	return err
}

// migrateConnectionProxies turns the per-connection proxy URLs of an earlier
// version (config $.ssh.proxy plus a sealed proxy_credential column) into
// global proxies referenced by $.ssh.proxy_id, then drops the column. The
// sealed password moves as is (same master key).
func (s *Store) migrateConnectionProxies() error {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('connections') WHERE name='proxy_credential'`).Scan(&n); err != nil || n == 0 {
		return err
	}
	rows, err := s.db.Query(`SELECT id, json_extract(config,'$.ssh.proxy'), proxy_credential FROM connections
		WHERE coalesce(json_extract(config,'$.ssh.proxy'),'') != ''`)
	if err != nil {
		return err
	}
	type legacy struct {
		id, url string
		pw      []byte
	}
	var list []legacy
	for rows.Next() {
		var l legacy
		if err := rows.Scan(&l.id, &l.url, &l.pw); err != nil {
			rows.Close()
			return err
		}
		list = append(list, l)
	}
	rows.Close()
	for _, l := range list {
		p, err := s.FindProxyByURL(l.url)
		if errors.Is(err, ErrNotFound) {
			now := time.Now()
			p = model.Proxy{ID: secret.RandomID("prx_"), Name: l.url, URL: l.url, Source: "user", CreatedAt: now, UpdatedAt: now}
			err = s.PutProxy(p)
		}
		if err != nil {
			return err
		}
		if len(l.pw) > 0 && !p.HasPassword {
			if err := s.SetProxyPassword(p.ID, l.pw); err != nil {
				return err
			}
		}
		if _, err := s.db.Exec(`UPDATE connections SET config=json_set(json_remove(config,'$.ssh.proxy'),'$.ssh.proxy_id',?) WHERE id=?`, p.ID, l.id); err != nil {
			return err
		}
	}
	_, err = s.db.Exec(`ALTER TABLE connections DROP COLUMN proxy_credential`)
	return err
}

// ---- helpers ----

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func tsp(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ts(*t)
}

func parseTS(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s.String)
	if err != nil {
		return nil
	}
	return &t
}

func mustTS(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// ---- settings ----

func (s *Store) GetSetting(key string) (string, bool) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v, err == nil
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Store) LoadSettings() (model.Settings, error) {
	st := model.DefaultSettings()
	if v, ok := s.GetSetting("settings"); ok {
		if err := json.Unmarshal([]byte(v), &st); err != nil {
			return st, err
		}
	}
	return st, nil
}

func (s *Store) SaveSettings(st model.Settings) error {
	b, _ := json.Marshal(st)
	return s.SetSetting("settings", string(b))
}

// ---- command policy ----

// LoadCommandPolicy returns the stored rule file and simple settings; ok is
// false when nothing was saved yet.
func (s *Store) LoadCommandPolicy() (model.CommandPolicy, bool, error) {
	var cp model.CommandPolicy
	v, ok := s.GetSetting("command_policy")
	if !ok {
		return cp, false, nil
	}
	err := json.Unmarshal([]byte(v), &cp)
	return cp, true, err
}

func (s *Store) SaveCommandPolicy(cp model.CommandPolicy) error {
	b, _ := json.Marshal(cp)
	return s.SetSetting("command_policy", string(b))
}

// GetConnectionPolicy returns the policy stored for a connection (or
// model.AdhocPolicyID); a missing row is an empty policy.
func (s *Store) GetConnectionPolicy(id string) (model.ConnectionPolicy, error) {
	cp := model.ConnectionPolicy{ConnectionID: id, WritableDirs: []string{}, SensitivePaths: []string{}}
	var cfg, updated string
	err := s.db.QueryRow(`SELECT config, updated_at FROM connection_policies WHERE id=?`, id).Scan(&cfg, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return cp, nil
	}
	if err != nil {
		return cp, err
	}
	if err := json.Unmarshal([]byte(cfg), &cp); err != nil {
		return cp, err
	}
	cp.ConnectionID = id
	t := mustTS(updated)
	cp.UpdatedAt = &t
	if cp.WritableDirs == nil {
		cp.WritableDirs = []string{}
	}
	if cp.SensitivePaths == nil {
		cp.SensitivePaths = []string{}
	}
	return cp, nil
}

func (s *Store) PutConnectionPolicy(cp model.ConnectionPolicy) error {
	cp.UpdatedAt = nil
	b, _ := json.Marshal(cp)
	_, err := s.db.Exec(`INSERT INTO connection_policies(id,config,updated_at) VALUES(?,?,?)
		ON CONFLICT(id) DO UPDATE SET config=excluded.config, updated_at=excluded.updated_at`, cp.ConnectionID, string(b), ts(time.Now()))
	return err
}

func (s *Store) DeleteConnectionPolicy(id string) error {
	_, err := s.db.Exec(`DELETE FROM connection_policies WHERE id=?`, id)
	return err
}

// ---- web sessions (login cookies survive restarts) ----

func (s *Store) PutWebSession(tokenHash, pwHash string, expires time.Time) error {
	_, err := s.db.Exec(`INSERT INTO web_sessions(token_hash,pw_hash,created_at,expires_at) VALUES(?,?,?,?)
		ON CONFLICT(token_hash) DO UPDATE SET expires_at=excluded.expires_at`, tokenHash, pwHash, ts(time.Now()), ts(expires))
	return err
}

// GetWebSession returns the password hash the session was created under and its expiry.
func (s *Store) GetWebSession(tokenHash string) (pwHash string, expires time.Time, ok bool) {
	var e string
	err := s.db.QueryRow(`SELECT pw_hash, expires_at FROM web_sessions WHERE token_hash=?`, tokenHash).Scan(&pwHash, &e)
	if err != nil {
		return "", time.Time{}, false
	}
	return pwHash, mustTS(e), true
}

func (s *Store) DeleteWebSession(tokenHash string) {
	_, _ = s.db.Exec(`DELETE FROM web_sessions WHERE token_hash=?`, tokenHash)
}

func (s *Store) DeleteAllWebSessions() error {
	_, err := s.db.Exec(`DELETE FROM web_sessions`)
	return err
}

func (s *Store) PurgeWebSessions(now time.Time) {
	_, _ = s.db.Exec(`DELETE FROM web_sessions WHERE expires_at < ?`, ts(now))
}

// ---- key pairs ----

const keyCols = `id,name,type,public_key,fingerprint,source,path,has_passphrase,passphrase_saved,created_at`

func scanKey(r scanner) (model.KeyPair, error) {
	var k model.KeyPair
	var created string
	if err := r.Scan(&k.ID, &k.Name, &k.Type, &k.PublicKey, &k.Fingerprint, &k.Source, &k.Path, &k.HasPassphrase, &k.PassphraseSaved, &created); err != nil {
		return k, err
	}
	k.CreatedAt = mustTS(created)
	return k, nil
}

func (s *Store) ListKeys() ([]model.KeyPair, error) {
	rows, err := s.db.Query(`SELECT ` + keyCols + ` FROM keys ORDER BY name, created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.KeyPair
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) GetKey(id string) (model.KeyPair, error) {
	k, err := scanKey(s.db.QueryRow(`SELECT `+keyCols+` FROM keys WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	return k, err
}

func (s *Store) CreateKey(k model.KeyPair, sealed []byte) error {
	_, err := s.db.Exec(`INSERT INTO keys(`+keyCols+`,private_enc) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		k.ID, k.Name, k.Type, k.PublicKey, k.Fingerprint, k.Source, k.Path, k.HasPassphrase, k.PassphraseSaved, ts(k.CreatedAt), sealed)
	return err
}

func (s *Store) RenameKey(id, name string) error {
	_, err := s.db.Exec(`UPDATE keys SET name=? WHERE id=?`, name, id)
	return err
}

func (s *Store) GetKeyMaterial(id string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRow(`SELECT private_enc FROM keys WHERE id=?`, id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *Store) DeleteKey(id string) error {
	_, err := s.db.Exec(`DELETE FROM keys WHERE id=?`, id)
	return err
}

// ---- connections ----

type connConfig struct {
	Local *model.LocalConfig `json:"local,omitempty"`
	SSH   *model.SSHConfig   `json:"ssh,omitempty"`
}

func (s *Store) ListConnections() ([]model.Connection, error) {
	rows, err := s.db.Query(`SELECT id,name,kind,config,credential IS NOT NULL,created_at,updated_at FROM connections ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Connection
	for rows.Next() {
		c, err := scanConn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type scanner interface{ Scan(...any) error }

func scanConn(r scanner) (model.Connection, error) {
	var c model.Connection
	var cfg, created, updated string
	var hasCred bool
	if err := r.Scan(&c.ID, &c.Name, &c.Kind, &cfg, &hasCred, &created, &updated); err != nil {
		return c, err
	}
	var cc connConfig
	_ = json.Unmarshal([]byte(cfg), &cc)
	c.Local, c.SSH = cc.Local, cc.SSH
	c.HasCredential = hasCred
	c.CreatedAt, c.UpdatedAt = mustTS(created), mustTS(updated)
	return c, nil
}

func (s *Store) GetConnection(id string) (model.Connection, error) {
	row := s.db.QueryRow(`SELECT id,name,kind,config,credential IS NOT NULL,created_at,updated_at FROM connections WHERE id=?`, id)
	c, err := scanConn(row)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// PutConnection inserts or updates. credential: nil = keep existing, empty slice = clear, else replace.
func (s *Store) PutConnection(c model.Connection, credential []byte) error {
	cfg, _ := json.Marshal(connConfig{Local: c.Local, SSH: c.SSH})
	now := ts(time.Now())
	_, err := s.db.Exec(`INSERT INTO connections(id,name,kind,config,credential,created_at,updated_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, kind=excluded.kind, config=excluded.config, updated_at=excluded.updated_at`,
		c.ID, c.Name, c.Kind, string(cfg), nilIfEmpty(credential), ts(c.CreatedAt), now)
	if err != nil {
		return err
	}
	if credential != nil {
		_, err = s.db.Exec(`UPDATE connections SET credential=? WHERE id=?`, nilIfEmpty(credential), c.ID)
	}
	return err
}

func nilIfEmpty(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func (s *Store) GetCredential(id string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRow(`SELECT credential FROM connections WHERE id=?`, id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

// ---- proxies ----

const proxyCols = `id,name,url,password IS NOT NULL,is_default,source,created_at,updated_at,
	(SELECT COUNT(*) FROM connections WHERE json_extract(config,'$.ssh.proxy_id') = proxies.id)`

func scanProxy(r scanner) (model.Proxy, error) {
	var p model.Proxy
	var created, updated string
	err := r.Scan(&p.ID, &p.Name, &p.URL, &p.HasPassword, &p.IsDefault, &p.Source, &created, &updated, &p.UsedBy)
	p.CreatedAt, p.UpdatedAt = mustTS(created), mustTS(updated)
	return p, err
}

func (s *Store) ListProxies() ([]model.Proxy, error) {
	rows, err := s.db.Query(`SELECT ` + proxyCols + ` FROM proxies ORDER BY is_default DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Proxy{}
	for rows.Next() {
		p, err := scanProxy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetProxy(id string) (model.Proxy, error) {
	p, err := scanProxy(s.db.QueryRow(`SELECT `+proxyCols+` FROM proxies WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

// DefaultProxy returns the default proxy, or ErrNotFound when there is none.
func (s *Store) DefaultProxy() (model.Proxy, error) {
	p, err := scanProxy(s.db.QueryRow(`SELECT ` + proxyCols + ` FROM proxies WHERE is_default=1 LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

// FindProxyByURL returns a proxy with exactly this (password-free) URL.
func (s *Store) FindProxyByURL(url string) (model.Proxy, error) {
	p, err := scanProxy(s.db.QueryRow(`SELECT `+proxyCols+` FROM proxies WHERE url=? ORDER BY created_at LIMIT 1`, url))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

// PutProxy inserts or updates a proxy's name, URL and source; the password
// and the default flag have their own setters.
func (s *Store) PutProxy(p model.Proxy) error {
	_, err := s.db.Exec(`INSERT INTO proxies(id,name,url,source,created_at,updated_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, url=excluded.url, updated_at=excluded.updated_at`,
		p.ID, p.Name, p.URL, p.Source, ts(p.CreatedAt), ts(time.Now()))
	return err
}

// SetProxyPassword stores (or, with an empty value, clears) the sealed password.
func (s *Store) SetProxyPassword(id string, sealed []byte) error {
	_, err := s.db.Exec(`UPDATE proxies SET password=? WHERE id=?`, nilIfEmpty(sealed), id)
	return err
}

func (s *Store) GetProxyPassword(id string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRow(`SELECT password FROM proxies WHERE id=?`, id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

// SetDefaultProxy makes id the only default proxy; an empty id clears it.
func (s *Store) SetDefaultProxy(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE proxies SET is_default=0 WHERE is_default=1`); err != nil {
		return err
	}
	if id != "" {
		if _, err := tx.Exec(`UPDATE proxies SET is_default=1 WHERE id=?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteProxy(id string) error {
	_, err := s.db.Exec(`DELETE FROM proxies WHERE id=?`, id)
	return err
}

// DeleteConnection removes a connection together with its command policy.
func (s *Store) DeleteConnection(id string) error {
	if _, err := s.db.Exec(`DELETE FROM connections WHERE id=?`, id); err != nil {
		return err
	}
	return s.DeleteConnectionPolicy(id)
}

// ---- sessions ----

// SessionConfig keeps resume settings and recording status for a session.
// It is never included in agent responses; local environment values stay here.
type SessionConfig struct {
	RecordingError string             `json:"recording_error,omitempty"`
	Local          *model.LocalConfig `json:"local,omitempty"`
	ShellUser      string             `json:"shell_user"`
	Controller     model.Controller   `json:"controller"`
	Cols           int                `json:"cols"`
	Rows           int                `json:"rows"`
}

func (s *Store) PutSession(sess model.Session, local *model.LocalConfig) error {
	controller := sess.Controller
	if sess.Sensitive {
		controller = model.ControlHuman
	}
	cfg, err := json.Marshal(SessionConfig{RecordingError: sess.RecordingError, Local: local, ShellUser: sess.ShellUser, Controller: controller, Cols: sess.Cols, Rows: sess.Rows})
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO sessions(id,name,connection_id,kind,target,state,created_at,ended_at,resume_config) VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, state=excluded.state, target=excluded.target, ended_at=excluded.ended_at, resume_config=excluded.resume_config`,
		sess.ID, sess.Name, sess.ConnectionID, sess.Kind, sess.Target, sess.State, ts(sess.CreatedAt), tsp(sess.EndedAt), string(cfg))
	return err
}

const sessionCols = `id,name,connection_id,kind,target,state,created_at,ended_at,resume_config`

func scanSession(r scanner) (model.Session, SessionConfig, error) {
	var x model.Session
	var cfg SessionConfig
	var conn, ended sql.NullString
	var created, raw string
	if err := r.Scan(&x.ID, &x.Name, &conn, &x.Kind, &x.Target, &x.State, &created, &ended, &raw); err != nil {
		return x, cfg, err
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return x, cfg, err
	}
	x.ConnectionID, x.CreatedAt, x.EndedAt = conn.String, mustTS(created), parseTS(ended)
	x.RecordingError = cfg.RecordingError
	x.ShellUser, x.Controller, x.Cols, x.Rows = cfg.ShellUser, cfg.Controller, cfg.Cols, cfg.Rows
	if x.Controller == "" {
		x.Controller = model.ControlHuman
	}
	x.Mode = model.ModeCommand
	return x, cfg, nil
}

func (s *Store) GetSession(id string) (model.Session, SessionConfig, error) {
	x, cfg, err := scanSession(s.db.QueryRow(`SELECT `+sessionCols+` FROM sessions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return x, cfg, err
}

func (s *Store) ListSessions() ([]model.Session, error) {
	rows, err := s.db.Query(`SELECT ` + sessionCols + ` FROM sessions ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Session
	for rows.Next() {
		x, _, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// MarkSessionsDisconnected preserves resumable sessions across a restart.
// An explicit human termination remains terminated.
func (s *Store) MarkSessionsDisconnected() error {
	_, err := s.db.Exec(`UPDATE sessions SET state='disconnected', ended_at=NULL WHERE state IN ('starting','running','disconnected')`)
	return err
}

// ---- grants ----

const grantCols = `id,session_id,agent_name,token_hash,capabilities,require_approval,note,ssh_public_key,expires_at,created_at,revoked_at,last_used_at,execution_mode,token_enc`

func scanGrant(r scanner) (model.Grant, string, error) {
	var g model.Grant
	var caps, created, hash string
	var expires, revoked, used sql.NullString
	var tokenEnc []byte
	if err := r.Scan(&g.ID, &g.SessionID, &g.AgentName, &hash, &caps, &g.RequireApproval, &g.Note, &g.SSHPublicKey, &expires, &created, &revoked, &used, &g.ExecutionMode, &tokenEnc); err != nil {
		return g, "", err
	}
	_ = json.Unmarshal([]byte(caps), &g.Capabilities)
	g.ExpiresAt, g.RevokedAt, g.LastUsedAt = parseTS(expires), parseTS(revoked), parseTS(used)
	g.CreatedAt = mustTS(created)
	g.TokenSaved = len(tokenEnc) > 0
	return g, hash, nil
}

func (s *Store) CreateGrant(g model.Grant, tokenHash string, tokenEnc []byte) error {
	caps, _ := json.Marshal(g.Capabilities)
	_, err := s.db.Exec(`INSERT INTO grants(`+grantCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		g.ID, g.SessionID, g.AgentName, tokenHash, string(caps), g.EffectiveExecutionMode() == model.ExecutionAsk, g.Note, g.SSHPublicKey, tsp(g.ExpiresAt), ts(g.CreatedAt), tsp(g.RevokedAt), tsp(g.LastUsedAt), g.EffectiveExecutionMode(), tokenEnc)
	return err
}

func (s *Store) GrantToken(id string) ([]byte, error) {
	var sealed []byte
	err := s.db.QueryRow(`SELECT token_enc FROM grants WHERE id=?`, id).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sealed, err
}

// CacheGrantToken only saves a successfully authenticated legacy token. The
// hash condition prevents an in-flight request overwriting a regenerated one.
func (s *Store) CacheGrantToken(id, hash string, sealed []byte) error {
	_, err := s.db.Exec(`UPDATE grants SET token_enc=? WHERE id=? AND token_hash=? AND token_enc IS NULL`, sealed, id, hash)
	return err
}

// RegenerateGrantToken upgrades a legacy grant without changing its lifetime,
// capabilities or identity, and cannot revive an expired/revoked grant.
func (s *Store) RegenerateGrantToken(id, hash string, sealed []byte, now time.Time) error {
	result, err := s.db.Exec(`UPDATE grants SET token_hash=?, token_enc=? WHERE id=? AND token_enc IS NULL AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, hash, sealed, id, ts(now))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) GetGrant(id string) (model.Grant, error) {
	g, _, err := scanGrant(s.db.QueryRow(`SELECT `+grantCols+` FROM grants WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return g, ErrNotFound
	}
	return g, err
}

func (s *Store) GetGrantByTokenHash(hash string) (model.Grant, error) {
	g, _, err := scanGrant(s.db.QueryRow(`SELECT `+grantCols+` FROM grants WHERE token_hash=?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return g, ErrNotFound
	}
	return g, err
}

func (s *Store) ListGrants(sessionID string) ([]model.Grant, error) {
	q := `SELECT ` + grantCols + ` FROM grants`
	var args []any
	if sessionID != "" {
		q += ` WHERE session_id=?`
		args = append(args, sessionID)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Grant
	for rows.Next() {
		g, _, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// UpdateGrant rewrites the editable fields of a grant.
func (s *Store) UpdateGrant(g model.Grant) error {
	caps, _ := json.Marshal(g.Capabilities)
	_, err := s.db.Exec(`UPDATE grants SET agent_name=?, capabilities=?, require_approval=?, note=?, ssh_public_key=?, expires_at=?, execution_mode=? WHERE id=?`,
		g.AgentName, string(caps), g.EffectiveExecutionMode() == model.ExecutionAsk, g.Note, g.SSHPublicKey, tsp(g.ExpiresAt), g.EffectiveExecutionMode(), g.ID)
	return err
}

func (s *Store) RevokeGrant(id string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE grants SET revoked_at=? WHERE id=? AND revoked_at IS NULL`, ts(at), id)
	return err
}

func (s *Store) TouchGrant(id string, at time.Time) {
	_, _ = s.db.Exec(`UPDATE grants SET last_used_at=? WHERE id=?`, ts(at), id)
}

func (s *Store) DeleteGrant(id string) error {
	_, err := s.db.Exec(`DELETE FROM grants WHERE id=?`, id)
	return err
}

// ---- rules ----

const ruleCols = `id,ord,enabled,agent,session_id,grant_id,kind,cwd,pattern,action,reason,expires_at,source,created_at`

func scanRule(r scanner) (model.Rule, error) {
	var x model.Rule
	var expires sql.NullString
	var created string
	if err := r.Scan(&x.ID, &x.Order, &x.Enabled, &x.Agent, &x.SessionID, &x.GrantID, &x.Kind, &x.Cwd, &x.Pattern, &x.Action, &x.Reason, &expires, &x.Source, &created); err != nil {
		return x, err
	}
	x.ExpiresAt = parseTS(expires)
	x.CreatedAt = mustTS(created)
	return x, nil
}

func (s *Store) ListRules() ([]model.Rule, error) {
	rows, err := s.db.Query(`SELECT ` + ruleCols + ` FROM rules ORDER BY ord, created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Rule
	for rows.Next() {
		x, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) GetRule(id string) (model.Rule, error) {
	x, err := scanRule(s.db.QueryRow(`SELECT `+ruleCols+` FROM rules WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return x, ErrNotFound
	}
	return x, err
}

func (s *Store) PutRule(x model.Rule) error {
	_, err := s.db.Exec(`INSERT INTO rules(`+ruleCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET ord=excluded.ord, enabled=excluded.enabled, agent=excluded.agent, session_id=excluded.session_id,
		grant_id=excluded.grant_id, kind=excluded.kind, cwd=excluded.cwd, pattern=excluded.pattern, action=excluded.action, reason=excluded.reason, expires_at=excluded.expires_at, source=excluded.source`,
		x.ID, x.Order, x.Enabled, x.Agent, x.SessionID, x.GrantID, x.Kind, x.Cwd, x.Pattern, x.Action, x.Reason, tsp(x.ExpiresAt), x.Source, ts(x.CreatedAt))
	return err
}

func (s *Store) DeleteRule(id string) error {
	_, err := s.db.Exec(`DELETE FROM rules WHERE id=?`, id)
	return err
}

// DeletePolicyRules removes the regexp rules of the former policy engine
// (seed and user rules); only temporary approvals remain in the table.
func (s *Store) DeletePolicyRules() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM rules WHERE source != 'approval'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PurgeExpiredRules removes approval-sourced rules that expired more than a day ago.
func (s *Store) PurgeExpiredRules() {
	_, _ = s.db.Exec(`DELETE FROM rules WHERE source='approval' AND expires_at IS NOT NULL AND expires_at < ?`, ts(time.Now().Add(-24*time.Hour)))
}

// ---- ops (history without output) ----

func (s *Store) PutOp(o model.Op) error {
	var dec any
	if o.Decision != nil {
		b, _ := json.Marshal(o.Decision)
		dec = string(b)
	}
	var exit any
	if o.ExitCode != nil {
		exit = *o.ExitCode
	}
	_, err := s.db.Exec(`INSERT INTO ops(id,session_id,grant_id,agent_name,kind,command,message,state,decision,exit_code,error,output_len,truncated,created_at,started_at,finished_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET state=excluded.state, decision=excluded.decision, exit_code=excluded.exit_code, error=excluded.error,
		output_len=excluded.output_len, truncated=excluded.truncated, started_at=excluded.started_at, finished_at=excluded.finished_at`,
		o.ID, o.SessionID, o.GrantID, o.AgentName, o.Kind, o.Command, o.Message, o.State, dec, exit, o.Error, o.OutputLen, o.Truncated,
		ts(o.CreatedAt), tsp(o.StartedAt), tsp(o.FinishedAt))
	return err
}

func (s *Store) ListOps(sessionID string, limit int) ([]model.Op, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id,session_id,grant_id,agent_name,kind,command,message,state,decision,exit_code,error,output_len,truncated,created_at,started_at,finished_at
		FROM ops WHERE session_id=? ORDER BY created_at DESC LIMIT ?`, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Op
	for rows.Next() {
		var o model.Op
		var dec sql.NullString
		var exit sql.NullInt64
		var created string
		var started, finished sql.NullString
		if err := rows.Scan(&o.ID, &o.SessionID, &o.GrantID, &o.AgentName, &o.Kind, &o.Command, &o.Message, &o.State, &dec, &exit, &o.Error, &o.OutputLen, &o.Truncated, &created, &started, &finished); err != nil {
			return nil, err
		}
		if dec.Valid {
			var d model.Decision
			if json.Unmarshal([]byte(dec.String), &d) == nil {
				o.Decision = &d
			}
		}
		if exit.Valid {
			v := int(exit.Int64)
			o.ExitCode = &v
		}
		o.CreatedAt = mustTS(created)
		o.StartedAt, o.FinishedAt = parseTS(started), parseTS(finished)
		out = append(out, o)
	}
	return out, rows.Err()
}

// ---- audit ----

func (s *Store) AppendAudit(e model.AuditEvent) error {
	d, _ := json.Marshal(e.Detail)
	if e.Detail == nil {
		d = []byte("{}")
	}
	_, err := s.db.Exec(`INSERT INTO audit(ts,type,session_id,agent,op_id,detail) VALUES(?,?,?,?,?,?)`, ts(e.TS), e.Type, e.SessionID, e.Agent, e.OpID, string(d))
	return err
}

type AuditFilter struct {
	SessionID string
	Agent     string
	Type      string
	Since     *time.Time
	Until     *time.Time
	BeforeID  int64
	Limit     int
}

func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]model.AuditEvent, error) {
	var where []string
	var args []any
	if f.SessionID != "" {
		where = append(where, "session_id=?")
		args = append(args, f.SessionID)
	}
	if f.Agent != "" {
		where = append(where, "agent LIKE ?")
		args = append(args, "%"+f.Agent+"%")
	}
	if f.Type != "" {
		where = append(where, "type LIKE ?")
		args = append(args, f.Type+"%")
	}
	if f.Since != nil {
		where = append(where, "ts>=?")
		args = append(args, ts(*f.Since))
	}
	if f.Until != nil {
		where = append(where, "ts<=?")
		args = append(args, ts(*f.Until))
	}
	if f.BeforeID > 0 {
		where = append(where, "id<?")
		args = append(args, f.BeforeID)
	}
	q := `SELECT id,ts,type,session_id,agent,op_id,detail FROM audit`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AuditEvent
	for rows.Next() {
		var e model.AuditEvent
		var t, d string
		if err := rows.Scan(&e.ID, &t, &e.Type, &e.SessionID, &e.Agent, &e.OpID, &d); err != nil {
			return nil, err
		}
		e.TS = mustTS(t)
		_ = json.Unmarshal([]byte(d), &e.Detail)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) PurgeAudit(olderThan time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM audit WHERE ts < ?`, ts(olderThan))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
