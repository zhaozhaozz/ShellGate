package store

import (
	"reflect"
	"testing"
	"time"

	"github.com/self/shellgate/internal/model"
)

func TestSessionResumeMigrationAndRestart(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Databases from before resume settings have no such column.
	if _, err := st.db.Exec(`ALTER TABLE sessions DROP COLUMN resume_config`); err != nil {
		t.Fatal(err)
	}
	now := ts(time.Now())
	if _, err := st.db.Exec(`INSERT INTO sessions(id,name,kind,target,state,created_at) VALUES('legacy','old','local','bash','running',?)`, now); err != nil {
		t.Fatal(err)
	}
	if err := st.migrate(); err != nil {
		t.Fatal(err)
	}
	lc := &model.LocalConfig{Shell: "/bin/bash", Dir: "/srv/project", Env: map[string]string{"MODE": "test"}}
	for _, state := range []model.SessionState{model.SessionRunning, model.SessionTerminated} {
		v := model.Session{ID: string(state), Name: "persistent", Kind: model.KindLocal, State: state, Controller: model.ControlAgent, ShellUser: "operator", Cols: 93, Rows: 28, CreatedAt: time.Now()}
		if err := st.PutSession(v, lc); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.MarkSessionsDisconnected(); err != nil {
		t.Fatal(err)
	}
	v, cfg, err := st.GetSession("running")
	if err != nil || v.State != model.SessionDisconnected || v.Controller != model.ControlAgent || v.ShellUser != "operator" || v.Cols != 93 || v.Rows != 28 || !reflect.DeepEqual(cfg.Local, lc) {
		t.Fatalf("resume record = %+v, %+v, %v", v, cfg, err)
	}
	if v, _, err := st.GetSession("terminated"); err != nil || v.State != model.SessionTerminated {
		t.Fatalf("human termination changed: %+v, %v", v, err)
	}
	if v, _, err := st.GetSession("legacy"); err != nil || v.State != model.SessionDisconnected || v.Controller != model.ControlHuman {
		t.Fatalf("legacy defaults = %+v, %v", v, err)
	}
}

// TestMigrateConnectionProxies upgrades a database that stored the proxy URL
// on the connection (and its sealed password in proxy_credential).
func TestMigrateConnectionProxies(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.db.Exec(`ALTER TABLE connections ADD COLUMN proxy_credential BLOB`); err != nil {
		t.Fatal(err)
	}
	now := ts(time.Now())
	for i, id := range []string{"con_a", "con_b", "con_c"} {
		cfg := `{"ssh":{"host":"h","port":22,"user":"u","proxy":"socks5://alice@127.0.0.1:1080"}}`
		if id == "con_c" {
			cfg = `{"ssh":{"host":"h","port":22,"user":"u"}}`
		}
		var pw any
		if i == 0 {
			pw = []byte("sealed")
		}
		if _, err := st.db.Exec(`INSERT INTO connections(id,name,kind,config,proxy_credential,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`, id, id, "ssh", cfg, pw, now, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.migrateConnectionProxies(); err != nil {
		t.Fatal(err)
	}
	ps, err := st.ListProxies()
	if err != nil || len(ps) != 1 {
		t.Fatalf("proxies = %+v, %v", ps, err)
	}
	p := ps[0]
	if p.URL != "socks5://alice@127.0.0.1:1080" || !p.HasPassword || p.UsedBy != 2 {
		t.Fatalf("migrated proxy = %+v", p)
	}
	if b, _ := st.GetProxyPassword(p.ID); string(b) != "sealed" {
		t.Fatalf("password not moved: %q", b)
	}
	for _, id := range []string{"con_a", "con_b"} {
		c, err := st.GetConnection(id)
		if err != nil || c.SSH.ProxyID != p.ID {
			t.Fatalf("%s: %+v %v", id, c.SSH, err)
		}
		var url any
		st.db.QueryRow(`SELECT json_extract(config,'$.ssh.proxy') FROM connections WHERE id=?`, id).Scan(&url)
		if url != nil {
			t.Fatalf("%s still carries the URL: %v", id, url)
		}
	}
	if c, _ := st.GetConnection("con_c"); c.SSH.ProxyID != "" {
		t.Fatalf("connection without proxy changed: %+v", c.SSH)
	}
	var n int
	st.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('connections') WHERE name='proxy_credential'`).Scan(&n)
	if n != 0 {
		t.Fatal("proxy_credential column should be dropped")
	}
	// Running again is a no-op.
	if err := st.migrateConnectionProxies(); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultProxy(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	for _, id := range []string{"p1", "p2"} {
		if err := st.PutProxy(model.Proxy{ID: id, Name: id, URL: "http://" + id + ":3128", Source: "user", CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.DefaultProxy(); err != ErrNotFound {
		t.Fatalf("no default expected, got %v", err)
	}
	st.SetDefaultProxy("p1")
	st.SetDefaultProxy("p2")
	d, err := st.DefaultProxy()
	if err != nil || d.ID != "p2" {
		t.Fatalf("default = %+v %v", d, err)
	}
	ps, _ := st.ListProxies()
	if !ps[0].IsDefault || ps[1].IsDefault {
		t.Fatalf("only one default: %+v", ps)
	}
	st.SetDefaultProxy("")
	if _, err := st.DefaultProxy(); err != ErrNotFound {
		t.Fatal("default should be cleared")
	}
}

// TestMigrateRuleColumns upgrades a rules table without grant_id / cwd:
// old approvals keep working and new ones round-trip both fields.
func TestMigrateRuleColumns(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"grant_id", "cwd"} {
		if _, err := st.db.Exec(`ALTER TABLE rules DROP COLUMN ` + c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`INSERT INTO rules(id,ord,action,source,created_at) VALUES('old',1,'allow','approval',?)`, ts(time.Now())); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if st, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := model.Rule{ID: "new", Order: 1, Enabled: true, GrantID: "grt_1", Kind: model.OpExec, Cwd: "/srv/app", Action: model.ActionAllow, Source: "approval", CreatedAt: time.Now()}
	if err := st.PutRule(r); err != nil {
		t.Fatal(err)
	}
	rules, err := st.ListRules()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]model.Rule{}
	for _, x := range rules {
		got[x.ID] = x
	}
	if _, ok := got["old"]; !ok || got["new"].GrantID != "grt_1" || got["new"].Cwd != "/srv/app" {
		t.Fatalf("rules after migration: %+v", rules)
	}
}

func TestMigrateGrantExecutionMode(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`ALTER TABLE grants DROP COLUMN execution_mode`); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []int{0, 1} {
		if _, err := st.db.Exec(`INSERT INTO grants(id,session_id,agent_name,token_hash,capabilities,require_approval,created_at) VALUES(?, 's', 'a', ?, '[]', ?, ?)`, string(rune('a'+flag)), string(rune('a'+flag)), flag, ts(time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for id, want := range map[string]model.ExecutionMode{"a": model.ExecutionPolicy, "b": model.ExecutionAsk} {
		g, err := st.GetGrant(id)
		if err != nil || g.ExecutionMode != want {
			t.Fatalf("migration %s: %+v, %v", id, g, err)
		}
		g.ExecutionMode = model.ExecutionAllow
		if err := st.UpdateGrant(g); err != nil {
			t.Fatal(err)
		}
	}
	// Migration is idempotent and must not restore the old boolean value.
	if err := st.migrate(); err != nil {
		t.Fatal(err)
	}
	g, err := st.GetGrant("b")
	if err != nil || g.ExecutionMode != model.ExecutionAllow || g.RequireApproval {
		t.Fatalf("round-trip: %+v, %v", g, err)
	}
}
