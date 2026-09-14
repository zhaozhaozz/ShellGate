package sshconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolveFirstValueWinsAndDefaults(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "extra.conf", "Host extra\n  HostName 10.0.0.9\n  User eve\n")
	cfg := write(t, dir, "config", `
# comment
IdentityFile ~/.ssh/global_key
Include extra.conf

Host web web-prod
  HostName web.example.com
  User deploy
  Port 2200
  IdentityFile ~/.ssh/web_key

Host web-prod
  User root

Host bastion
  HostName bastion.example.com

Host internal
  HostName 10.1.2.3
  ProxyJump bastion

Host *.corp
  User corpuser
  HostName %h.example.net

Host !web-prod web*
  Port 2222

Match host web
  User ignored

Host *
  User fallback
  Port 22
`)
	c, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	aliases := c.Aliases()
	want := []string{"extra", "web", "web-prod", "bastion", "internal"}
	if len(aliases) != len(want) {
		t.Fatalf("aliases %v, want %v", aliases, want)
	}
	for i := range want {
		if aliases[i] != want[i] {
			t.Fatalf("aliases %v, want %v", aliases, want)
		}
	}
	home, _ := os.UserHomeDir()

	web := c.Resolve("web")
	if web.HostName != "web.example.com" || web.User != "deploy" || web.Port != 2200 {
		t.Fatalf("web: %+v", web)
	}
	if len(web.IdentityFiles) != 2 || web.IdentityFiles[0] != filepath.Join(home, ".ssh/global_key") || web.IdentityFiles[1] != filepath.Join(home, ".ssh/web_key") {
		t.Fatalf("web identities: %v", web.IdentityFiles)
	}
	if !filepath.IsAbs(web.Source) || filepath.Base(web.Source) != "config" {
		t.Fatalf("source %q", web.Source)
	}

	// The first block (Host web web-prod) sets User deploy before "Host web-prod" sets root.
	prod := c.Resolve("web-prod")
	if prod.User != "deploy" || prod.Port != 2200 {
		t.Fatalf("web-prod first-wins: %+v", prod)
	}

	bas := c.Resolve("bastion")
	if bas.User != "fallback" || bas.Port != 22 || bas.HostName != "bastion.example.com" {
		t.Fatalf("bastion defaults: %+v", bas)
	}
	if in := c.Resolve("internal"); in.ProxyJump != "bastion" {
		t.Fatalf("proxyjump: %+v", in)
	}
	if ex := c.Resolve("extra"); ex.HostName != "10.0.0.9" || ex.User != "eve" {
		t.Fatalf("include: %+v", ex)
	}
	// Wildcard block with %h token; negated pattern excludes web-prod from Port 2222.
	if x := c.Resolve("db.corp"); x.HostName != "db.corp.example.net" || x.User != "corpuser" {
		t.Fatalf("token expansion: %+v", x)
	}
	if x := c.Resolve("webx"); x.Port != 2222 {
		t.Fatalf("negation/glob: %+v", x)
	}
}

func TestMissingFileIsEmpty(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope"))
	if err != nil || len(c.Aliases()) != 0 {
		t.Fatalf("missing file: %v %v", err, c.Aliases())
	}
}

func TestSplitLineQuotesAndEquals(t *testing.T) {
	k, v := splitLine(`IdentityFile "~/my keys/id" second`)
	if k != "identityfile" || len(v) != 2 || v[0] != "~/my keys/id" || v[1] != "second" {
		t.Fatalf("%q %v", k, v)
	}
	k, v = splitLine("Port=2201")
	if k != "port" || len(v) != 1 || v[0] != "2201" {
		t.Fatalf("%q %v", k, v)
	}
}
