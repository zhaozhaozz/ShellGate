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

func TestProxyFromCommand(t *testing.T) {
	cases := map[string]string{
		"nc -X 5 -x 127.0.0.1:1080 %h %p":                   "socks5://127.0.0.1:1080",
		"nc -x proxy.local %h %p":                           "socks5://proxy.local:1080",
		"/usr/bin/nc -X connect -x proxy:8080 %h %p":        "http://proxy:8080",
		"exec nc -Xconnect -xproxy -P bob %h %p":            "http://bob@proxy:3128",
		"ncat --proxy proxy:1080 --proxy-type socks5 %h %p": "socks5://proxy:1080",
		"ncat --proxy=proxy --proxy-auth=alice %h %p":       "http://alice@proxy:3128",
		"connect -S alice@socks.local:1081 %h %p":           "socks5://alice@socks.local:1081",
		"connect-proxy -H proxy.corp %h %p":                 "http://proxy.corp:3128",
		"corkscrew proxy.corp 8080 %h %p":                   "http://proxy.corp:8080",
		"nc -X 5 -x '[::1]:1080' %h %p":                     "socks5://[::1]:1080",
	}
	for cmd, want := range cases {
		got, ok := ProxyFromCommand(cmd)
		if !ok || got != want {
			t.Errorf("ProxyFromCommand(%q) = %q, %v; want %q", cmd, got, ok, want)
		}
	}
	for _, cmd := range []string{
		"nc %h %p",                                 // no proxy
		"nc -X 4 -x proxy:1080 %h %p",              // SOCKS4
		"nc -X 5 -x proxy:1080 -w 10 %h %p",        // extra option
		"ncat --proxy p:1 --proxy-auth u:pw %h %p", // password in the file
		"ssh -W %h:%p bastion",
		"socat - PROXY:proxy:%h:%p,proxyport=8080",
		"nc -X 5 -x proxy:1080 10.0.0.1 22",
	} {
		if got, ok := ProxyFromCommand(cmd); ok {
			t.Errorf("ProxyFromCommand(%q) = %q, want unsupported", cmd, got)
		}
	}
}

func TestResolveProxyCommand(t *testing.T) {
	dir := t.TempDir()
	cfg := write(t, dir, "config", "Host behind\n  HostName 10.0.0.5\n  ProxyCommand nc -X 5 -x 127.0.0.1:1080 %h %p\n\nHost odd\n  HostName 10.0.0.6\n  ProxyCommand socat - TCP:%h:%p\n")
	c, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if h := c.Resolve("behind"); h.Proxy != "socks5://127.0.0.1:1080" {
		t.Fatalf("behind: proxy = %q", h.Proxy)
	}
	if h := c.Resolve("odd"); h.Proxy != "" || h.ProxyCommand == "" {
		t.Fatalf("odd: %+v", h)
	}
}
