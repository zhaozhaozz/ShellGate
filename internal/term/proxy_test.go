package term

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// echoServer accepts connections and echoes one line back.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// testProxy is a minimal SOCKS5 or HTTP CONNECT proxy recording the targets
// it was asked for.
type testProxy struct {
	mu      sync.Mutex
	targets []string
	user    string
	pass    string
	early   bool // HTTP: send the target's first bytes together with the 200 response
}

func (p *testProxy) record(target string) {
	p.mu.Lock()
	p.targets = append(p.targets, target)
	p.mu.Unlock()
}

func (p *testProxy) serve(t *testing.T, kind string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if kind == "socks5" {
				go p.socks(c)
			} else {
				go p.http(c)
			}
		}
	}()
	return ln.Addr().String()
}

func pipe(a, b net.Conn) {
	go func() { _, _ = io.Copy(a, b); a.Close() }()
	_, _ = io.Copy(b, a)
	b.Close()
}

func (p *testProxy) socks(c net.Conn) {
	defer c.Close()
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return
	}
	methods := make([]byte, h[1])
	io.ReadFull(c, methods)
	if p.user != "" {
		c.Write([]byte{5, 2})
		var v [2]byte
		io.ReadFull(c, v[:])
		u := make([]byte, v[1])
		io.ReadFull(c, u)
		var pl [1]byte
		io.ReadFull(c, pl[:])
		pw := make([]byte, pl[0])
		io.ReadFull(c, pw)
		if string(u) != p.user || string(pw) != p.pass {
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
	} else {
		c.Write([]byte{5, 0})
	}
	var req [4]byte
	io.ReadFull(c, req[:])
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	case 3:
		var l [1]byte
		io.ReadFull(c, l[:])
		b := make([]byte, l[0])
		io.ReadFull(c, b)
		host = string(b)
	}
	var pb [2]byte
	io.ReadFull(c, pb[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb[:]))))
	p.record(target)
	if host == "localhost" {
		host = "127.0.0.1"
	}
	up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb[:])))))
	if err != nil {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	pipe(c, up)
}

func (p *testProxy) http(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	if p.user != "" {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(p.user+":"+p.pass))
		if req.Header.Get("Proxy-Authorization") != want {
			io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
			return
		}
	}
	p.record(req.Host)
	up, err := net.Dial("tcp", req.Host)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if p.early {
		// Read the client's first line from upstream after echoing it, and
		// send it in the same write as the response.
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\nearly\n")
	} else {
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	}
	pipe(c, up)
}

func roundTrip(t *testing.T, conn net.Conn, msg string) string {
	t.Helper()
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, msg+"\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(line)
}

func TestProxyDial(t *testing.T) {
	echo := echoServer(t)
	_, echoPort, _ := net.SplitHostPort(echo)
	nd := &net.Dialer{Timeout: 3 * time.Second}
	ctx := context.Background()

	cases := []struct {
		name, kind, url, target, recorded string
		proxy                             *testProxy
	}{
		{"socks5 by ip", "socks5", "socks5://%s", echo, echo, &testProxy{}},
		{"socks5h sends the name", "socks5", "socks5h://%s", "localhost:" + echoPort, "localhost:" + echoPort, &testProxy{}},
		{"socks5 resolves locally", "socks5", "socks5://%s", "localhost:" + echoPort, "127.0.0.1:" + echoPort, &testProxy{}},
		{"socks5 with password", "socks5", "socks5://alice:s3cret@%s", echo, echo, &testProxy{user: "alice", pass: "s3cret"}},
		{"http connect", "http", "http://%s", echo, echo, &testProxy{}},
		{"http connect with password", "http", "http://alice:s3cret@%s", echo, echo, &testProxy{user: "alice", pass: "s3cret"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := tc.proxy.serve(t, tc.kind)
			p, err := ParseProxy(strings.Replace(tc.url, "%s", addr, 1))
			if err != nil {
				t.Fatal(err)
			}
			conn, err := p.DialContext(ctx, nd, tc.target)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			if got := roundTrip(t, conn, "hello"); got != "hello" {
				t.Fatalf("echo = %q", got)
			}
			if len(tc.proxy.targets) != 1 || tc.proxy.targets[0] != tc.recorded {
				t.Fatalf("proxy saw %v, want %s", tc.proxy.targets, tc.recorded)
			}
		})
	}

	// Bytes the proxy sends right behind its 200 response are not lost.
	tp := &testProxy{early: true}
	p, _ := ParseProxy("http://" + tp.serve(t, "http"))
	conn, err := p.DialContext(ctx, nd, echo)
	if err != nil {
		t.Fatal(err)
	}
	if got := roundTrip(t, conn, "x"); got != "early" {
		t.Fatalf("buffered bytes = %q", got)
	}
}

func TestProxyErrors(t *testing.T) {
	echo := echoServer(t)
	nd := &net.Dialer{Timeout: 3 * time.Second}
	ctx := context.Background()

	socksAuth := &testProxy{user: "alice", pass: "right"}
	sa := socksAuth.serve(t, "socks5")
	for _, raw := range []string{"socks5://" + sa, "socks5://alice:wrong@" + sa} {
		p, _ := ParseProxy(raw)
		if _, err := p.DialContext(ctx, nd, echo); err == nil {
			t.Fatalf("%s: expected an authentication error", raw)
		}
	}
	httpAuth := &testProxy{user: "alice", pass: "right"}
	p, _ := ParseProxy("http://" + httpAuth.serve(t, "http"))
	if _, err := p.DialContext(ctx, nd, echo); err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("expected 407, got %v", err)
	}
	refused := &testProxy{}
	p, _ = ParseProxy("socks5://" + refused.serve(t, "socks5"))
	if _, err := p.DialContext(ctx, nd, "127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "拒绝") {
		t.Fatalf("expected connection refused through the proxy, got %v", err)
	}
	p, _ = ParseProxy("http://127.0.0.1:1")
	if _, err := p.DialContext(ctx, nd, echo); err == nil || !strings.Contains(err.Error(), "连接代理") {
		t.Fatalf("expected proxy dial error, got %v", err)
	}
}

func TestParseProxy(t *testing.T) {
	p, err := ParseProxy(" SOCKS5://bob:pw@proxy.local:1080 ")
	if err != nil {
		t.Fatal(err)
	}
	if p.Scheme != "socks5" || p.Addr != "proxy.local:1080" || p.User != "bob" || p.Password != "pw" || p.String() != "socks5://bob@proxy.local:1080" {
		t.Fatalf("parsed %+v / %s", p, p)
	}
	for _, bad := range []string{"proxy:1080", "ftp://h:1", "socks5://h", "http://h:0", "http://h:8080/path", "socks4://h:1080"} {
		if _, err := ParseProxy(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

// TestSSHThroughProxyThatCannotReachTarget mimics proxies (Clash and others)
// that accept the request, then close the tunnel when the target is
// unreachable: the error must say the target never answered, and the log
// must keep "proxy accepted" apart from "SSH server responded".
func TestSSHThroughProxyThatCannotReachTarget(t *testing.T) {
	// A target that accepts and closes without sending anything stands in
	// for the proxy giving up.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
			c.Close()
		}
	}()
	tp := &testProxy{}
	p, _ := ParseProxy("socks5://" + tp.serve(t, "socks5"))
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(port)
	var mu sync.Mutex
	var lines []string
	_, _, err = DialSSH(context.Background(), SSHOptions{Host: host, Port: n, User: "u", Password: "x", Proxy: p,
		KnownHosts: t.TempDir() + "/known_hosts", Timeout: 5 * time.Second,
		Log: func(l string) { mu.Lock(); lines = append(lines, l); mu.Unlock() }})
	if err == nil || !strings.Contains(err.Error(), "代理很可能连不上目标") {
		t.Fatalf("error = %v", err)
	}
	log := strings.Join(lines, "\n")
	for _, want := range []string{"代理已连接", "代理已接受转发请求", "等待目标 SSH 服务器"} {
		if !strings.Contains(log, want) {
			t.Fatalf("log misses %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "SSH 服务器已响应") {
		t.Fatalf("no SSH response was received:\n%s", log)
	}
}
