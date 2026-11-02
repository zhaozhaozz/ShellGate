package term

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Proxy is an HTTP(S) CONNECT or SOCKS5 proxy that carries the first hop of
// an SSH connection (the target, or the first ProxyJump host).
type Proxy struct {
	Scheme   string // socks5 (resolve the target here) | socks5h (the proxy resolves it) | http | https
	Addr     string // proxy host:port
	User     string
	Password string
}

// ParseProxy parses socks5://[user[:pass]@]host:port, socks5h://...,
// http://... or https://... The port is required so that no default port
// is ever guessed.
func ParseProxy(raw string) (*Proxy, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("代理地址无效：%v", err)
	}
	p := &Proxy{Scheme: strings.ToLower(u.Scheme), Addr: u.Host}
	switch p.Scheme {
	case "socks5", "socks5h", "http", "https":
	default:
		return nil, fmt.Errorf("代理只支持 socks5://、socks5h://、http://、https://，收到 %q", raw)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("代理地址需要主机和端口，例如 %s://127.0.0.1:1080", p.Scheme)
	}
	if n, err := strconv.Atoi(u.Port()); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("代理端口无效：%q", u.Port())
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("代理地址只能包含协议、用户名、主机和端口：%q", raw)
	}
	if u.User != nil {
		p.User = u.User.Username()
		p.Password, _ = u.User.Password()
	}
	return p, nil
}

// String is the proxy URL without its password (safe to show and store).
func (p *Proxy) String() string {
	u := url.URL{Scheme: p.Scheme, Host: p.Addr}
	if p.User != "" {
		u.User = url.User(p.User)
	}
	return u.String()
}

// DialContext opens a TCP tunnel to addr through the proxy.
func (p *Proxy) DialContext(ctx context.Context, nd *net.Dialer, addr string) (net.Conn, error) {
	return p.DialContextLog(ctx, nd, addr, nil)
}

// kind names the proxy protocol for logs.
func (p *Proxy) kind() string {
	if strings.HasPrefix(p.Scheme, "socks") {
		return "SOCKS5"
	}
	return "HTTP CONNECT"
}

// DialContextLog is DialContext reporting each stage to logf (may be nil):
// reaching the proxy and the proxy accepting the request are logged
// separately. A proxy that accepts only promises to try: many (Clash, for
// one) answer before they have reached the target, so whether the target is
// reachable shows only when it sends data.
func (p *Proxy) DialContextLog(ctx context.Context, nd *net.Dialer, addr string, logf func(format string, a ...any)) (net.Conn, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	logf("连接代理 %s（%s）…", p.Addr, p.kind())
	t0 := time.Now()
	conn, err := nd.DialContext(ctx, "tcp", p.Addr)
	if err != nil {
		return nil, fmt.Errorf("连接代理 %s 失败：%w", p.Addr, err)
	}
	logf("代理已连接（%d ms），请求代理转发到 %s", time.Since(t0).Milliseconds(), addr)
	t1 := time.Now()
	// The proxy handshake is bounded by the dial timeout (and the context);
	// the tunnel itself has no deadline.
	var dl time.Time
	if nd.Timeout > 0 {
		dl = time.Now().Add(nd.Timeout)
	}
	if cdl, ok := ctx.Deadline(); ok && (dl.IsZero() || cdl.Before(dl)) {
		dl = cdl
	}
	_ = conn.SetDeadline(dl)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var tunnel net.Conn
	switch p.Scheme {
	case "socks5", "socks5h":
		tunnel, err = p.socks5(ctx, conn, addr)
	case "https":
		host, _, _ := net.SplitHostPort(p.Addr)
		tc := tls.Client(conn, &tls.Config{ServerName: host})
		if err = tc.HandshakeContext(ctx); err != nil {
			err = fmt.Errorf("代理 TLS 握手失败：%w", err)
			break
		}
		tunnel, err = p.connect(tc, addr)
	default:
		tunnel, err = p.connect(conn, addr)
	}
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	logf("代理已接受转发请求（%d ms）；目标是否连通，以收到目标服务器的数据为准", time.Since(t1).Milliseconds())
	return tunnel, nil
}

// connect performs an HTTP CONNECT handshake.
func (p *Proxy) connect(conn net.Conn, addr string) (net.Conn, error) {
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if p.User != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(p.User+":"+p.Password)) + "\r\n"
	}
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		return nil, fmt.Errorf("向代理发送 CONNECT 失败：%w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("读取代理响应失败：%w", err)
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusProxyAuthRequired:
		return nil, fmt.Errorf("代理要求认证（407 %s），请检查代理用户名和密码", http.StatusText(resp.StatusCode))
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return nil, fmt.Errorf("代理拒绝 CONNECT %s：%s", addr, resp.Status)
	}
	if br.Buffered() > 0 {
		// The server already sent SSH bytes behind the response.
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

var socksReplies = map[byte]string{
	1: "代理服务器内部错误", 2: "代理规则不允许该连接", 3: "网络不可达", 4: "主机不可达",
	5: "目标拒绝连接", 6: "TTL 过期", 7: "代理不支持该命令", 8: "代理不支持该地址类型",
}

// socks5 performs a SOCKS5 CONNECT (RFC 1928) with optional username /
// password authentication (RFC 1929).
func (p *Proxy) socks5(ctx context.Context, conn net.Conn, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("目标端口无效：%q", portStr)
	}
	if p.Scheme == "socks5" && net.ParseIP(host) == nil {
		// socks5:// resolves the target on this side (like curl); socks5h://
		// leaves it to the proxy.
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("解析目标 %s 失败（需要由代理解析时用 socks5h://）：%v", host, err)
		}
		host = ips[0].String()
		for _, ip := range ips {
			if ip.To4() != nil {
				host = ip.String()
				break
			}
		}
	}

	methods := []byte{0x00}
	if p.User != "" {
		methods = []byte{0x02, 0x00}
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return nil, fmt.Errorf("SOCKS5 握手失败：%w", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return nil, fmt.Errorf("SOCKS5 握手失败：%w", err)
	}
	if sel[0] != 0x05 {
		return nil, errors.New("代理不是 SOCKS5 服务器")
	}
	switch sel[1] {
	case 0x00:
	case 0x02:
		if p.User == "" {
			return nil, errors.New("SOCKS5 代理要求用户名和密码")
		}
		if len(p.User) > 255 || len(p.Password) > 255 {
			return nil, errors.New("SOCKS5 用户名或密码过长")
		}
		auth := append([]byte{0x01, byte(len(p.User))}, p.User...)
		auth = append(append(auth, byte(len(p.Password))), p.Password...)
		if _, err := conn.Write(auth); err != nil {
			return nil, fmt.Errorf("SOCKS5 认证失败：%w", err)
		}
		var st [2]byte
		if _, err := io.ReadFull(conn, st[:]); err != nil {
			return nil, fmt.Errorf("SOCKS5 认证失败：%w", err)
		}
		if st[1] != 0x00 {
			return nil, errors.New("SOCKS5 代理拒绝了用户名或密码")
		}
	default:
		return nil, errors.New("SOCKS5 代理不接受本客户端支持的认证方式（无认证 / 用户名密码）")
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(append(req, 0x01), ip4...)
		} else {
			req = append(append(req, 0x04), ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("目标主机名过长")
		}
		req = append(append(req, 0x03, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("SOCKS5 CONNECT 失败：%w", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, fmt.Errorf("SOCKS5 CONNECT 失败：%w", err)
	}
	if head[1] != 0x00 {
		msg := socksReplies[head[1]]
		if msg == "" {
			msg = fmt.Sprintf("错误码 %d", head[1])
		}
		return nil, fmt.Errorf("SOCKS5 代理无法连接 %s：%s", addr, msg)
	}
	// Skip the bound address the proxy reports.
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return nil, err
		}
		skip = int(l[0])
	default:
		return nil, errors.New("SOCKS5 响应地址类型无效")
	}
	if _, err := io.ReadFull(conn, make([]byte, skip+2)); err != nil {
		return nil, fmt.Errorf("SOCKS5 CONNECT 失败：%w", err)
	}
	return conn, nil
}
