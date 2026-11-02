package term

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// JumpHost is one jump hop. Hops authenticate with a key file, an inline key
// or a password and go through the same host-key confirmation as the target.
type JumpHost struct {
	Host         string
	Port         int
	User         string
	Password     string
	IdentityFile string
	PrivateKey   string
	Passphrase   string
}

type SSHOptions struct {
	Host         string
	Port         int
	User         string
	Password     string
	PrivateKey   string // PEM
	Passphrase   string
	IdentityFile string // PEM file on this host, read at dial time when PrivateKey is empty
	Jumps        []JumpHost
	Proxy        *Proxy // optional HTTP / SOCKS5 proxy for the first hop
	Cols, Rows   int
	KnownHosts   string // path to the known_hosts file managed by ShellGate
	Interactor   Interactor
	Timeout      time.Duration
	Log          func(line string) // optional verbose progress log (shown to the user while connecting)
}

func (o SSHOptions) logf(format string, a ...any) {
	if o.Log != nil {
		o.Log(fmt.Sprintf(format, a...))
	}
}

// endpoint is what one hop (jump or target) needs to authenticate.
type endpoint struct {
	host, user                                     string
	port                                           int
	password, privateKey, passphrase, identityFile string
}

func (e endpoint) addr() string { return net.JoinHostPort(e.host, fmt.Sprint(e.port)) }

type dialFunc func(ctx context.Context, addr string) (net.Conn, error)

type sshBackend struct {
	client  *ssh.Client
	jumps   []*ssh.Client
	session *ssh.Session
	stdin   io.WriteCloser
	stdout  io.Reader
	label   string
	closeMu sync.Once
	done    chan struct{}
}

// DialSSH connects (through any ProxyJump hops), authenticates — delegating
// host key confirmation and keyboard-interactive prompts to the Interactor —
// and opens a PTY shell. It returns the backend and the target's host key
// fingerprint.
func DialSSH(ctx context.Context, o SSHOptions) (Backend, string, error) {
	if o.Port == 0 {
		o.Port = 22
	}
	if o.Timeout == 0 {
		o.Timeout = 30 * time.Second
	}
	nd := net.Dialer{Timeout: o.Timeout}
	dial := dialFunc(func(ctx context.Context, addr string) (net.Conn, error) { return nd.DialContext(ctx, "tcp", addr) })
	if p := o.Proxy; p != nil {
		// Only the first hop goes through the proxy; later hops are tunnelled
		// through the SSH connection of the previous one.
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			c, err := p.DialContextLog(ctx, &nd, addr, o.logf)
			if err != nil {
				return nil, err
			}
			return &proxiedConn{Conn: c, proxy: p}, nil
		}
	}

	var jumps []*ssh.Client
	closeJumps := func() {
		for i := len(jumps) - 1; i >= 0; i-- {
			jumps[i].Close()
		}
	}
	started := time.Now()
	for i, j := range o.Jumps {
		ep := endpoint{host: j.Host, port: j.Port, user: j.User, password: j.Password, privateKey: j.PrivateKey, passphrase: j.Passphrase, identityFile: j.IdentityFile}
		if ep.port == 0 {
			ep.port = 22
		}
		if ep.user == "" {
			ep.user = o.User
		}
		o.logf("跳板 %d/%d：%s@%s", i+1, len(o.Jumps), ep.user, ep.addr())
		c, _, err := dialClient(ctx, dial, ep, o)
		if err != nil {
			closeJumps()
			return nil, "", fmt.Errorf("jump host %s: %w", ep.addr(), err)
		}
		jumps = append(jumps, c)
		via := c
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			// ssh.Client.Dial has no context; close the tunnel if ctx ends first.
			stop := context.AfterFunc(ctx, func() { via.Close() })
			defer stop()
			return via.Dial("tcp", addr)
		}
	}

	target := endpoint{host: o.Host, port: o.Port, user: o.User, password: o.Password, privateKey: o.PrivateKey, passphrase: o.Passphrase, identityFile: o.IdentityFile}
	if len(o.Jumps) > 0 {
		o.logf("经跳板连接目标 %s@%s", target.user, target.addr())
	}
	client, fingerprint, err := dialClient(ctx, dial, target, o)
	if err != nil {
		closeJumps()
		return nil, "", err
	}
	fail := func(err error) (Backend, string, error) {
		client.Close()
		closeJumps()
		return nil, "", err
	}

	o.logf("打开会话通道")
	sess, err := client.NewSession()
	if err != nil {
		return fail(err)
	}
	cols, rows := o.Cols, o.Rows
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 36
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}
	o.logf("请求 PTY xterm-256color %dx%d", cols, rows)
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		sess.Close()
		return fail(err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		return fail(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		return fail(err)
	}
	sess.Stderr = nil // with a PTY everything arrives on stdout
	o.logf("启动远端 shell")
	if err := sess.Shell(); err != nil {
		sess.Close()
		return fail(err)
	}
	o.logf("已连接（耗时 %.1fs）", time.Since(started).Seconds())
	label := fmt.Sprintf("%s@%s", o.User, target.addr())
	if len(o.Jumps) > 0 {
		label += fmt.Sprintf(" via %s", o.Jumps[len(o.Jumps)-1].Host)
	}
	if o.Proxy != nil {
		label += fmt.Sprintf(" (proxy %s)", o.Proxy.Addr)
	}
	b := &sshBackend{client: client, jumps: jumps, session: sess, stdin: stdin, stdout: stdout, label: label, done: make(chan struct{})}
	go b.keepalive()
	return b, fingerprint, nil
}

// dialClient performs the TCP dial (direct or through a jump) and the SSH
// handshake for one endpoint.
func dialClient(ctx context.Context, dial dialFunc, ep endpoint, o SSHOptions) (*ssh.Client, string, error) {
	var fingerprint string
	hostKeyCB := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		o.logf("收到主机密钥 %s %s", key.Type(), fp)
		known, err := knownhosts.New(o.KnownHosts)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			known = func(string, net.Addr, ssh.PublicKey) error { return &knownhosts.KeyError{} }
		}
		kerr := known(hostname, remote, key)
		if kerr == nil {
			o.logf("主机密钥与 known_hosts 记录一致")
			fingerprint = fp
			return nil
		}
		var ke *knownhosts.KeyError
		if !errors.As(kerr, &ke) {
			return kerr
		}
		changed := len(ke.Want) > 0
		if changed {
			o.logf("警告：主机密钥与 known_hosts 中的记录不同")
		} else {
			o.logf("未知主机，等待用户确认指纹")
		}
		if o.Interactor == nil {
			return fmt.Errorf("host key %s not trusted (changed=%v)", fp, changed)
		}
		ok, err := o.Interactor.ConfirmHostKey(ctx, hostname, key.Type(), fp, changed)
		if err != nil {
			return err
		}
		if !ok {
			o.logf("用户拒绝了主机密钥")
			return fmt.Errorf("host key %s rejected by user", fp)
		}
		if err := rememberHostKey(o.KnownHosts, hostname, key, changed); err != nil {
			return err
		}
		o.logf("已接受主机密钥并写入 known_hosts")
		fingerprint = fp
		return nil
	}

	methods, err := authMethods(ctx, ep, o)
	if err != nil {
		return nil, "", err
	}
	cfg := &ssh.ClientConfig{
		User: ep.user, Auth: methods, HostKeyCallback: hostKeyCB, Timeout: o.Timeout,
		BannerCallback: func(msg string) error {
			for _, l := range strings.Split(strings.TrimRight(msg, "\r\n"), "\n") {
				o.logf("服务器横幅：%s", strings.TrimRight(l, "\r"))
			}
			return nil
		},
	}
	addr := ep.addr()
	o.logf("连接 %s …", addr)
	t0 := time.Now()
	raw, err := dial(ctx, addr)
	if err != nil {
		o.logf("TCP 连接失败：%v", err)
		return nil, "", fmt.Errorf("dial %s: %w", addr, err)
	}
	pc, viaProxy := raw.(*proxiedConn)
	if viaProxy {
		o.logf("等待目标 SSH 服务器 %s 响应（用户 %s）", addr, ep.user)
	} else {
		o.logf("TCP 已连接 %s（%.0f ms），等待 SSH 服务器响应（用户 %s）", raw.RemoteAddr(), float64(time.Since(t0).Microseconds())/1000, ep.user)
	}
	// The first bytes from the server are its SSH version line: only then is
	// the target known to be reached (through a proxy that answered early,
	// the TCP / proxy steps above do not prove it).
	conn := &firstReadConn{Conn: raw, start: time.Now(), onFirst: func(d time.Duration) {
		o.logf("SSH 服务器已响应（%d ms），SSH 连接已建立，开始握手", d.Milliseconds())
	}}
	// Auth prompts may take minutes (the user answers in the browser), so the
	// handshake deadline is governed by ctx rather than a fixed timeout.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	stop()
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			o.logf("已取消：%v", ctx.Err())
			return nil, "", fmt.Errorf("connect cancelled: %w", ctx.Err())
		}
		if !conn.gotData() {
			// Closed before the server said anything.
			if viaProxy {
				err = fmt.Errorf("代理 %s 接受了请求，但 %.0f 秒内没有收到 %s 的任何数据就断开了：代理很可能连不上目标（检查代理的规则 / 出口节点，以及目标地址、端口和防火墙）：%w",
					pc.proxy.Addr, time.Since(conn.start).Seconds(), addr, err)
			} else {
				err = fmt.Errorf("TCP 已连接，但 %s 没有发送 SSH 版本信息就断开了（端口可能不是 SSH 服务，或被防火墙 / 负载均衡中断）：%w", addr, err)
			}
		}
		o.logf("握手/认证失败：%v", err)
		return nil, "", fmt.Errorf("ssh %s: %w", addr, err)
	}
	o.logf("认证成功，服务器版本 %s", strings.TrimSpace(string(c.ServerVersion())))
	return ssh.NewClient(c, chans, reqs), fingerprint, nil
}

// authMethods builds the auth method list: key (inline PEM or identity file),
// password, then keyboard-interactive relayed to the UI. Each method logs when
// the server actually tries it.
func authMethods(ctx context.Context, ep endpoint, o SSHOptions) ([]ssh.AuthMethod, error) {
	ia := o.Interactor
	var methods []ssh.AuthMethod
	var offered []string
	pem := strings.TrimSpace(ep.privateKey)
	keySource := "内联私钥"
	if pem == "" && ep.identityFile != "" {
		b, err := os.ReadFile(ep.identityFile)
		if err != nil {
			o.logf("读取私钥文件失败：%v", err)
			return nil, fmt.Errorf("identity file: %w", err)
		}
		pem = strings.TrimSpace(string(b))
		keySource = "私钥文件 " + ep.identityFile
	}
	if pem != "" {
		var signer ssh.Signer
		var err error
		if ep.passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(pem), []byte(ep.passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(pem))
		}
		if err != nil {
			var pe *ssh.PassphraseMissingError
			if errors.As(err, &pe) && ia != nil {
				label := "Private key is encrypted"
				if ep.identityFile != "" {
					label = "Private key " + ep.identityFile + " is encrypted"
				}
				ans, perr := ia.Prompt(ctx, label, []Prompt{{Text: "Key passphrase: ", Echo: false}})
				if perr != nil {
					return nil, perr
				}
				if len(ans) == 1 {
					signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(pem), []byte(ans[0]))
				}
			}
			if err != nil {
				o.logf("私钥无法解析：%v", err)
				return nil, fmt.Errorf("private key: %w", err)
			}
		}
		o.logf("准备公钥认证：%s（%s %s）", keySource, signer.PublicKey().Type(), ssh.FingerprintSHA256(signer.PublicKey()))
		offered = append(offered, "publickey")
		methods = append(methods, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			o.logf("尝试公钥认证")
			return []ssh.Signer{signer}, nil
		}))
	}
	if ep.password != "" {
		offered = append(offered, "password")
		methods = append(methods, ssh.PasswordCallback(func() (string, error) {
			o.logf("尝试密码认证")
			return ep.password, nil
		}))
	}
	offered = append(offered, "keyboard-interactive")
	o.logf("可用认证方式：%s", strings.Join(offered, ", "))
	passwordUsed := false
	methods = append(methods, ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
		if len(questions) == 0 {
			o.logf("服务器发起键盘交互认证（无提示）")
			return nil, nil
		}
		o.logf("服务器发起键盘交互认证：%d 个提示", len(questions))
		// A lone password question is answered with the stored password first.
		if ep.password != "" && !passwordUsed && len(questions) == 1 && strings.Contains(strings.ToLower(questions[0]), "password") {
			passwordUsed = true
			o.logf("用保存的密码回答密码提示")
			return []string{ep.password}, nil
		}
		if ia == nil {
			return nil, errors.New("interactive authentication required but no UI attached")
		}
		o.logf("等待用户在浏览器中回答提示")
		prompts := make([]Prompt, len(questions))
		for i, q := range questions {
			prompts[i] = Prompt{Text: q, Echo: echos[i]}
		}
		return ia.Prompt(ctx, strings.TrimSpace(name+"\n"+instruction), prompts)
	}))
	return methods, nil
}

func rememberHostKey(path, host string, key ssh.PublicKey, replace bool) error {
	line := knownhosts.Line([]string{host}, key)
	if replace {
		// Drop stale entries for this host before appending the new one.
		old, err := os.ReadFile(path)
		if err == nil {
			var keep []string
			for _, l := range strings.Split(string(old), "\n") {
				f := strings.Fields(l)
				if len(f) >= 3 && (f[0] == host || f[0] == knownhosts.Normalize(host)) {
					continue
				}
				if strings.TrimSpace(l) != "" {
					keep = append(keep, l)
				}
			}
			if err := os.WriteFile(path, []byte(strings.Join(keep, "\n")+"\n"), 0o600); err != nil {
				return err
			}
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line + "\n")
	return err
}

func (b *sshBackend) keepalive() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-b.done:
			return
		case <-t.C:
			if _, _, err := b.client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				b.Close()
				return
			}
		}
	}
}

func (b *sshBackend) Read(p []byte) (int, error)  { return b.stdout.Read(p) }
func (b *sshBackend) Write(p []byte) (int, error) { return b.stdin.Write(p) }
func (b *sshBackend) Resize(cols, rows int) error { return b.session.WindowChange(rows, cols) }
func (b *sshBackend) Describe() string            { return b.label }

func (b *sshBackend) Close() error {
	b.closeMu.Do(func() {
		close(b.done)
		b.session.Close()
		b.client.Close()
		for i := len(b.jumps) - 1; i >= 0; i-- {
			b.jumps[i].Close()
		}
	})
	return nil
}

func (b *sshBackend) Wait() error {
	err := b.session.Wait()
	b.Close()
	if err == nil {
		return nil
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		return fmt.Errorf("remote shell exited with status %d", ee.ExitStatus())
	}
	return fmt.Errorf("ssh connection lost: %v", err)
}

// proxiedConn marks a connection that goes through a proxy.
type proxiedConn struct {
	net.Conn
	proxy *Proxy
}

// firstReadConn calls onFirst once, when the first bytes arrive.
type firstReadConn struct {
	net.Conn
	start   time.Time
	onFirst func(time.Duration)
	got     atomic.Bool
}

func (c *firstReadConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.got.CompareAndSwap(false, true) {
		c.onFirst(time.Since(c.start))
	}
	return n, err
}

func (c *firstReadConn) gotData() bool { return c.got.Load() }
