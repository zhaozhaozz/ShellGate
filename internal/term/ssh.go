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
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// JumpHost is one ProxyJump hop. Hops authenticate with a key file (or an
// inline key) and go through the same host-key confirmation as the target.
type JumpHost struct {
	Host         string
	Port         int
	User         string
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
	Cols, Rows   int
	KnownHosts   string // path to the known_hosts file managed by ShellGate
	Interactor   Interactor
	Timeout      time.Duration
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

	var jumps []*ssh.Client
	closeJumps := func() {
		for i := len(jumps) - 1; i >= 0; i-- {
			jumps[i].Close()
		}
	}
	for _, j := range o.Jumps {
		ep := endpoint{host: j.Host, port: j.Port, user: j.User, privateKey: j.PrivateKey, passphrase: j.Passphrase, identityFile: j.IdentityFile}
		if ep.port == 0 {
			ep.port = 22
		}
		if ep.user == "" {
			ep.user = o.User
		}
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
	if err := sess.Shell(); err != nil {
		sess.Close()
		return fail(err)
	}
	label := fmt.Sprintf("%s@%s", o.User, target.addr())
	if len(o.Jumps) > 0 {
		label += fmt.Sprintf(" via %s", o.Jumps[len(o.Jumps)-1].Host)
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
		known, err := knownhosts.New(o.KnownHosts)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			known = func(string, net.Addr, ssh.PublicKey) error { return &knownhosts.KeyError{} }
		}
		kerr := known(hostname, remote, key)
		if kerr == nil {
			fingerprint = fp
			return nil
		}
		var ke *knownhosts.KeyError
		if !errors.As(kerr, &ke) {
			return kerr
		}
		changed := len(ke.Want) > 0
		if o.Interactor == nil {
			return fmt.Errorf("host key %s not trusted (changed=%v)", fp, changed)
		}
		ok, err := o.Interactor.ConfirmHostKey(ctx, hostname, key.Type(), fp, changed)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("host key %s rejected by user", fp)
		}
		if err := rememberHostKey(o.KnownHosts, hostname, key, changed); err != nil {
			return err
		}
		fingerprint = fp
		return nil
	}

	methods, err := authMethods(ctx, ep, o.Interactor)
	if err != nil {
		return nil, "", err
	}
	cfg := &ssh.ClientConfig{User: ep.user, Auth: methods, HostKeyCallback: hostKeyCB, Timeout: o.Timeout}
	addr := ep.addr()
	conn, err := dial(ctx, addr)
	if err != nil {
		return nil, "", fmt.Errorf("dial %s: %w", addr, err)
	}
	// Auth prompts may take minutes (the user answers in the browser), so the
	// handshake deadline is governed by ctx rather than a fixed timeout.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	stop()
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, "", fmt.Errorf("connect cancelled: %w", ctx.Err())
		}
		return nil, "", fmt.Errorf("ssh %s: %w", addr, err)
	}
	return ssh.NewClient(c, chans, reqs), fingerprint, nil
}

// authMethods builds the auth method list: key (inline PEM or identity file),
// password, then keyboard-interactive relayed to the UI.
func authMethods(ctx context.Context, ep endpoint, ia Interactor) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	pem := strings.TrimSpace(ep.privateKey)
	if pem == "" && ep.identityFile != "" {
		b, err := os.ReadFile(ep.identityFile)
		if err != nil {
			return nil, fmt.Errorf("identity file: %w", err)
		}
		pem = strings.TrimSpace(string(b))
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
				return nil, fmt.Errorf("private key: %w", err)
			}
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if ep.password != "" {
		methods = append(methods, ssh.Password(ep.password))
	}
	passwordUsed := false
	methods = append(methods, ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
		if len(questions) == 0 {
			return nil, nil
		}
		// A lone password question is answered with the stored password first.
		if ep.password != "" && !passwordUsed && len(questions) == 1 && strings.Contains(strings.ToLower(questions[0]), "password") {
			passwordUsed = true
			return []string{ep.password}, nil
		}
		if ia == nil {
			return nil, errors.New("interactive authentication required but no UI attached")
		}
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
