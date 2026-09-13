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

type SSHOptions struct {
	Host       string
	Port       int
	User       string
	Password   string
	PrivateKey string // PEM
	Passphrase string
	Cols, Rows int
	KnownHosts string // path to the known_hosts file managed by ShellGate
	Interactor Interactor
	Timeout    time.Duration
}

type sshBackend struct {
	client  *ssh.Client
	session *ssh.Session
	stdin   io.WriteCloser
	stdout  io.Reader
	label   string
	closeMu sync.Once
	done    chan struct{}
}

// DialSSH connects, authenticates (delegating host key confirmation and
// keyboard-interactive prompts to the Interactor) and opens a PTY shell.
// It returns the backend and the accepted host key fingerprint.
func DialSSH(ctx context.Context, o SSHOptions) (Backend, string, error) {
	if o.Port == 0 {
		o.Port = 22
	}
	if o.Timeout == 0 {
		o.Timeout = 30 * time.Second
	}
	addr := net.JoinHostPort(o.Host, fmt.Sprint(o.Port))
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

	var methods []ssh.AuthMethod
	if strings.TrimSpace(o.PrivateKey) != "" {
		var signer ssh.Signer
		var err error
		if o.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(o.PrivateKey), []byte(o.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(o.PrivateKey))
		}
		if err != nil {
			var pe *ssh.PassphraseMissingError
			if errors.As(err, &pe) && o.Interactor != nil {
				ans, perr := o.Interactor.Prompt(ctx, "Private key is encrypted", []Prompt{{Text: "Key passphrase: ", Echo: false}})
				if perr != nil {
					return nil, "", perr
				}
				if len(ans) == 1 {
					signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(o.PrivateKey), []byte(ans[0]))
				}
			}
			if err != nil {
				return nil, "", fmt.Errorf("private key: %w", err)
			}
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if o.Password != "" {
		methods = append(methods, ssh.Password(o.Password))
	}
	passwordUsed := false
	methods = append(methods, ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
		if len(questions) == 0 {
			return nil, nil
		}
		// A lone password question is answered with the stored password first.
		if o.Password != "" && !passwordUsed && len(questions) == 1 && strings.Contains(strings.ToLower(questions[0]), "password") {
			passwordUsed = true
			return []string{o.Password}, nil
		}
		if o.Interactor == nil {
			return nil, errors.New("interactive authentication required but no UI attached")
		}
		prompts := make([]Prompt, len(questions))
		for i, q := range questions {
			prompts[i] = Prompt{Text: q, Echo: echos[i]}
		}
		return o.Interactor.Prompt(ctx, strings.TrimSpace(name+"\n"+instruction), prompts)
	}))

	cfg := &ssh.ClientConfig{
		User:            o.User,
		Auth:            methods,
		HostKeyCallback: hostKeyCB,
		Timeout:         o.Timeout,
	}
	d := net.Dialer{Timeout: o.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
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
	client := ssh.NewClient(c, chans, reqs)

	sess, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, "", err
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
		client.Close()
		return nil, "", err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		client.Close()
		return nil, "", err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		client.Close()
		return nil, "", err
	}
	sess.Stderr = nil // with a PTY everything arrives on stdout
	if err := sess.Shell(); err != nil {
		sess.Close()
		client.Close()
		return nil, "", err
	}
	b := &sshBackend{client: client, session: sess, stdin: stdin, stdout: stdout, label: fmt.Sprintf("%s@%s", o.User, addr), done: make(chan struct{})}
	go b.keepalive()
	return b, fingerprint, nil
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
