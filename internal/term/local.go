package term

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/creack/pty"
)

type LocalOptions struct {
	Shell string
	Dir   string
	Env   map[string]string
	Cols  int
	Rows  int
}

type localBackend struct {
	cmd  *exec.Cmd
	f    *os.File
	name string
}

// StartLocal spawns an interactive login-less shell on a fresh PTY.
func StartLocal(o LocalOptions) (Backend, error) {
	shell := o.Shell
	if shell == "" {
		shell = os.Getenv("SHELL")
	}
	if shell == "" {
		shell = "/bin/sh"
	}
	if _, err := exec.LookPath(shell); err != nil {
		return nil, fmt.Errorf("shell %q not found: %w", shell, err)
	}
	cmd := exec.Command(shell)
	if o.Dir != "" {
		st, err := os.Stat(o.Dir)
		if err != nil || !st.IsDir() {
			return nil, fmt.Errorf("directory %q not usable", o.Dir)
		}
		cmd.Dir = o.Dir
	}
	env := map[string]string{}
	for _, kv := range os.Environ() {
		for i := 0; i < len(kv); i++ {
			if kv[i] == '=' {
				env[kv[:i]] = kv[i+1:]
				break
			}
		}
	}
	env["TERM"] = "xterm-256color"
	env["SHELLGATE"] = "1"
	for k, v := range o.Env {
		env[k] = v
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		cmd.Env = append(cmd.Env, k+"="+env[k])
	}
	cols, rows := o.Cols, o.Rows
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 36
	}
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, err
	}
	return &localBackend{cmd: cmd, f: f, name: filepath.Base(shell)}, nil
}

func (l *localBackend) Read(p []byte) (int, error) {
	n, err := l.f.Read(p)
	// EIO is how Linux reports "the slave side closed"; treat it as EOF.
	if err != nil && errors.Is(err, syscall.EIO) {
		return n, errEOF
	}
	return n, err
}

var errEOF = errors.New("EOF")

func (l *localBackend) Write(p []byte) (int, error) { return l.f.Write(p) }

func (l *localBackend) Resize(cols, rows int) error {
	return pty.Setsize(l.f, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}

func (l *localBackend) Close() error {
	if l.cmd.Process != nil {
		_ = l.cmd.Process.Signal(syscall.SIGHUP)
	}
	return l.f.Close()
}

func (l *localBackend) Wait() error {
	err := l.cmd.Wait()
	if err == nil {
		return nil
	}
	return fmt.Errorf("shell exited: %v", err)
}

func (l *localBackend) Describe() string { return l.name + " @ localhost" }
