// Package sshingress is the minimal standard-SSH entry point for agents. An
// agent connects with any SSH client using its grant token as the password
// (or a registered public key); it never sees upstream SSH credentials.
//
//	ssh -p 2222 agent@host 'ls -la'   -> exec op (policy checked), prints output, exits with the command's status
//	ssh -p 2222 agent@host            -> attaches to the session; typing needs interactive mode
package sshingress

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/self/shellgate/internal/agentguide"
	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/service"
)

type Server struct {
	svc      *service.Service
	logger   *slog.Logger
	cfg      *ssh.ServerConfig
	ln       net.Listener
	FP       string // host key fingerprint
	wg       sync.WaitGroup
	shutdown chan struct{}
}

func New(svc *service.Service, dataDir string, logger *slog.Logger) (*Server, error) {
	signer, err := loadHostKey(filepath.Join(dataDir, "ssh_host_ed25519_key"))
	if err != nil {
		return nil, err
	}
	s := &Server{svc: svc, logger: logger, FP: ssh.FingerprintSHA256(signer.PublicKey()), shutdown: make(chan struct{})}
	s.cfg = &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			p, err := svc.AuthenticateAgent(string(pw))
			if err != nil {
				return nil, err
			}
			return &ssh.Permissions{Extensions: map[string]string{"grant_id": p.Grant.ID}}, nil
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			p, err := svc.AuthenticateAgentKey(string(ssh.MarshalAuthorizedKey(key)))
			if err != nil {
				return nil, err
			}
			return &ssh.Permissions{Extensions: map[string]string{"grant_id": p.Grant.ID}}, nil
		},
		ServerVersion: "SSH-2.0-ShellGate",
	}
	s.cfg.AddHostKey(signer)
	return s, nil
}

func loadHostKey(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		blk, err := ssh.MarshalPrivateKey(priv, "shellgate ingress")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(blk), 0o600); err != nil {
			return nil, err
		}
		return ssh.NewSignerFromKey(priv)
	}
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}

func (s *Server) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.logger.Info("ssh ingress listening", "addr", addr, "fingerprint", s.FP)
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.shutdown:
				return nil
			default:
				return err
			}
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(conn)
		}()
	}
}

func (s *Server) Close() {
	close(s.shutdown)
	if s.ln != nil {
		s.ln.Close()
	}
}

func (s *Server) handleConn(nc net.Conn) {
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(30 * time.Second))
	sc, chans, reqs, err := ssh.NewServerConn(nc, s.cfg)
	if err != nil {
		s.logger.Debug("ssh handshake failed", "remote", nc.RemoteAddr(), "err", err)
		return
	}
	_ = nc.SetDeadline(time.Time{})
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	grantID := sc.Permissions.Extensions["grant_id"]
	p, err := s.svc.PrincipalForGrant(grantID)
	if err != nil {
		return
	}
	s.svc.Audit(model.AuditEvent{Type: "ssh.connect", SessionID: p.Grant.SessionID, Agent: p.Label(), Detail: map[string]any{"remote": nc.RemoteAddr().String(), "user": sc.User()}})
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		ch, requests, err := nc.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(p, ch, requests)
	}
}

func exitStatus(ch ssh.Channel, code int) {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(code))
	_, _ = ch.SendRequest("exit-status", false, b)
}

func (s *Server) handleSession(p service.Principal, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hasPTY := false
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			hasPTY = true
			_ = req.Reply(true, nil)
		case "env", "window-change", "signal":
			_ = req.Reply(true, nil)
		case "exec":
			var payload struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			_ = req.Reply(true, nil)
			code := s.runExec(ctx, p, ch, payload.Command)
			exitStatus(ch, code)
			return
		case "shell":
			_ = req.Reply(true, nil)
			s.attach(ctx, p, ch, hasPTY)
			exitStatus(ch, 0)
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// runExec submits the command as an exec op and streams the result back.
func (s *Server) runExec(ctx context.Context, p service.Principal, ch ssh.Channel, command string) int {
	stderr := ch.Stderr()
	op, err := s.svc.AgentExec(p, p.Grant.SessionID, service.ExecInput{Command: command, Timeout: 0})
	if err != nil {
		fmt.Fprintf(stderr, "[ShellGate] %v\r\n", err)
		return 126
	}
	if op.State == model.OpDenied {
		fmt.Fprintf(stderr, "[ShellGate] denied: %s\r\n", op.Error)
		return 126
	}
	if op.State == model.OpPendingApproval {
		fmt.Fprintf(stderr, "[ShellGate] waiting for human approval (%s)...\r\n", op.ID)
	}
	deadline := time.Now().Add(10 * time.Minute)
	for {
		cur, err := s.svc.AgentWaitOp(ctx, p, op.ID, time.Until(deadline))
		if err != nil {
			fmt.Fprintf(stderr, "[ShellGate] %v\r\n", err)
			return 125
		}
		if cur.State.Terminal() {
			out, _ := s.svc.AgentOpOutput(p, op.ID, false)
			_, _ = ch.Write([]byte(out.Data))
			if out.Truncated {
				fmt.Fprintf(stderr, "\r\n[ShellGate] output truncated\r\n")
			}
			switch cur.State {
			case model.OpCompleted, model.OpFailed:
				if cur.ExitCode != nil {
					return *cur.ExitCode
				}
				return 1
			case model.OpDenied:
				fmt.Fprintf(stderr, "[ShellGate] denied: %s\r\n", cur.Error)
				return 126
			default:
				fmt.Fprintf(stderr, "[ShellGate] %s: %s\r\n", cur.State, cur.Error)
				return 125
			}
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(stderr, "[ShellGate] still %s after 10 minutes; check operation %s\r\n", cur.State, op.ID)
			return 124
		}
	}
}

// attach streams the shared terminal and forwards keystrokes when allowed.
func (s *Server) attach(ctx context.Context, p service.Principal, ch ssh.Channel, hasPTY bool) {
	sid := p.Grant.SessionID
	me, err := s.svc.AgentMe(p)
	if err != nil {
		fmt.Fprintf(ch.Stderr(), "[ShellGate] %v\r\n", err)
		return
	}
	notice := func(format string, a ...any) {
		fmt.Fprintf(ch.Stderr(), "\r\n\x1b[36m[ShellGate] "+format+"\x1b[0m\r\n", a...)
	}
	notice("attached to session %q (%s); controller=%s mode=%s. Detach with your SSH escape (~.) or Ctrl-D twice.", me.Session.Name, me.Session.Target, me.Session.Controller, me.Session.Mode)
	notice("%s", agentguide.Rule(agentguide.SSH, agentguide.RuleInteractive))
	if me.Session.Mode == model.ModeCommand && p.Grant.Has(model.CapInteract) && me.Session.Controller == model.ControlAgent {
		op, err := s.svc.AgentInteract(p, sid, service.InteractInput{Duration: 600, Reason: "SSH attach"})
		if err == nil {
			switch op.State {
			case model.OpPendingApproval:
				notice("interactive mode requested (%s); waiting for human approval", op.ID)
			case model.OpDenied:
				notice("interactive mode denied: %s (read-only attach)", op.Error)
			}
		} else {
			notice("interactive mode not requested: %v", err)
		}
	} else if !p.Grant.Has(model.CapInteract) {
		notice("this grant has no interact capability: read-only attach")
	}

	sess, err := s.svc.Session(sid)
	if err != nil {
		return
	}
	sess.AddViewer(false)
	defer sess.RemoveViewer(false)

	// Input: forward keystrokes; report why input is dropped, rate limited.
	go func() {
		buf := make([]byte, 4096)
		lastNotice := time.Time{}
		eofs := 0
		for {
			n, err := ch.Read(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			data := buf[:n]
			if !hasPTY && n == 1 && data[0] == 0x04 { // Ctrl-D detach for non-pty clients
				eofs++
				if eofs >= 2 {
					ch.Close()
					return
				}
			}
			if err := s.svc.AgentInput(p, sid, append([]byte(nil), data...)); err != nil {
				if time.Since(lastNotice) > 3*time.Second {
					lastNotice = time.Now()
					notice("input dropped: %v", err)
				}
			}
		}
	}()

	ring := sess.Ring()
	offset := ring.Start()
	events, unsub := s.svc.Subscribe()
	defer unsub()
	last := me.Session
	for {
		wake := ring.Wait()
		data, next, _ := ring.ReadFrom(offset, 64<<10)
		if len(data) > 0 {
			if _, err := ch.Write(data); err != nil {
				return
			}
			offset = next
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case ev := <-events:
			if ev.SessionID != sid && ev.ID != sid {
				continue
			}
			v := sess.View()
			if v.Controller != last.Controller || v.Mode != last.Mode || v.Sensitive != last.Sensitive || v.State != last.State {
				notice("controller=%s mode=%s sensitive=%v state=%s", v.Controller, v.Mode, v.Sensitive, v.State)
			}
			if v.State == model.SessionTerminated {
				return
			}
			last = v
		}
	}
}

// Describe returns "host:port" style text for tickets.
func Describe(addr string) string { return strings.TrimPrefix(addr, ":") }
