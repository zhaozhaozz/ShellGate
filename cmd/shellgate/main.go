// Command shellgate runs the ShellGate server: web UI, REST/WebSocket API,
// MCP endpoint and the agent SSH ingress.
//
//	shellgate [serve]        run the server (default)
//	shellgate reset-password print a new web UI password
//	shellgate version
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/self/shellgate/internal/config"
	"github.com/self/shellgate/internal/httpapi"
	"github.com/self/shellgate/internal/mcpserver"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/service"
	"github.com/self/shellgate/internal/sshingress"
	"github.com/self/shellgate/internal/store"
	"github.com/self/shellgate/internal/webembed"
)

var version = "dev"

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	cfg := config.Load()
	switch cmd {
	case "version":
		fmt.Println(version)
	case "reset-password":
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			fatal(err)
		}
		st, err := store.Open(cfg.DataDir)
		if err != nil {
			fatal(err)
		}
		defer st.Close()
		pw, err := service.ResetPassword(st)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("new web password: %s\n", pw)
	case "serve":
		if err := serve(cfg); err != nil {
			fatal(err)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		os.Exit(2)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func serve(cfg config.Config) error {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(strings.ToUpper(cfg.LogLevel))); err != nil {
		lvl = slog.LevelInfo
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	slog.SetDefault(logger)

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer st.Close()
	box, err := secret.Open(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("master key: %w", err)
	}
	svc, err := service.New(cfg, st, box, version, logger)
	if err != nil {
		return err
	}

	var ingress *sshingress.Server
	if cfg.SSHListen != "" {
		ingress, err = sshingress.New(svc, cfg.DataDir, logger)
		if err != nil {
			return fmt.Errorf("ssh ingress: %w", err)
		}
		httpapi.SetSSHFingerprint(ingress.FP)
		go func() {
			if err := ingress.ListenAndServe(cfg.SSHListen); err != nil {
				logger.Error("ssh ingress stopped", "err", err)
			}
		}()
	}

	mcpH := mcpserver.Handler(svc, httpapi.PrincipalFrom, logger)
	handler := httpapi.New(svc, mcpH, webembed.FS(), logger)
	srv := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 15 * time.Second}

	errCh := make(chan error, 1)
	go func() {
		scheme := "http"
		if cfg.TLSCert != "" && cfg.TLSKey != "" {
			scheme = "https"
		}
		logger.Info("shellgate listening", "addr", cfg.Listen, "scheme", scheme, "public_url", cfg.PublicURL, "data", cfg.DataDir, "version", version)
		if scheme == "https" {
			errCh <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case s := <-sig:
		logger.Info("shutting down", "signal", s.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if ingress != nil {
		ingress.Close()
	}
	_ = srv.Shutdown(ctx)
	svc.Shutdown(ctx)
	return nil
}
