// Package config reads ShellGate settings from the environment.
package config

import (
	"os"
	"path/filepath"
)

type Config struct {
	Listen    string // HTTP(S) bind address, e.g. ":8080"
	DataDir   string // SQLite db, master key, known_hosts, ssh host key
	PublicURL string // external base URL used in agent tickets
	Password  string // optional fixed UI password (otherwise generated once, stored hashed)
	TLSCert   string // optional PEM cert; with TLSKey enables HTTPS
	TLSKey    string
	SSHListen string // agent SSH ingress bind address; empty disables
	SSHHost   string // host name advertised in tickets for the SSH ingress
	SSHConfig string // OpenSSH client config to import hosts from (default ~/.ssh/config of the service user)
	LogLevel  string
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func Load() Config {
	c := Config{
		Listen:    env("SHELLGATE_LISTEN", ":8080"),
		DataDir:   env("SHELLGATE_DATA_DIR", "./data"),
		PublicURL: env("SHELLGATE_PUBLIC_URL", "http://localhost:8080"),
		Password:  os.Getenv("SHELLGATE_PASSWORD"),
		TLSCert:   os.Getenv("SHELLGATE_TLS_CERT"),
		TLSKey:    os.Getenv("SHELLGATE_TLS_KEY"),
		SSHListen: env("SHELLGATE_SSH_LISTEN", ":2222"),
		SSHHost:   os.Getenv("SHELLGATE_SSH_HOST"),
		SSHConfig: os.Getenv("SHELLGATE_SSH_CONFIG"),
		LogLevel:  env("SHELLGATE_LOG_LEVEL", "info"),
	}
	if c.SSHConfig == "" {
		if home, err := os.UserHomeDir(); err == nil {
			c.SSHConfig = filepath.Join(home, ".ssh", "config")
		}
	}
	if c.SSHListen == "off" || c.SSHListen == "0" {
		c.SSHListen = ""
	}
	c.DataDir, _ = filepath.Abs(c.DataDir)
	return c
}
