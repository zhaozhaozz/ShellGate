package term

import (
	"context"
	"io"
)

// Backend is a running terminal: a local PTY process or an upstream SSH shell.
type Backend interface {
	io.Reader // terminal output
	Write(p []byte) (int, error)
	Resize(cols, rows int) error
	Close() error
	// Wait blocks until the shell ends and returns the reason (nil = clean exit).
	Wait() error
	// Describe returns a short human label, e.g. "bash" or "alice@host:22".
	Describe() string
}

type Prompt struct {
	Text string `json:"text"`
	Echo bool   `json:"echo"`
}

// Interactor lets the SSH connector hand authentication decisions to the
// trusted UI: host key confirmation and keyboard-interactive prompts (MFA).
// The agent never sees these.
type Interactor interface {
	ConfirmHostKey(ctx context.Context, host, keyType, fingerprint string, changed bool) (bool, error)
	Prompt(ctx context.Context, instruction string, prompts []Prompt) ([]string, error)
}
