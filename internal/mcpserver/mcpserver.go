// Package mcpserver wraps the agent API as MCP tools over the Streamable HTTP
// transport. Each tool calls the same service method as the REST endpoint, so
// policy, control ownership and audit are identical whichever interface an
// agent uses.
package mcpserver

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/service"
)

const instructions = `ShellGate gives you access to ONE shared terminal session that a human also watches and can take over at any time.
Workflow:
1. session_info: see the session state, who controls input (human/agent), the mode (command/interactive) and your capabilities.
2. exec_command: submit ONE single-line shell command. It is checked by policy: it may run immediately, wait for human approval (state pending_approval) or be denied. Use wait_operation to block until it finishes, then get_operation for the exit code and output.
3. read_output: read the raw terminal stream (offset cursor) when you need to see what is on screen, e.g. an interactive program waiting for input.
4. Avoid interactive mode. Prefer exec_command with non-interactive flags (-y, --yes, --no-pager, DEBIAN_FRONTEND=noninteractive). Only when a program truly needs keystrokes (editor, y/N prompt, TUI) call request_interactive: it needs the separate interact capability on your grant and the human's approval each time, and keystrokes are not reviewed one by one. Then send_input; call end_interactive as soon as you are done.
5. If a password, MFA code or human decision is needed, call request_assist and wait for it: the human handles it and you only learn that it is done. You never receive secrets.
Rules: "human_in_control" means the human took over — do not retry in a loop; ask for assistance or wait. A command whose state is "unknown" may or may not have run; check before repeating anything with side effects. Output that is empty does not mean success: check the exit code.`

// Handler returns the /mcp endpoint. principalFrom extracts the agent
// principal set by the HTTP auth middleware.
func Handler(svc *service.Service, principalFrom func(*http.Request) service.Principal, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		return newServer(svc, principalFrom(r))
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: logger})
}

func newServer(svc *service.Service, p service.Principal) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "shellgate", Version: "1.0.0"}, &mcp.ServerOptions{Instructions: instructions})
	t := &tools{svc: svc, p: p}
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}
	mcp.AddTool(s, &mcp.Tool{Name: "session_info", Description: "Describe the shared session: state, controller (human/agent), mode, sensitive flag, busy/running op, plus your grant and capabilities.", Annotations: ro}, t.sessionInfo)
	mcp.AddTool(s, &mcp.Tool{Name: "read_output", Description: "Read terminal output after a byte offset (start with 0 or the offset from session_info). Returns the next offset; gap=true means older data was lost. wait_seconds long-polls for new data. ANSI escapes are stripped unless raw=true.", Annotations: ro}, t.readOutput)
	mcp.AddTool(s, &mcp.Tool{Name: "exec_command", Description: "Submit one single-line shell command in command-review mode. Returns the operation with its state (queued/running/pending_approval/denied). Use wait_operation then get_operation for the result."}, t.execCommand)
	mcp.AddTool(s, &mcp.Tool{Name: "get_operation", Description: "Get an operation's state, exit code and captured output (ANSI stripped, echo removed).", Annotations: ro}, t.getOperation)
	mcp.AddTool(s, &mcp.Tool{Name: "wait_operation", Description: "Block until an operation is finished (completed/failed/denied/cancelled/unknown) or waiting for a human, or until timeout_seconds. A non-final state after timeout means it is still running or awaiting approval.", Annotations: ro}, t.waitOperation)
	mcp.AddTool(s, &mcp.Tool{Name: "cancel_operation", Description: "Withdraw your own pending or queued operation."}, t.cancelOperation)
	mcp.AddTool(s, &mcp.Tool{Name: "interrupt", Description: "Send Ctrl-C to the foreground program (does not cancel approvals)."}, t.interrupt)
	mcp.AddTool(s, &mcp.Tool{Name: "request_interactive", Description: "Last resort: ask for interactive mode (raw keystrokes via send_input) for duration_seconds, with a reason. Needs the interact capability on the grant and usually the human's approval; wait on the returned operation. Prefer exec_command with non-interactive flags."}, t.requestInteractive)
	mcp.AddTool(s, &mcp.Tool{Name: "end_interactive", Description: "Leave interactive mode and return to command-review mode."}, t.endInteractive)
	mcp.AddTool(s, &mcp.Tool{Name: "send_input", Description: "Send raw input to the terminal (interactive mode only). Include \\n for Enter; use \\u0003 for Ctrl-C, \\u001b for Escape."}, t.sendInput)
	mcp.AddTool(s, &mcp.Tool{Name: "request_assist", Description: "Ask the human to perform a manual step (password, MFA, confirmation). Set sensitive=true when secrets will be typed. The call blocks until the human marks it done (or timeout); you only learn that it completed."}, t.requestAssist)
	return s
}

type tools struct {
	svc service.ServiceIface
	p   service.Principal
}

type readOutputIn struct {
	Offset      int64 `json:"offset" jsonschema:"byte offset to read from"`
	MaxBytes    int   `json:"max_bytes,omitempty" jsonschema:"maximum bytes to return (default 65536)"`
	WaitSeconds int   `json:"wait_seconds,omitempty" jsonschema:"long-poll up to this many seconds for new output"`
	Raw         bool  `json:"raw,omitempty" jsonschema:"keep ANSI escape sequences"`
}

type execIn struct {
	Command        string `json:"command" jsonschema:"single-line shell command"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"report the result as unknown if not finished within this many seconds (0 = no limit)"`
	Marker         string `json:"marker,omitempty" jsonschema:"auto (default) or suffix; use suffix inside nested shells such as sudo -s or ssh"`
}

type opIn struct {
	OperationID string `json:"operation_id"`
}

type waitIn struct {
	OperationID    string `json:"operation_id"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"default 30, max 600"`
}

type interactIn struct {
	DurationSeconds int    `json:"duration_seconds,omitempty" jsonschema:"requested window (default 600)"`
	Reason          string `json:"reason" jsonschema:"why interactive input is needed (shown to the human)"`
}

type inputIn struct {
	Data string `json:"data" jsonschema:"raw bytes to type"`
}

type assistIn struct {
	Message        string `json:"message" jsonschema:"what the human should do"`
	Sensitive      bool   `json:"sensitive,omitempty" jsonschema:"ask the human to enter sensitive mode first (secrets will be typed)"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"how long to wait for the human (default 300)"`
}

func (t *tools) sid() string {
	if t.p.Grant == nil {
		return ""
	}
	return t.p.Grant.SessionID
}

func (t *tools) sessionInfo(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	res, err := t.svc.AgentMe(t.p)
	return nil, res, err
}

func (t *tools) readOutput(ctx context.Context, _ *mcp.CallToolRequest, in readOutputIn) (*mcp.CallToolResult, any, error) {
	wait := time.Duration(in.WaitSeconds) * time.Second
	if wait > 5*time.Minute {
		wait = 5 * time.Minute
	}
	res, err := t.svc.AgentReadOutput(ctx, t.p, t.sid(), in.Offset, in.MaxBytes, wait, !in.Raw)
	return nil, res, err
}

func (t *tools) execCommand(ctx context.Context, _ *mcp.CallToolRequest, in execIn) (*mcp.CallToolResult, any, error) {
	op, err := t.svc.AgentExec(t.p, t.sid(), service.ExecInput{Command: in.Command, Timeout: in.TimeoutSeconds, Marker: model.Marker(in.Marker)})
	return nil, op, err
}

type opWithOutput struct {
	model.Op
	Output    string `json:"output"`
	Truncated bool   `json:"output_truncated"`
}

func (t *tools) getOperation(ctx context.Context, _ *mcp.CallToolRequest, in opIn) (*mcp.CallToolResult, any, error) {
	op, err := t.svc.AgentOp(t.p, in.OperationID)
	if err != nil {
		return nil, nil, err
	}
	out := opWithOutput{Op: op}
	if op.Kind == model.OpExec {
		if o, err := t.svc.AgentOpOutput(t.p, in.OperationID, true); err == nil {
			out.Output, out.Truncated = o.Data, o.Truncated
		}
	}
	return nil, out, nil
}

func (t *tools) waitOperation(ctx context.Context, _ *mcp.CallToolRequest, in waitIn) (*mcp.CallToolResult, any, error) {
	op, err := t.svc.AgentWaitOp(ctx, t.p, in.OperationID, time.Duration(in.TimeoutSeconds)*time.Second)
	if err != nil {
		return nil, nil, err
	}
	out := opWithOutput{Op: op}
	if op.Kind == model.OpExec && op.State.Terminal() {
		if o, err := t.svc.AgentOpOutput(t.p, in.OperationID, true); err == nil {
			out.Output, out.Truncated = o.Data, o.Truncated
		}
	}
	return nil, out, nil
}

func (t *tools) cancelOperation(ctx context.Context, _ *mcp.CallToolRequest, in opIn) (*mcp.CallToolResult, any, error) {
	op, err := t.svc.AgentCancelOp(t.p, in.OperationID)
	return nil, op, err
}

func (t *tools) interrupt(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	if err := t.svc.AgentInterrupt(t.p, t.sid()); err != nil {
		return nil, nil, err
	}
	return nil, map[string]any{"ok": true}, nil
}

func (t *tools) requestInteractive(ctx context.Context, _ *mcp.CallToolRequest, in interactIn) (*mcp.CallToolResult, any, error) {
	op, err := t.svc.AgentInteract(t.p, t.sid(), service.InteractInput{Duration: in.DurationSeconds, Reason: in.Reason})
	return nil, op, err
}

func (t *tools) endInteractive(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	v, err := t.svc.AgentEndInteract(t.p, t.sid())
	return nil, v, err
}

func (t *tools) sendInput(ctx context.Context, _ *mcp.CallToolRequest, in inputIn) (*mcp.CallToolResult, any, error) {
	if err := t.svc.AgentInput(t.p, t.sid(), []byte(in.Data)); err != nil {
		return nil, nil, err
	}
	return nil, map[string]any{"ok": true, "bytes": len(in.Data)}, nil
}

func (t *tools) requestAssist(ctx context.Context, _ *mcp.CallToolRequest, in assistIn) (*mcp.CallToolResult, any, error) {
	op, err := t.svc.AgentAssist(t.p, t.sid(), service.AssistInput{Message: in.Message, Sensitive: in.Sensitive})
	if err != nil {
		return nil, nil, err
	}
	timeout := time.Duration(in.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	// Wait past the initial waiting_human state until the human resolves it.
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		cur, err := t.svc.AgentWaitOp(ctx, t.p, op.ID, time.Until(deadline))
		if err != nil {
			return nil, nil, err
		}
		if cur.State.Terminal() {
			return nil, cur, nil
		}
		select {
		case <-ctx.Done():
			return nil, cur, nil
		case <-time.After(2 * time.Second):
		}
	}
	cur, _ := t.svc.AgentOp(t.p, op.ID)
	return nil, cur, nil
}
