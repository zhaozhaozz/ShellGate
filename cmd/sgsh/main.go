// Command sgsh is the agent-side CLI for ShellGate. It stores the grant token
// (~/.config/sgsh/credentials.json, mode 0600, or SHELLGATE_URL/SHELLGATE_TOKEN)
// and calls the agent REST API. Structured results are JSON; exec/output print
// terminal text so an agent can read them directly.
//
//	sgsh connect <url> <token>
//	sgsh guide                 (rules, from internal/agentguide)
//	sgsh me | status
//	sgsh exec [--timeout N] [--wait N] [--marker suffix] [--raw] [--] <command...>
//	sgsh output [--offset N] [--follow] [--raw] [--max N]
//	sgsh op <id> [--output] | wait <id> [--timeout N] | cancel <id>
//	sgsh interrupt
//	sgsh interact [--duration N] [--reason TEXT] | interact-end
//	sgsh input <text>          (escapes: \n \r \t \e \xHH; --raw to disable)
//	sgsh assist [--sensitive] [--timeout N] <message>
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/self/shellgate/internal/agentguide"
)

type credentials struct {
	Default string            `json:"default"`
	Servers map[string]string `json:"servers"` // base url -> token
}

func credPath() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "sgsh", "credentials.json")
}

func loadCreds() *credentials {
	c := &credentials{Servers: map[string]string{}}
	if b, err := os.ReadFile(credPath()); err == nil {
		_ = json.Unmarshal(b, c)
	}
	if c.Servers == nil {
		c.Servers = map[string]string{}
	}
	return c
}

func saveCreds(c *credentials) error {
	p := credPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(p, b, 0o600)
}

type client struct {
	base  string
	token string
	http  *http.Client
}

func newClient() (*client, error) {
	base, token := os.Getenv("SHELLGATE_URL"), os.Getenv("SHELLGATE_TOKEN")
	if base == "" || token == "" {
		c := loadCreds()
		if base == "" {
			base = c.Default
		}
		if token == "" {
			token = c.Servers[base]
		}
	}
	if base == "" || token == "" {
		return nil, errors.New("not connected: run `sgsh connect <url> <token>` or set SHELLGATE_URL and SHELLGATE_TOKEN")
	}
	return &client{base: strings.TrimRight(base, "/"), token: token, http: &http.Client{Timeout: 15 * time.Minute}}, nil
}

type apiError struct {
	Status  int
	Code    string
	Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("%s (%s)", e.Message, e.Code) }

func (c *client) do(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+"/api/agent"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 400 {
		var e struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(data))
		}
		return &apiError{Status: res.StatusCode, Code: e.Code, Message: e.Error}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Minimal mirrors of the wire types we need.
type op struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Command   string `json:"command"`
	State     string `json:"state"`
	ExitCode  *int   `json:"exit_code"`
	Error     string `json:"error"`
	Truncated bool   `json:"truncated"`
	Decision  *struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	} `json:"decision"`
}

type me struct {
	Grant struct {
		ID           string   `json:"id"`
		SessionID    string   `json:"session_id"`
		AgentName    string   `json:"agent_name"`
		Capabilities []string `json:"capabilities"`
	} `json:"grant"`
	Session json.RawMessage `json:"session"`
	Offset  int64           `json:"offset"`
}

func (c *client) me() (me, error) {
	var m me
	err := c.do("GET", "/me", nil, &m)
	return m, err
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "sgsh:", err)
	var ae *apiError
	if errors.As(err, &ae) {
		switch ae.Code {
		case "human_in_control", "sensitive_mode":
			os.Exit(75) // EX_TEMPFAIL: retry later or ask for assistance
		case "grant_revoked", "grant_expired", "unauthorized":
			os.Exit(77)
		}
	}
	os.Exit(1)
}

func terminal(state string) bool {
	switch state {
	case "completed", "failed", "denied", "cancelled", "unknown":
		return true
	}
	return false
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "guide" {
		// The same rules the grant ticket and the MCP server give (agentguide).
		fmt.Println(agentguide.Text(agentguide.CLI))
		return
	}
	if cmd == "connect" {
		if len(args) != 2 {
			die(errors.New("usage: sgsh connect <url> <token>"))
		}
		u, err := url.Parse(args[0])
		if err != nil || u.Host == "" {
			die(errors.New("invalid url"))
		}
		c := loadCreds()
		base := strings.TrimRight(args[0], "/")
		c.Servers[base] = args[1]
		c.Default = base
		if err := saveCreds(c); err != nil {
			die(err)
		}
		cl := &client{base: base, token: args[1], http: &http.Client{Timeout: 30 * time.Second}}
		m, err := cl.me()
		if err != nil {
			die(err)
		}
		fmt.Printf("connected to %s as %s (session %s); credentials saved to %s\n", base, m.Grant.AgentName, m.Grant.SessionID, credPath())
		fmt.Println("请先阅读规则：sgsh guide")
		return
	}
	c, err := newClient()
	if err != nil {
		die(err)
	}
	switch cmd {
	case "me":
		m, err := c.me()
		if err != nil {
			die(err)
		}
		printJSON(m)
	case "status":
		m, err := c.me()
		if err != nil {
			die(err)
		}
		var s any
		_ = json.Unmarshal(m.Session, &s)
		printJSON(s)
	case "exec":
		cmdExec(c, args)
	case "output":
		cmdOutput(c, args)
	case "op":
		fs := flag.NewFlagSet("op", flag.ExitOnError)
		withOutput := fs.Bool("output", false, "also print captured output")
		_ = fs.Parse(args)
		if fs.NArg() != 1 {
			die(errors.New("usage: sgsh op <id> [--output]"))
		}
		var o op
		if err := c.do("GET", "/ops/"+fs.Arg(0), nil, &o); err != nil {
			die(err)
		}
		printJSON(o)
		if *withOutput {
			printOpOutput(c, o.ID, false)
		}
	case "wait":
		fs := flag.NewFlagSet("wait", flag.ExitOnError)
		timeout := fs.Int("timeout", 60, "seconds")
		_ = fs.Parse(args)
		if fs.NArg() != 1 {
			die(errors.New("usage: sgsh wait <id> [--timeout N]"))
		}
		o := waitOp(c, fs.Arg(0), *timeout)
		printJSON(o)
	case "cancel":
		if len(args) != 1 {
			die(errors.New("usage: sgsh cancel <id>"))
		}
		var o op
		if err := c.do("POST", "/ops/"+args[0]+"/cancel", map[string]any{}, &o); err != nil {
			die(err)
		}
		printJSON(o)
	case "interrupt":
		m, err := c.me()
		if err != nil {
			die(err)
		}
		if err := c.do("POST", "/sessions/"+m.Grant.SessionID+"/interrupt", map[string]any{}, nil); err != nil {
			die(err)
		}
		fmt.Println("interrupt sent")
	case "interact":
		fs := flag.NewFlagSet("interact", flag.ExitOnError)
		dur := fs.Int("duration", 600, "seconds")
		reason := fs.String("reason", "", "why interactive input is needed")
		wait := fs.Int("wait", 300, "seconds to wait for approval")
		_ = fs.Parse(args)
		m, err := c.me()
		if err != nil {
			die(err)
		}
		var o op
		if err := c.do("POST", "/sessions/"+m.Grant.SessionID+"/interact", map[string]any{"duration": *dur, "reason": *reason}, &o); err != nil {
			die(err)
		}
		if o.State == "pending_approval" {
			fmt.Fprintf(os.Stderr, "waiting for human approval (%s)...\n", o.ID)
			o = waitOp(c, o.ID, *wait)
		}
		printJSON(o)
		if o.State != "completed" {
			os.Exit(126)
		}
	case "interact-end":
		m, err := c.me()
		if err != nil {
			die(err)
		}
		var s any
		if err := c.do("POST", "/sessions/"+m.Grant.SessionID+"/interact/end", map[string]any{}, &s); err != nil {
			die(err)
		}
		printJSON(s)
	case "input":
		fs := flag.NewFlagSet("input", flag.ExitOnError)
		raw := fs.Bool("raw", false, "do not interpret backslash escapes")
		_ = fs.Parse(args)
		text := strings.Join(fs.Args(), " ")
		if !*raw {
			text = unescape(text)
		}
		m, err := c.me()
		if err != nil {
			die(err)
		}
		if err := c.do("POST", "/sessions/"+m.Grant.SessionID+"/input", map[string]any{"data": text}, nil); err != nil {
			die(err)
		}
		fmt.Printf("sent %d bytes\n", len(text))
	case "assist":
		fs := flag.NewFlagSet("assist", flag.ExitOnError)
		sensitive := fs.Bool("sensitive", false, "ask the human to enter sensitive mode (secrets will be typed)")
		timeout := fs.Int("timeout", 600, "seconds to wait for the human")
		_ = fs.Parse(args)
		msg := strings.Join(fs.Args(), " ")
		m, err := c.me()
		if err != nil {
			die(err)
		}
		var o op
		if err := c.do("POST", "/sessions/"+m.Grant.SessionID+"/assist", map[string]any{"message": msg, "sensitive": *sensitive}, &o); err != nil {
			die(err)
		}
		fmt.Fprintf(os.Stderr, "assist request %s sent; waiting for the human...\n", o.ID)
		deadline := time.Now().Add(time.Duration(*timeout) * time.Second)
		for !terminal(o.State) && time.Now().Before(deadline) {
			o = waitOp(c, o.ID, 30)
		}
		printJSON(o)
		if o.State != "completed" {
			os.Exit(125)
		}
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `sgsh — ShellGate agent CLI
  sgsh connect <url> <token>
  sgsh guide              rules for working in the shared session (read first)
  sgsh me | status
  sgsh exec [--timeout N] [--wait N] [--marker suffix] [--raw] [--] <command...>
  sgsh output [--offset N] [--follow] [--raw] [--max N]
  sgsh op <id> [--output] | wait <id> [--timeout N] | cancel <id>
  sgsh interrupt
  sgsh interact [--duration N] [--reason TEXT] | interact-end   (avoid; see sgsh guide)
  sgsh input <text>       (escapes: \n \r \t \e \xHH; --raw to disable)
  sgsh assist [--sensitive] [--timeout N] <message>
Exit codes for exec: see sgsh guide.
`)
}

func waitOp(c *client, id string, timeout int) op {
	var o op
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	for {
		left := int(time.Until(deadline).Seconds())
		if left <= 0 {
			left = 1
		}
		if left > 60 {
			left = 60
		}
		if err := c.do("GET", "/ops/"+id+"/wait?timeout="+strconv.Itoa(left), nil, &o); err != nil {
			die(err)
		}
		if terminal(o.State) || o.State == "waiting_human" || time.Now().After(deadline) {
			return o
		}
	}
}

func printOpOutput(c *client, id string, raw bool) {
	var res struct {
		Data      string `json:"data"`
		Truncated bool   `json:"truncated"`
	}
	strip := "1"
	if raw {
		strip = "0"
	}
	if err := c.do("GET", "/ops/"+id+"/output?strip="+strip, nil, &res); err != nil {
		die(err)
	}
	fmt.Print(res.Data)
	if res.Data != "" && !strings.HasSuffix(res.Data, "\n") {
		fmt.Println()
	}
	if res.Truncated {
		fmt.Fprintln(os.Stderr, "[output truncated]")
	}
}

func cmdExec(c *client, args []string) {
	fs := flag.NewFlagSet("exec", flag.ExitOnError)
	timeout := fs.Int("timeout", 0, "report unknown if not finished within N seconds (0 = none)")
	wait := fs.Int("wait", 300, "seconds to wait for the result before returning")
	marker := fs.String("marker", "auto", "auto | suffix (use suffix inside nested shells)")
	raw := fs.Bool("raw", false, "keep ANSI escape sequences")
	_ = fs.Parse(args)
	command := strings.Join(fs.Args(), " ")
	if strings.TrimSpace(command) == "" {
		die(errors.New("usage: sgsh exec [flags] -- <command>"))
	}
	m, err := c.me()
	if err != nil {
		die(err)
	}
	var o op
	if err := c.do("POST", "/sessions/"+m.Grant.SessionID+"/exec", map[string]any{"command": command, "timeout": *timeout, "marker": *marker}, &o); err != nil {
		die(err)
	}
	if o.State == "pending_approval" {
		fmt.Fprintf(os.Stderr, "[%s] waiting for human approval: %s\n", o.ID, reason(o))
	}
	if !terminal(o.State) {
		o = waitOp(c, o.ID, *wait)
	}
	if o.Kind == "exec" && (terminal(o.State) || o.State == "running") {
		printOpOutput(c, o.ID, *raw)
	}
	switch o.State {
	case "completed", "failed":
		if o.ExitCode != nil {
			fmt.Fprintf(os.Stderr, "[%s] %s exit=%d\n", o.ID, o.State, *o.ExitCode)
			os.Exit(*o.ExitCode)
		}
		os.Exit(1)
	case "denied":
		fmt.Fprintf(os.Stderr, "[%s] denied: %s\n", o.ID, reason(o))
		os.Exit(126)
	case "cancelled", "unknown":
		fmt.Fprintf(os.Stderr, "[%s] %s: %s\n", o.ID, o.State, o.Error)
		os.Exit(125)
	default:
		fmt.Fprintf(os.Stderr, "[%s] still %s after %ds; use `sgsh wait %s` or `sgsh output --follow`\n", o.ID, o.State, *wait, o.ID)
		os.Exit(124)
	}
}

func reason(o op) string {
	if o.Decision != nil && o.Decision.Reason != "" {
		return o.Decision.Reason
	}
	return o.Error
}

func cmdOutput(c *client, args []string) {
	fs := flag.NewFlagSet("output", flag.ExitOnError)
	offset := fs.Int64("offset", -1, "byte offset to start from (-1 = last 4 KB)")
	follow := fs.Bool("follow", false, "keep streaming new output")
	raw := fs.Bool("raw", false, "keep ANSI escape sequences")
	max := fs.Int("max", 65536, "max bytes per request")
	_ = fs.Parse(args)
	m, err := c.me()
	if err != nil {
		die(err)
	}
	off := *offset
	if off < 0 {
		off = m.Offset - 4096
		if off < 0 {
			off = 0
		}
	}
	strip := "1"
	if *raw {
		strip = "0"
	}
	for {
		var res struct {
			Data      string `json:"data"`
			Offset    int64  `json:"offset"`
			Gap       bool   `json:"gap"`
			State     string `json:"state"`
			Busy      bool   `json:"busy"`
			RunningOp string `json:"running_op"`
		}
		wait := "0"
		if *follow {
			wait = "30"
		}
		q := fmt.Sprintf("/sessions/%s/output?offset=%d&max=%d&wait=%s&strip=%s", m.Grant.SessionID, off, *max, wait, strip)
		if err := c.do("GET", q, nil, &res); err != nil {
			die(err)
		}
		if res.Gap {
			fmt.Fprintln(os.Stderr, "[gap: older output was discarded]")
		}
		fmt.Print(res.Data)
		off = res.Offset
		if !*follow {
			if res.Data != "" && !strings.HasSuffix(res.Data, "\n") {
				fmt.Println()
			}
			fmt.Fprintf(os.Stderr, "[offset=%d state=%s busy=%v running_op=%s]\n", res.Offset, res.State, res.Busy, res.RunningOp)
			return
		}
		if res.State == "terminated" {
			return
		}
	}
}

// unescape interprets \n \r \t \e \\ and \xHH so agents can type control keys.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'e':
			b.WriteByte(0x1b)
		case '\\':
			b.WriteByte('\\')
		case 'x':
			if i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 2
					continue
				}
			}
			b.WriteString("\\x")
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
