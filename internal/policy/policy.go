// Package policy decides exec and interact requests. Commands are judged by
// shell-policy (github.com/zhaozhaozz/shell-policy/shellpolicy): it parses the
// command, finds the files, network, remote and privilege operations it
// performs and runs a YAML rule chain. ShellGate adds the per-session parts
// (working directory, the connection's whitelist and sensitive paths), the
// grant's "approve every command" flag and temporary approvals.
//
// It is a policy gate that limits what an agent may submit through
// ShellGate; it is not a sandbox and makes no claim about what the command
// does once it runs.
package policy

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/zhaozhaozz/shell-policy/shellpolicy"
)

// Category is one line of the simple settings: a named action of the rule
// file whose effect the user picks (allow / ask / deny).
type Category struct {
	Action string `json:"action"`
	Label  string `json:"label"`
	Hint   string `json:"hint"`
}

// Categories lists the simple settings in display order. Each maps to the
// action of the same name in the rule file (policies/default.yaml of
// shell_permission defines all of them).
var Categories = []Category{
	{"ask_privilege", "提权", "sudo / su / doas / pkexec"},
	{"ask_write_outside_writable", "写、删、改权限：白名单目录之外", "rm、mv、> 重定向、chmod、git commit…；也包括敏感文件和当前目录未知时的相对路径"},
	{"deny_destructive", "破坏性操作", "rm -rf 系统路径、git push -f、git clean -fdx、mkfs、写块设备"},
	{"ask_sensitive_read", "读取敏感文件", ".env、私钥、凭证"},
	{"ask_broad_read", "范围不确定的读取", "grep -r / rg 递归搜索、cat * 这类可能读到敏感文件的通配符（白名单目录内）"},
	{"deny_secret_exfiltration", "敏感文件外传", "读取敏感文件并发往网络，且看得出数据路径：curl -d @.env、cat .env | curl -d @-、$(cat .env)"},
	{"ask_network", "网络访问", "curl / wget / git fetch / git push"},
	{"ask_remote", "远程或容器内执行", "ssh、docker exec / run、kubectl exec"},
	{"ask_package_manager", "包管理", "apt / pip / npm install…"},
	{"deny_inline_eval", "内联脚本", "python -c、node -e…"},
	{"default", "默认规则", "以上都没判定的命令（make、脚本…）"},
}

// IsCategory reports whether action is one of the simple settings.
func IsCategory(action string) bool {
	for _, c := range Categories {
		if c.Action == action {
			return true
		}
	}
	return false
}

// Input is one request to decide.
type Input struct {
	Kind      model.OpKind
	Command   string // exec: command text; interact: reason
	AgentName string
	SessionID string
	Grant     *model.Grant // may be nil for dry runs
	// Cwd is the directory the command will start in ("" = unknown) and
	// Home the shell's HOME, as reported by the session's prompt hook.
	Cwd, Home string
	// Conn is the session's connection policy: whitelist, sensitive paths
	// and, when the connection has its own, the rule file and simple settings
	// that replace the global ones.
	Conn model.ConnectionPolicy
}

// Compiled is a validated configuration: the rule file as written and the
// policy with the simple settings applied.
type Compiled struct {
	File      *shellpolicy.Policy
	Effective *shellpolicy.Policy
}

// Compile parses the rule file (empty = built-in default) and applies the
// simple settings. Settings for actions the rule file does not define are
// ignored; an invalid rule file or effect is an error.
func Compile(cfg model.CommandPolicy) (Compiled, error) {
	file := shellpolicy.Default()
	if strings.TrimSpace(cfg.RuleFile) != "" {
		var err error
		if file, err = shellpolicy.Parse([]byte(cfg.RuleFile)); err != nil {
			return Compiled{}, err
		}
	}
	effects := map[string]shellpolicy.Effect{}
	for action, eff := range cfg.Categories {
		if _, ok := file.Action(action); !ok {
			continue
		}
		effects[action] = shellpolicy.Effect(eff)
	}
	eff, err := file.WithEffects(effects)
	if err != nil {
		return Compiled{}, err
	}
	return Compiled{File: file, Effective: eff}, nil
}

type tempRule struct {
	model.Rule
	re *regexp.Regexp
}

// Engine holds the compiled policy, the temporary approvals and settings.
// Decisions are made once, at submission; Reload swaps everything at once.
// Connections with their own command policy are compiled on first use and
// cached by content, so an edit takes effect on the next command.
type Engine struct {
	mu       sync.RWMutex
	compiled Compiled
	temp     []tempRule
	settings model.Settings

	cacheMu sync.Mutex
	conns   map[string]connCompiled // connection id → its own policy, compiled
}

type connCompiled struct {
	key string
	c   Compiled
	err error
}

// cacheKey identifies a command policy by content.
func cacheKey(cp *model.CommandPolicy) string {
	names := make([]string, 0, len(cp.Categories))
	for a := range cp.Categories {
		names = append(names, a)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, a := range names {
		b.WriteString(a + "=" + string(cp.Categories[a]) + ";")
	}
	return b.String() + "\x00" + cp.RuleFile
}

// For returns the policy that judges commands of a connection: its own when
// it has one, else the global policy. A connection policy that no longer
// compiles (e.g. stored by an older version) falls back to the global one;
// own reports whether the connection's own policy is in effect.
func (e *Engine) For(conn model.ConnectionPolicy) (c Compiled, own bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.forLocked(conn)
}

// New builds an engine. A configuration that does not compile (for example
// a rule file stored by an older version) falls back to the built-in default
// and the error is returned so the caller can report it.
func New(cfg model.CommandPolicy, temp []model.Rule, settings model.Settings) (*Engine, error) {
	e := &Engine{}
	err := e.Reload(cfg, temp, settings)
	if err != nil {
		c, _ := Compile(model.CommandPolicy{Categories: cfg.Categories})
		e.compiled = c
	}
	return e, err
}

// Reload replaces the configuration. On error the previous policy stays in
// effect (temporary rules and settings are still updated).
func (e *Engine) Reload(cfg model.CommandPolicy, temp []model.Rule, settings model.Settings) error {
	c, err := Compile(cfg)
	var rules []tempRule
	for _, r := range temp {
		tr := tempRule{Rule: r}
		if r.Pattern != "" {
			re, rerr := regexp.Compile("(?s)" + r.Pattern)
			if rerr != nil {
				continue
			}
			tr.re = re
		}
		rules = append(rules, tr)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err == nil {
		e.compiled = c
	}
	e.temp = rules
	e.settings = settings
	return err
}

func (e *Engine) Settings() model.Settings {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.settings
}

// Compiled returns the policy in effect.
func (e *Engine) Compiled() Compiled {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.compiled
}

// forLocked is For for callers that already hold e.mu (read).
func (e *Engine) forLocked(conn model.ConnectionPolicy) (Compiled, bool) {
	if conn.CommandPolicy == nil {
		return e.compiled, false
	}
	key := cacheKey(conn.CommandPolicy)
	e.cacheMu.Lock()
	defer e.cacheMu.Unlock()
	cc, ok := e.conns[conn.ConnectionID]
	if !ok || cc.key != key {
		cc = connCompiled{key: key}
		cc.c, cc.err = Compile(*conn.CommandPolicy)
		if e.conns == nil {
			e.conns = map[string]connCompiled{}
		}
		e.conns[conn.ConnectionID] = cc
	}
	if cc.err != nil {
		return e.compiled, false
	}
	return cc.c, true
}

// Evaluate decides one request:
//
//  1. interact: grant "approve every operation" → ask; a temporary approval
//     → allow; otherwise the default interact action.
//  2. exec: the grant's explicit allow / ask mode overrides command policy;
//  3. in policy mode: deny → temporary approval → shell-policy result.
//     A command that cannot be parsed asks.
func (e *Engine) Evaluate(in Input) model.Decision {
	d, _ := e.Explain(in)
	return d
}

// Explain is Evaluate plus the shell-policy result (nil for interact
// requests and unparsable commands) for the policy test page.
func (e *Engine) Explain(in Input) (model.Decision, *shellpolicy.Result) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	mode := model.ExecutionPolicy
	if in.Grant != nil {
		mode = in.Grant.EffectiveExecutionMode()
	}
	requireApproval := mode == model.ExecutionAsk
	grantAsk := model.Decision{Action: model.ActionAsk, Reason: "授权要求每个操作都经人工批准", Source: "grant"}

	if in.Kind == model.OpInteract {
		if requireApproval {
			return grantAsk, nil
		}
		if r := e.matchTemp(in); r != nil {
			return approvalDecision(r), nil
		}
		def := e.settings.DefaultInteractAction
		if def == "" {
			def = model.ActionAsk
		}
		return model.Decision{Action: def, Reason: "交互模式申请，按默认交互动作处理", Source: "default"}, nil
	}

	if mode == model.ExecutionAllow {
		return model.Decision{Action: model.ActionAllow, Reason: "授权的执行策略为全部放行，跳过命令策略", Source: "grant", Cwd: in.Cwd}, nil
	}
	if requireApproval {
		grantAsk.Cwd = in.Cwd
		return grantAsk, nil
	}

	pol, _ := e.forLocked(in.Conn)
	res, err := pol.Effective.Evaluate(in.Command, Env(in))
	var dec model.Decision
	if err != nil {
		dec = model.Decision{Action: model.ActionAsk, Reason: "命令无法解析，需人工确认：" + err.Error(), Source: "policy", Cwd: in.Cwd}
	} else {
		dec = model.Decision{Action: model.Action(res.Effect), RuleID: res.RuleID, Reason: res.Reason, Source: "policy", Category: res.Action, Cwd: in.Cwd}
		if res.RuleID == "" {
			dec.Source = "default"
		}
	}
	if dec.Action == model.ActionDeny {
		return dec, res
	}
	if r := e.matchTemp(in); r != nil {
		d := approvalDecision(r)
		d.Category, d.Cwd = dec.Category, dec.Cwd
		return d, res
	}
	return dec, res
}

// Env builds the shell-policy environment of a request. Whitelist entries
// written as ~/x are expanded with the session's HOME (and skipped while it
// is unknown); relative entries are ignored.
func Env(in Input) shellpolicy.Env {
	env := shellpolicy.Env{Cwd: in.Cwd, Home: in.Home, SensitivePaths: in.Conn.SensitivePaths}
	for _, d := range in.Conn.WritableDirs {
		switch {
		case d == "~" || strings.HasPrefix(d, "~/"):
			if in.Home == "" {
				continue
			}
			d = filepath.Join(in.Home, strings.TrimPrefix(d, "~"))
		case !filepath.IsAbs(d):
			continue
		}
		env.WritableDirs = append(env.WritableDirs, filepath.Clean(d))
	}
	return env
}

func (e *Engine) matchTemp(in Input) *tempRule {
	now := time.Now()
	for i := range e.temp {
		r := &e.temp[i]
		if !r.Enabled || r.Action != model.ActionAllow || (r.ExpiresAt != nil && r.ExpiresAt.Before(now)) {
			continue
		}
		if r.Agent != "" && r.Agent != in.AgentName || r.SessionID != "" && r.SessionID != in.SessionID || r.Kind != "" && r.Kind != in.Kind {
			continue
		}
		if r.GrantID != "" && (in.Grant == nil || in.Grant.ID != r.GrantID) {
			continue
		}
		// An exec approval holds only in the directory it was judged in:
		// the same relative path names another file elsewhere.
		if r.Kind != model.OpInteract && r.Cwd != in.Cwd {
			continue
		}
		if r.re != nil && !r.re.MatchString(in.Command) || r.Pattern != "" && r.re == nil {
			continue
		}
		return r
	}
	return nil
}

func approvalDecision(r *tempRule) model.Decision {
	return model.Decision{Action: model.ActionAllow, RuleID: r.ID, Reason: r.Reason, Source: "approval"}
}

// ValidateConnectionPolicy normalizes and checks a connection's whitelist
// and sensitive paths: directories must be absolute or start with ~/,
// sensitive patterns must be valid globs. Duplicates are dropped.
func ValidateConnectionPolicy(cp *model.ConnectionPolicy) error {
	dirs, err := normalizeList(cp.WritableDirs, func(d string) (string, error) {
		if d != "~" && !strings.HasPrefix(d, "~/") && !filepath.IsAbs(d) {
			return "", fmt.Errorf("白名单目录必须是绝对路径或以 ~/ 开头：%q", d)
		}
		if strings.HasPrefix(d, "~") {
			return "~" + strings.TrimSuffix(filepath.Clean("/"+strings.TrimPrefix(d, "~")), "/"), nil
		}
		return filepath.Clean(d), nil
	})
	if err != nil {
		return err
	}
	pats, err := normalizeList(cp.SensitivePaths, func(p string) (string, error) {
		if !shellpolicy.ValidSensitivePattern(p) {
			return "", fmt.Errorf("敏感路径写法无效：%q", p)
		}
		return p, nil
	})
	if err != nil {
		return err
	}
	cp.WritableDirs, cp.SensitivePaths = dirs, pats
	return nil
}

func normalizeList(in []string, norm func(string) (string, error)) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		n, err := norm(v)
		if err != nil {
			return nil, err
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}
