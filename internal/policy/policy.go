// Package policy is the deterministic allow/deny/ask engine. It is a policy
// gate that limits what an agent may submit through ShellGate; it is not a
// sandbox and makes no claim about what the command does once it runs.
package policy

import (
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/self/shellgate/internal/model"
)

type Input struct {
	Kind      model.OpKind
	Command   string // exec: command text; interact: reason
	AgentName string
	SessionID string
	Grant     *model.Grant // may be nil for dry runs
}

// Engine evaluates the ordered rule chain: the first enabled, unexpired rule
// whose scope matches decides. Deny rules always win over grant.RequireApproval,
// which otherwise turns the outcome into "ask".
type Engine struct {
	mu       sync.RWMutex
	rules    []model.Rule
	compiled map[string]*regexp.Regexp
	settings model.Settings
}

func New(rules []model.Rule, settings model.Settings) *Engine {
	e := &Engine{compiled: map[string]*regexp.Regexp{}}
	e.Reload(rules, settings)
	return e
}

func (e *Engine) Reload(rules []model.Rule, settings model.Settings) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = rules
	e.settings = settings
	e.compiled = map[string]*regexp.Regexp{}
	for _, r := range rules {
		if r.Pattern == "" {
			continue
		}
		if re, err := regexp.Compile("(?s)" + r.Pattern); err == nil {
			e.compiled[r.ID] = re
		}
	}
}

func (e *Engine) Settings() model.Settings {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.settings
}

// Validate reports whether a rule's pattern compiles.
func Validate(r model.Rule) error {
	switch r.Action {
	case model.ActionAllow, model.ActionDeny, model.ActionAsk:
	default:
		return fmt.Errorf("invalid action %q", r.Action)
	}
	if r.Pattern != "" {
		if _, err := regexp.Compile("(?s)" + r.Pattern); err != nil {
			return fmt.Errorf("invalid pattern: %v", err)
		}
	}
	return nil
}

func (e *Engine) Evaluate(in Input) model.Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()
	now := time.Now()
	var matched *model.Rule
	for i := range e.rules {
		r := &e.rules[i]
		if !r.Enabled || (r.ExpiresAt != nil && r.ExpiresAt.Before(now)) {
			continue
		}
		if r.Agent != "" && r.Agent != "*" && r.Agent != in.AgentName {
			continue
		}
		if r.SessionID != "" && r.SessionID != "*" && r.SessionID != in.SessionID {
			continue
		}
		if r.Kind != "" && r.Kind != "*" && r.Kind != in.Kind {
			continue
		}
		if r.Pattern != "" {
			re := e.compiled[r.ID]
			if re == nil || !re.MatchString(in.Command) {
				continue
			}
		}
		matched = r
		break
	}
	if matched != nil && matched.Action == model.ActionDeny {
		return model.Decision{Action: model.ActionDeny, RuleID: matched.ID, Reason: matched.Reason, Source: "rule"}
	}
	if in.Grant != nil && in.Grant.RequireApproval && (in.Kind == model.OpExec || in.Kind == model.OpInteract) {
		return model.Decision{Action: model.ActionAsk, Reason: "授权要求每个操作都经人工批准", Source: "grant"}
	}
	if matched != nil {
		src := "rule"
		if matched.Source == "approval" {
			src = "approval"
		}
		return model.Decision{Action: matched.Action, RuleID: matched.ID, Reason: matched.Reason, Source: src}
	}
	def := e.settings.DefaultExecAction
	if in.Kind == model.OpInteract {
		def = e.settings.DefaultInteractAction
	}
	if def == "" {
		def = model.ActionAsk
	}
	return model.Decision{Action: def, Reason: "未匹配任何规则，使用默认策略", Source: "default"}
}

// SeedRules are installed on first start. They are ordinary rules the user
// can edit or delete; ordering leaves room (10, 20, ...) for custom entries.
func SeedRules(now time.Time) []model.Rule {
	mk := func(order int, action model.Action, pattern, reason string) model.Rule {
		return model.Rule{ID: fmt.Sprintf("rule_seed_%03d", order), Order: order, Enabled: true, Kind: model.OpExec, Pattern: pattern, Action: action, Reason: reason, Source: "policy", CreatedAt: now}
	}
	return []model.Rule{
		mk(10, model.ActionDeny, `:\(\)\s*\{\s*:\s*\|\s*:`, "fork bomb"),
		mk(20, model.ActionDeny, `\bmkfs(\.\w+)?\b`, "格式化文件系统"),
		mk(30, model.ActionDeny, `\bdd\b.*\bof=/dev/(sd|nvme|hd|vd|mmcblk|disk)`, "直接写块设备"),
		mk(40, model.ActionDeny, `>\s*/dev/(sd|nvme|hd|vd|mmcblk|disk)`, "直接写块设备"),
		mk(50, model.ActionDeny, `\brm\s+(-\w*[rR]\w*\s+)*(-\w*[rR]\w*\s+)(--no-preserve-root\s+)?/(\s|$|\*)`, "删除根目录"),
		mk(100, model.ActionAsk, `\brm\s+(-\w*[rR]|--recursive)`, "递归删除"),
		mk(110, model.ActionAsk, `(^|[;&|]\s*)(sudo|su|doas)\b`, "提权"),
		mk(120, model.ActionAsk, `\b(shutdown|reboot|halt|poweroff)\b|\binit\s+[06]\b`, "关机或重启"),
		mk(130, model.ActionAsk, `\bchmod\s+(-R\s+)?[0-7]*777\b|\bchmod\s+-R\b|\bchown\s+-R\b`, "批量权限修改"),
		mk(140, model.ActionAsk, `\b(systemctl|service)\s+(stop|disable|mask|restart|enable)\b`, "系统服务变更"),
		mk(150, model.ActionAsk, `\b(iptables|ip6tables|nft|ufw|firewall-cmd)\b`, "防火墙变更"),
		mk(160, model.ActionAsk, `\b(useradd|userdel|usermod|passwd|visudo|groupadd)\b`, "账户变更"),
		mk(170, model.ActionAsk, `\b(curl|wget)\b.*\|\s*(sudo\s+)?(ba|z|da)?sh\b`, "下载并执行脚本"),
		mk(180, model.ActionAsk, `\bgit\s+push\b.*(\s-f\b|--force)`, "强制推送"),
		mk(190, model.ActionAsk, `\bkill(all)?\s+-9\b|\bpkill\s+-9\b`, "强制杀进程"),
		mk(200, model.ActionAsk, `\bcrontab\b|>\s*/etc/|\btee\s+(-a\s+)?/etc/`, "修改系统配置"),
		mk(210, model.ActionAsk, `\b(apt|apt-get|yum|dnf|pacman|zypper|brew)\s+(install|remove|purge|upgrade|dist-upgrade)\b`, "系统包管理"),
		mk(220, model.ActionAsk, `\b(docker|podman)\s+(rm|rmi|system\s+prune|volume\s+rm)\b`, "删除容器或镜像"),
		mk(230, model.ActionAsk, `\b(truncate|shred)\b|\bfind\b.*-delete\b`, "破坏性文件操作"),
		mk(240, model.ActionAsk, `(^|[;&|]\s*)(exit|logout)(\s|$)`, "退出 shell 会结束共享会话"),
	}
}
