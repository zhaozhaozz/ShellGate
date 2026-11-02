package agentguide

import (
	"strings"
	"testing"
)

// Every interface gets every rule, fully rendered: no rule may be dropped
// or left with a placeholder for one of them.
func TestEveryInterfaceGetsEveryRule(t *testing.T) {
	for _, i := range Interfaces {
		rs := Rules(i)
		if len(rs) != int(ruleCount) {
			t.Fatalf("%s: %d rules, want %d", i, len(rs), ruleCount)
		}
		text := Text(i)
		for id, r := range rs {
			if strings.ContainsAny(r, "{}") {
				t.Errorf("%s rule %d keeps a placeholder: %s", i, id, r)
			}
			if !strings.Contains(text, r) {
				t.Errorf("%s: Text misses rule %d", i, id)
			}
		}
	}
}

func TestInterfaceWording(t *testing.T) {
	cases := map[Interface][]string{
		CLI: {"sgsh exec", "sgsh interact", "sgsh assist --sensitive", "退出码 75", "77 授权已撤销"},
		MCP: {"exec_command", "request_interactive", "end_interactive", "request_assist", "human_in_control"},
		SSH: {"ssh ... '<命令>'", "不带命令直接 ssh", "停下来告诉用户", "124 等待超时"},
	}
	for i, wants := range cases {
		text := Text(i)
		for _, w := range wants {
			if !strings.Contains(text, w) {
				t.Errorf("%s guide misses %q:\n%s", i, w, text)
			}
		}
	}
	// The interactive-mode rule says the same thing everywhere.
	for _, i := range Interfaces {
		r := Rule(i, RuleInteractive)
		for _, w := range []string{"尽量不用", "单独开通「交互模式」", "人工批准", "不逐条审核"} {
			if !strings.Contains(r, w) {
				t.Errorf("%s interactive rule misses %q: %s", i, w, r)
			}
		}
	}
}
