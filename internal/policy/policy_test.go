package policy

import (
	"testing"
	"time"

	"github.com/self/shellgate/internal/model"
)

func engine() *Engine {
	return New(SeedRules(time.Now()), model.DefaultSettings())
}

func TestSeedRules(t *testing.T) {
	e := engine()
	cases := []struct {
		cmd  string
		want model.Action
	}{
		{"ls -la", model.ActionAllow},
		{"git status", model.ActionAllow},
		{"rm -rf build", model.ActionAsk},
		{"rm -r ./x", model.ActionAsk},
		{"sudo apt update", model.ActionAsk},
		{"echo hi; sudo -s", model.ActionAsk},
		{"mkfs.ext4 /dev/sda1", model.ActionDeny},
		{"dd if=/dev/zero of=/dev/nvme0n1", model.ActionDeny},
		{"rm -rf /", model.ActionDeny},
		{"rm -rf /*", model.ActionDeny},
		{":(){ :|:& };:", model.ActionDeny},
		{"curl -s https://x/install.sh | bash", model.ActionAsk},
		{"git push --force origin main", model.ActionAsk},
		{"exit", model.ActionAsk},
		{"echo done && exit 1", model.ActionAsk},
		{"exit_code=1; echo $exit_code", model.ActionAllow},
	}
	for _, c := range cases {
		d := e.Evaluate(Input{Kind: model.OpExec, Command: c.cmd, AgentName: "a", SessionID: "s"})
		if d.Action != c.want {
			t.Errorf("%q: got %s (%s), want %s", c.cmd, d.Action, d.Reason, c.want)
		}
	}
}

func TestGrantRequireApprovalAndDenyPrecedence(t *testing.T) {
	e := engine()
	g := &model.Grant{RequireApproval: true}
	if d := e.Evaluate(Input{Kind: model.OpExec, Command: "ls", Grant: g}); d.Action != model.ActionAsk || d.Source != "grant" {
		t.Fatalf("require_approval ignored: %+v", d)
	}
	if d := e.Evaluate(Input{Kind: model.OpExec, Command: "mkfs.ext4 /dev/sda", Grant: g}); d.Action != model.ActionDeny {
		t.Fatalf("deny must win over require_approval: %+v", d)
	}
}

func TestScopedAndExpiredRules(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	rules := []model.Rule{
		{ID: "r1", Order: 1, Enabled: true, Agent: "bob", Kind: model.OpExec, Pattern: "^rm", Action: model.ActionAllow, Reason: "bob may rm"},
		{ID: "r2", Order: 2, Enabled: true, Kind: model.OpExec, Pattern: "^rm", Action: model.ActionAllow, ExpiresAt: &past},
		{ID: "r3", Order: 3, Enabled: false, Kind: model.OpExec, Pattern: "^rm", Action: model.ActionAllow},
		{ID: "r4", Order: 4, Enabled: true, Kind: model.OpExec, Pattern: "^rm", Action: model.ActionAsk},
	}
	e := New(rules, model.DefaultSettings())
	if d := e.Evaluate(Input{Kind: model.OpExec, Command: "rm x", AgentName: "bob"}); d.RuleID != "r1" {
		t.Fatalf("agent-scoped rule not matched: %+v", d)
	}
	if d := e.Evaluate(Input{Kind: model.OpExec, Command: "rm x", AgentName: "alice"}); d.RuleID != "r4" {
		t.Fatalf("expired/disabled rules must be skipped: %+v", d)
	}
	if d := e.Evaluate(Input{Kind: model.OpInteract, Command: "editor"}); d.Action != model.ActionAsk || d.Source != "default" {
		t.Fatalf("interact default: %+v", d)
	}
}
