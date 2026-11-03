// Package agentguide is the single source of the rules ShellGate gives to
// agents. Every agent-facing text — the grant ticket notes for CLI, MCP and
// SSH, the MCP server instructions, `sgsh guide` and the SSH ingress
// greeting — renders the same rules here, worded for the interface the agent
// uses. Change a rule once, here.
package agentguide

import (
	"fmt"
	"strings"
)

// Interface is how the agent talks to ShellGate.
type Interface string

const (
	CLI Interface = "cli"
	MCP Interface = "mcp"
	SSH Interface = "ssh"
)

// Interfaces lists every interface, for tests and callers that render all.
var Interfaces = []Interface{CLI, MCP, SSH}

// verbs are the interface-specific names the rules refer to.
type verbs struct {
	Exec        string // submit one command
	Result      string // how the result comes back
	Interact    string // request interactive mode
	Input       string // send keystrokes
	InteractEnd string // leave interactive mode
	Assist      string // hand a step (password, MFA, decision) to the human; "" = not available
	Busy        string // how "the human is in control" shows up
}

var vocab = map[Interface]verbs{
	CLI: {
		Exec:        "sgsh exec '<命令>'",
		Result:      "退出码就是命令自身的状态，超时仍在运行时用 sgsh wait <op> 继续等",
		Interact:    "sgsh interact --reason '<原因>' --duration <秒>",
		Input:       "sgsh input '<按键>'",
		InteractEnd: "sgsh interact-end",
		Assist:      "sgsh assist --sensitive '<说明>'",
		Busy:        "退出码 75",
	},
	MCP: {
		Exec:        "exec_command",
		Result:      "用 wait_operation 等待结束，再用 get_operation 取退出码和输出",
		Interact:    "request_interactive（写明 reason）",
		Input:       "send_input",
		InteractEnd: "end_interactive",
		Assist:      "request_assist（需要输入密码时设 sensitive=true）",
		Busy:        "human_in_control 错误",
	},
	SSH: {
		Exec:        "ssh ... '<命令>'（一次一条）",
		Result:      "ssh 的退出码就是命令自身的状态",
		Interact:    "不带命令直接 ssh（附加到终端，会自动申请交互模式）",
		Input:       "在附加的终端里直接输入",
		InteractEnd: "断开 ssh（~. 或连按两次 Ctrl-D）",
		Busy:        "命令被拒绝并提示人类正在控制",
	},
}

// RuleID names one rule, so a caller can quote a single rule.
type RuleID int

const (
	RuleReview RuleID = iota
	RulePolicy
	RuleCwd
	RuleExecFirst
	RuleInteractive
	RuleAssist
	RuleHumanControl
	RuleUnknown
	RuleSharedShell
	RuleHiddenTarget
	RuleReconnect
	ruleCount
)

// rules are the common rules; {Exec} and the other placeholders are
// replaced with the interface's verbs.
var rules = [ruleCount]string{
	RuleReview:       "命令按授权的执行策略处理：默认「按策略」，可能立即执行、等待人工批准，或被拒绝；「全部放行」跳过命令策略；「每条询问」逐条等待人工批准。被拒绝的命令不要原样重试，说明原因或请求协助。命令必须写成一行，多行脚本用 bash -c '...' 或先写成文件；命令里不能有 Tab、Ctrl-U 这类控制字符，! 要放进单引号或写成 \\!（否则会触发 shell 的历史展开，例如 !! 会变成上一条命令），这样的命令会被直接拒绝。",
	RulePolicy:       "审核看命令实际做什么，而不是文本：人类设置的白名单目录内的读、写、删直接执行；白名单外的写和删、sudo、联网、ssh / docker exec、安装软件包、读取 .env 和私钥等通常要等批准；grep -r、rg 递归搜索和 cat * 这类可能读到敏感文件的通配符读取默认也要批准，能写出具体文件时就写具体文件；破坏性命令和 python -c、node -e 这类内联脚本通常被拒绝。操作结果里的 decision.category 说明命中了哪一类。",
	RuleCwd:          "相对路径按 shell 的当前目录判定，而当前目录只有在提示符空闲时才确定：一次提交一条命令并等它结束；用 cd 目录 && 命令，不要用 cd 目录; 命令。待批准的命令按提交时的目录审核，批准前目录变了会被取消，需要重新提交。修改 PATH、alias、trap 或定义 shell 函数都需要批准，普通的 cd、pwd、echo、export FOO=bar 不需要。",
	RuleExecFirst:    "尽量只用 {Exec} 提交命令（{Result}）。能用 -y、--yes、--no-pager、PAGER=cat、DEBIAN_FRONTEND=noninteractive 之类参数避免交互的，优先这样做。",
	RuleInteractive:  "交互模式是在限定时间内直接向终端发送按键，按键不逐条审核，所以尽量不用：只在编辑器、躲不开的 y/N 确认、全屏程序时使用。它需要授权里单独开通「交互模式」能力，每次进入还要人工批准。用 {Interact} 申请，{Input} 发送按键，用完立即 {InteractEnd}。",
	RuleAssist:       "需要密码、MFA 或人工决定时，{AssistHow}；不要让用户把密码发给你。",
	RuleHumanControl: "人类可以随时接管终端、调整你的能力或有效期。遇到{Busy}时不要循环重试，稍后再试或请求协助。",
	RuleUnknown:      "结果为 unknown 表示命令可能执行了也可能没有，有副作用的命令重复之前先确认状态；输出为空不代表成功，要看退出码。",
	RuleSharedShell:  "终端是共享的：cd、export 和后台任务都会保留；不要执行 exit，它会结束共享 shell（需要批准）。",
	RuleHiddenTarget: "SSH 会话显示的 hidden-host 不是真实地址；只在共享终端里工作，不要尝试自己连接目标主机。",
	RuleReconnect:    "授权在设定有效期内持续生效，断线或服务重启后再次访问会自动重连；手动终止的会话需要人类重新连接。重连启动新的 shell，不恢复之前的目录、环境或进程，也不会重放命令；需要认证时请用户在界面处理。",
}

// exitCodes explains exit statuses for the interfaces that have them.
var exitCodes = map[Interface]string{
	CLI: "退出码：命令自身的状态；126 被拒绝；125 已取消或结果未知；124 等待超时、命令仍在运行；75 人类正在控制或处于敏感模式；77 授权已撤销或过期。",
	SSH: "退出码：命令自身的状态；126 被拒绝；125 已取消或结果未知；124 等待超时。",
}

// Rule renders one rule for an interface.
func Rule(i Interface, id RuleID) string {
	v, ok := vocab[i]
	if !ok {
		v = vocab[CLI]
	}
	assist := "停下来告诉用户，由人类在终端里处理"
	if v.Assist != "" {
		assist = "用 " + v.Assist + " 交给人类处理，你只会收到「已完成」"
	}
	return strings.NewReplacer(
		"{Exec}", v.Exec, "{Result}", v.Result, "{Interact}", v.Interact, "{Input}", v.Input,
		"{InteractEnd}", v.InteractEnd, "{AssistHow}", assist, "{Busy}", v.Busy,
	).Replace(rules[id])
}

// Rules renders every rule for an interface, in order.
func Rules(i Interface) []string {
	out := make([]string, 0, ruleCount)
	for id := RuleID(0); id < ruleCount; id++ {
		out = append(out, Rule(i, id))
	}
	return out
}

// Text is the full guide for an interface: numbered rules, then exit codes
// when the interface has them.
func Text(i Interface) string {
	var b strings.Builder
	b.WriteString("规则：\n")
	for n, r := range Rules(i) {
		fmt.Fprintf(&b, "%d. %s\n", n+1, r)
	}
	if ec := exitCodes[i]; ec != "" {
		b.WriteString(ec + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}
