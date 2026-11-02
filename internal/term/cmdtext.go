package term

import (
	"errors"
	"fmt"
	"strings"
)

// An exec op is run by typing its text and Enter into the shell's line
// editor. Anything the editor or the shell rewrites before running the line
// would make the executed command differ from the one the policy judged, so
// such text is rejected rather than cleaned up.
var (
	ErrMultiline        = errors.New("command must be a single line")
	ErrControlChar      = errors.New("command contains a control character")
	ErrHistoryExpansion = errors.New("command would trigger shell history expansion")
)

// CheckCommandText returns nil when text reaches the shell unchanged:
//
//   - one line (no newline or carriage return);
//   - no other control characters: the line editor acts on them (Ctrl-U
//     erases what was typed, Tab completes, ESC starts key sequences, DEL
//     deletes ...);
//   - no history expansion: interactive bash and zsh replace !!, !-2, !foo,
//     !$ and a leading ^old^new with earlier commands before running the
//     line. A ! inside single quotes, escaped as \!, or followed by a blank,
//     = or ( is left alone, as are $!, ${!var} and [!...].
func CheckCommandText(text string) error {
	for i, r := range text {
		switch {
		case r == '\n' || r == '\r':
			return ErrMultiline
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			return fmt.Errorf("%w (U+%04X at byte %d)", ErrControlChar, r, i)
		}
	}
	if strings.HasPrefix(strings.TrimLeft(text, " \t"), "^") {
		return fmt.Errorf("%w (a line starting with ^ repeats the previous command with a substitution)", ErrHistoryExpansion)
	}
	single, double := false, false
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case single:
			if c == '\'' {
				single = false
			}
		case c == '\\':
			i++ // the next character is escaped
		case c == '\'' && !double:
			single = true
		case c == '"':
			double = !double
		case c == '!':
			if historyBang(text, i, double) {
				end := i + 1
				for end < len(text) && !strings.ContainsRune(" \t;|&<>()\"'", rune(text[end])) {
					end++
				}
				return fmt.Errorf("%w (%s)", ErrHistoryExpansion, text[i:end])
			}
		}
	}
	return nil
}

// historyBang reports whether the ! at text[i] starts a history reference.
func historyBang(text string, i int, inDouble bool) bool {
	if i+1 >= len(text) {
		return false // a trailing ! is literal
	}
	switch text[i+1] {
	case ' ', '\t', '=', '(':
		return false
	case '"':
		if inDouble {
			return false // "...!" ends the string
		}
	}
	if i > 0 && (text[i-1] == '$' || text[i-1] == '[') {
		return false // $!, [!a-z]
	}
	if i > 1 && text[i-2:i] == "${" {
		return false // ${!var}
	}
	return true
}
