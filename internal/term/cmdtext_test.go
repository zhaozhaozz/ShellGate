package term

import (
	"errors"
	"testing"
)

func TestCheckCommandText(t *testing.T) {
	ok := []string{
		`ls -la`, `echo 'wow!!'`, `echo "fix!"`, `echo hi!`, `[ "$a" != "$b" ]`, `kill $!`,
		`echo ${!prefix*}`, `ls [!a]*`, `echo \!\!`, `shopt -s extglob; ls !(x)`, `echo "a ! b"`,
		`grep -v '^#' f`, `echo 中文`,
	}
	for _, c := range ok {
		if err := CheckCommandText(c); err != nil {
			t.Errorf("%q rejected: %v", c, err)
		}
	}
	bad := map[string]error{
		"echo harmless\x15touch x": ErrControlChar,
		"ls\tx":                    ErrControlChar,
		"ls \x1b[A":                ErrControlChar,
		"ls\x7f":                   ErrControlChar,
		"a\nb":                     ErrMultiline,
		"a\rb":                     ErrMultiline,
		"!!":                       ErrHistoryExpansion,
		"sudo !!":                  ErrHistoryExpansion,
		"!-2":                      ErrHistoryExpansion,
		`echo "!rm"`:               ErrHistoryExpansion,
		"cat !$":                   ErrHistoryExpansion,
		"^old^new":                 ErrHistoryExpansion,
	}
	for c, want := range bad {
		if err := CheckCommandText(c); !errors.Is(err, want) {
			t.Errorf("%q: err = %v, want %v", c, err, want)
		}
	}
}
