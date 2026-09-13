package term

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
)

// Command completion is detected with an OSC 133 "D" sequence
// (ESC ] 133 ; D ; <exit> BEL), the same convention used by terminal shell
// integrations. It is emitted either by the injected PROMPT_COMMAND/precmd
// hook or by a per-command printf suffix. The parser strips the sequence from
// the byte stream (so humans never see it) and reports the exit codes.

const (
	MarkerPrefix = "\x1b]133;D;"
	// IntegrationScript is written to the shell right after it starts. It is
	// plain POSIX syntax so every shell accepts it: bash honours
	// PROMPT_COMMAND, zsh calls precmd, other shells simply define unused
	// names and the session falls back to per-command suffix markers. The
	// leading space keeps it out of history when HISTCONTROL=ignorespace.
	IntegrationScript = " __sg_d() { printf '\\033]133;D;%s\\007' \"$?\"; }; PROMPT_COMMAND=\"__sg_d${PROMPT_COMMAND:+;$PROMPT_COMMAND}\"; precmd() { __sg_d; }\n"
)

// Suffix returns the per-command marker used when the shell has no
// integration (or when the caller asks for it, e.g. inside a nested shell).
// The tag lets the session attribute the marker to one op even if a prompt
// hook fires as well.
func Suffix(tag string) string {
	return "; printf '\\033]133;D;%s;" + tag + "\\007' \"$?\""
}

// Marker is one decoded completion marker.
type Marker struct {
	Exit int
	Tag  string // empty for prompt-hook markers
}

// Segment is one ordered piece of parsed output: either bytes or a marker.
type Segment struct {
	Data   []byte
	Marker *Marker
}

// MarkerParser is a streaming filter. Feed returns the chunk split into
// ordered segments of clean bytes and completion markers, so callers can
// attribute bytes before and after a marker to different commands. Partial
// sequences at the end of a chunk are held back until the next chunk.
type MarkerParser struct {
	pending []byte
}

var prefixBytes = []byte(MarkerPrefix)

func (p *MarkerParser) Feed(chunk []byte) []Segment {
	data := chunk
	if len(p.pending) > 0 {
		data = append(p.pending, chunk...)
		p.pending = nil
	}
	var segs []Segment
	emit := func(b []byte) {
		if len(b) > 0 {
			segs = append(segs, Segment{Data: append([]byte(nil), b...)})
		}
	}
	for {
		i := bytes.Index(data, prefixBytes)
		if i < 0 {
			// Keep a possible partial prefix at the tail.
			hold := partialSuffix(data, prefixBytes)
			emit(data[:len(data)-hold])
			if hold > 0 {
				p.pending = append([]byte(nil), data[len(data)-hold:]...)
			}
			return segs
		}
		emit(data[:i])
		rest := data[i+len(prefixBytes):]
		end, termLen := findTerminator(rest)
		if end < 0 {
			if len(rest) > 48 { // not a marker after all; emit and move on
				emit(data[i : i+len(prefixBytes)])
				data = rest
				continue
			}
			p.pending = append([]byte(nil), data[i:]...)
			return segs
		}
		payload := string(rest[:end])
		m := &Marker{}
		if j := strings.IndexByte(payload, ';'); j >= 0 {
			m.Tag = payload[j+1:]
			payload = payload[:j]
		}
		code, err := strconv.Atoi(payload)
		if err != nil {
			code = -1
		}
		m.Exit = code
		segs = append(segs, Segment{Marker: m})
		data = rest[end+termLen:]
	}
}

// findTerminator locates BEL or ESC \ ending the OSC payload.
func findTerminator(b []byte) (idx, length int) {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case 0x07:
			return i, 1
		case 0x1b:
			if i+1 < len(b) && b[i+1] == '\\' {
				return i, 2
			}
			return -1, 0
		}
		if i > 40 {
			return -1, 0
		}
	}
	return -1, 0
}

// partialSuffix returns how many trailing bytes of data form a proper prefix of pat.
func partialSuffix(data, pat []byte) int {
	max := len(pat) - 1
	if max > len(data) {
		max = len(data)
	}
	for n := max; n > 0; n-- {
		if bytes.Equal(data[len(data)-n:], pat[:n]) {
			return n
		}
	}
	return 0
}

// ---- ANSI stripping (best effort, for agent-facing text) ----

var ansiRe = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[PX^_][^\x1b]*\x1b\\|\x1b[@-Z\\-_]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`)

// StripANSI removes escape sequences and control characters (keeps \n, \t)
// and normalises CRLF to LF. Lines that were overwritten with a bare CR keep
// only their final content, mimicking what a terminal would display.
func StripANSI(b []byte) string {
	out := ansiRe.ReplaceAll(b, nil)
	out = bytes.ReplaceAll(out, []byte("\r\n"), []byte("\n"))
	lines := bytes.Split(out, []byte("\n"))
	for i, l := range lines {
		if j := bytes.LastIndexByte(l, '\r'); j >= 0 {
			lines[i] = l[j+1:]
		}
	}
	return string(bytes.Join(lines, []byte("\n")))
}
