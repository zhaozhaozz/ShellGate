package term

import (
	"strings"
	"testing"
)

func feedAll(p *MarkerParser, chunks ...string) (string, []Marker) {
	var out strings.Builder
	var ms []Marker
	for _, c := range chunks {
		for _, s := range p.Feed([]byte(c)) {
			if s.Marker != nil {
				ms = append(ms, *s.Marker)
			} else {
				out.Write(s.Data)
			}
		}
	}
	return out.String(), ms
}

func TestMarkerParserSplitsSegmentsInOrder(t *testing.T) {
	p := &MarkerParser{}
	segs := p.Feed([]byte("HELLO\r\n\x1b]133;D;1\x07prompt$ "))
	if len(segs) != 3 || segs[0].Marker != nil || string(segs[0].Data) != "HELLO\r\n" {
		t.Fatalf("unexpected segments: %+v", segs)
	}
	if segs[1].Marker == nil || segs[1].Marker.Exit != 1 || segs[1].Marker.Tag != "" {
		t.Fatalf("bad marker: %+v", segs[1].Marker)
	}
	if string(segs[2].Data) != "prompt$ " {
		t.Fatalf("bytes after marker lost: %q", segs[2].Data)
	}
}

func TestMarkerParserHandlesChunkBoundariesAndTags(t *testing.T) {
	p := &MarkerParser{}
	out, ms := feedAll(p, "abc\x1b]13", "3;D;0;op_1\x07def", "\x1b]133;D;130\x1b\\ghi")
	if out != "abcdefghi" {
		t.Fatalf("clean output %q", out)
	}
	if len(ms) != 2 || ms[0].Exit != 0 || ms[0].Tag != "op_1" || ms[1].Exit != 130 || ms[1].Tag != "" {
		t.Fatalf("markers %+v", ms)
	}
}

func TestMarkerParserPassesThroughOtherEscapes(t *testing.T) {
	p := &MarkerParser{}
	in := "\x1b]0;title\x07\x1b[31mred\x1b[0m\x1b]133;A\x07"
	out, ms := feedAll(p, in)
	if out != in || len(ms) != 0 {
		t.Fatalf("out=%q markers=%v", out, ms)
	}
}

func TestSuffixRoundTrip(t *testing.T) {
	// The suffix, once printed by a shell, must decode to the same tag.
	printed := "\x1b]133;D;7;op_abc\x07"
	p := &MarkerParser{}
	_, ms := feedAll(p, printed)
	if len(ms) != 1 || ms[0].Exit != 7 || ms[0].Tag != "op_abc" {
		t.Fatalf("%+v", ms)
	}
	if !strings.Contains(Suffix("op_abc"), `\033]133;D;%s;op_abc\007`) {
		t.Fatalf("suffix %q", Suffix("op_abc"))
	}
}

func TestRingOffsetsAndGap(t *testing.T) {
	r := NewRing(4096)
	r.Write([]byte(strings.Repeat("a", 3000)))
	r.Write([]byte(strings.Repeat("b", 3000)))
	if r.Total() != 6000 || r.Start() != 6000-4096 {
		t.Fatalf("total=%d start=%d", r.Total(), r.Start())
	}
	data, next, gap := r.ReadFrom(0, 0)
	if !gap || next != 6000 || len(data) != 4096 || data[0] != 'a' || data[len(data)-1] != 'b' {
		t.Fatalf("gap=%v next=%d len=%d", gap, next, len(data))
	}
	data, next, gap = r.ReadFrom(5990, 5)
	if gap || string(data) != "bbbbb" || next != 5995 {
		t.Fatalf("partial read %q next=%d gap=%v", data, next, gap)
	}
	wait := r.Wait()
	r.Write([]byte("c"))
	select {
	case <-wait:
	default:
		t.Fatal("wait channel not closed on write")
	}
}

func TestStripANSI(t *testing.T) {
	raw := "\x1b]2;echo zsh-ok; ls / | head -3\x07\x1b]1;echo\x07zsh-ok\r\nbin\r\n\x1b[1m\x1b[7m%\x1b[27m\x1b[1m\x1b[0m      \r \r"
	got := StripANSI([]byte(raw))
	if got != "zsh-ok\nbin\n" {
		t.Fatalf("got %q", got)
	}
	if StripANSI([]byte("\x1b[?2004l\rline\r\n")) != "line\n" {
		t.Fatalf("bracketed paste: %q", StripANSI([]byte("\x1b[?2004l\rline\r\n")))
	}
	if StripANSI([]byte("progress 1\rprogress 2\r\ndone")) != "progress 2\ndone" {
		t.Fatal("CR overwrite not collapsed")
	}
}

func TestMarkerParserReportsCwdBeforeMarker(t *testing.T) {
	p := &MarkerParser{}
	in := "out\r\n\x1b]6973;/home/me/my proj\x1f/home/me\x07\x1b]133;D;0\x07$ "
	var segs []Segment
	// Split inside both sequences to exercise the hold-back logic.
	for _, c := range []string{in[:9], in[9:30], in[30:45], in[45:]} {
		segs = append(segs, p.Feed([]byte(c))...)
	}
	var out strings.Builder
	var order []string
	for _, s := range segs {
		switch {
		case s.Cwd != nil:
			if s.Cwd.Dir != "/home/me/my proj" || s.Cwd.Home != "/home/me" {
				t.Fatalf("cwd report = %+v", s.Cwd)
			}
			order = append(order, "cwd")
		case s.Marker != nil:
			order = append(order, "marker")
		default:
			out.Write(s.Data)
		}
	}
	if out.String() != "out\r\n$ " {
		t.Fatalf("clean output %q", out.String())
	}
	if strings.Join(order, ",") != "cwd,marker" {
		t.Fatalf("order = %v", order)
	}
}

func TestIntegrationScriptReportsCwd(t *testing.T) {
	if !strings.Contains(IntegrationScript, `"$PWD" "$HOME" "$?"`) || !strings.Contains(IntegrationScript, `\033]6973;`) {
		t.Fatalf("integration script does not report the directory: %q", IntegrationScript)
	}
}
