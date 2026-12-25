package sanitize

import (
	"math/rand"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// logMarks returns each mark of LogText that text holds: two number signs, any
// letters and a bracket, and a line that starts with two colons. It reads the
// text byte by byte, so it shares no pattern with LogText.
func logMarks(text string) []string {
	text = withoutUnseen(text)
	var found []string
	for i := 0; i+2 < len(text); i++ {
		if text[i] != '#' || text[i+1] != '#' {
			continue
		}
		end := i + 2
		for end < len(text) && (text[end]|0x20) >= 'a' && (text[end]|0x20) <= 'z' {
			end++
		}
		if end < len(text) && text[end] == '[' {
			found = append(found, text[i:end+1])
		}
	}
	lines := strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' })
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "::") {
			found = append(found, line)
		}
	}
	return found
}

// withoutUnseen returns text without its color codes and the characters that
// isUnseen names.
func withoutUnseen(text string) string {
	var b strings.Builder
	for i := 0; i < len(text); {
		if code := colorCode(text[i:]); code > 0 {
			i += code
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if !isUnseen(r) {
			b.WriteString(text[i : i+size])
		}
		i += size
	}
	return b.String()
}

// isUnseen reports whether r is a control or format character, or a mark that goes
// on the character before it. Blanks and the escape character are none of these.
func isUnseen(r rune) bool {
	return r != '\x1b' && !unicode.IsSpace(r) && unicode.In(r, unicode.Cc, unicode.Cf, unicode.Mn, unicode.Me)
}

// colorCode returns the length of the color code that text starts with, or 0.
func colorCode(text string) int {
	if !strings.HasPrefix(text, "\x1b[") {
		return 0
	}
	end := 2
	for end < len(text) && strings.IndexByte("0123456789;", text[end]) >= 0 {
		end++
	}
	if end == len(text) || text[end] != 'm' {
		return 0
	}
	return end + 1
}

// TestLogTextPutsABlankInsideEachMark goes through the shapes of the two marks. It
// fails when LogText returns its argument as it is.
func TestLogTextPutsABlankInsideEachMark(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
	}{
		{"two number signs and a bracket", "a ##[b]c", "a ## [b]c"},
		{"letters between them", "a ##vso[b]c", "a ## vso[b]c"},
		{"other letters", "##teamcity[b]", "## teamcity[b]"},
		{"capitals", "##VSO[b]", "## VSO[b]"},
		{"a third number sign in front", "###vso[b]", "### vso[b]"},
		{"two in one line", "##vso[b]##[c]", "## vso[b]## [c]"},
		{"in the middle of a word", "x##vso[b]", "x## vso[b]"},
		{"on a later line", "a\n##[b]", "a\n## [b]"},
		{"a color code after a number sign", "#\x1b[31m#\x1b[0mvso[b]", "#\x1b[31m# \x1b[0mvso[b]"},
		{"a color code before the bracket", "##vso\x1b[1;31m[b]", "## vso\x1b[1;31m[b]"},
		{"characters that take no space", "#\u200b#v\u0301s\x7fo\u009b\u00ad[b]", "#\u200b# v\u0301s\x7fo\u009b\u00ad[b]"},

		{"two colons first", "::b::c", ": :b::c"},
		{"nothing else on the line", "::", ": :"},
		{"three colons", ":::b", ": ::b"},
		{"two colons after blanks", " \t ::b", " \t : :b"},
		{"after blanks that are not ASCII", "\u00a0\u3000\u0085::b", "\u00a0\u3000\u0085: :b"},
		{"after a vertical tab and a form feed", "\v\f::b", "\v\f: :b"},
		{"two colons on a later line", "a\n::b", "a\n: :b"},
		{"after an empty line and blanks", "a\n\n  ::b", "a\n\n  : :b"},
		{"after a carriage return", "a\r::b", "a\r: :b"},
		{"on two lines", "::a\n::b\n", ": :a\n: :b\n"},
		{"after a color code", "a\n  \x1b[33m ::b", "a\n  \x1b[33m : :b"},
		{"a color code between them", ":\x1b[0m:b", ": \x1b[0m:b"},
		{"characters that take no space around them", "\ufeff:\u200b:b", "\ufeff: \u200b:b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := LogText(tc.in); got != tc.want {
				t.Errorf("LogText(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestLogTextLeavesOtherTextAsItIs is the control for the test above. An IPv6
// address holds two colons, so it is here more than once: a report prints an
// address after a label, never first on a line.
func TestLogTextLeavesOtherTextAsItIs(t *testing.T) {
	for _, text := range []string{
		"", "plain", "a: b", "# a [b]", "## a [b]", "##", "##vso", "##vso a[0]", "## vso[b]",
		"#[b]", "#vso[b]", "#fff", "##1[b]", "##vso-x[b]", "##(b)", "##\n[b]", "##vso\t[b]",
		"\x1b[31ma##\x1b[0m [b]", "##\x1b[2K",
		":", ":a", "a ::b", "a::b", "a:\n:b", "Target: ::1", "dial tcp [::1]:443", "2001:db8::1",
		"td::before", "caf\u00e9 \u4e2d\u6587 \U0001F600",
	} {
		if got := LogText(text); got != text {
			t.Errorf("LogText(%q) = %q, want it unchanged", text, got)
		}
	}
}

// TestWhatTakesNoSpace tries every character that isUnseen names, and a few
// others.
func TestWhatTakesNoSpace(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !isUnseen(r) {
			continue
		}
		in, want := "##"+string(r)+"[b]", "## "+string(r)+"[b]"
		if got := LogText(in); got != want {
			t.Errorf("LogText(%+q) = %+q, want %+q", in, got, want)
		}
	}
	for _, r := range "\t\n\r\x1b ~\u0085\u00a0\u00e9" {
		in := "##" + string(r) + "[b]"
		if got := LogText(in); got != in {
			t.Errorf("LogText(%q) = %q, want it unchanged", in, got)
		}
	}
}

// TestTwoColonsAfterAnyBlank tries every character of class Z.
func TestTwoColonsAfterAnyBlank(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !unicode.Is(unicode.Z, r) {
			continue
		}
		in, want := string(r)+"::b", string(r)+": :b"
		if got := LogText(in); got != want {
			t.Errorf("LogText(%+q) = %+q, want %+q", in, got, want)
		}
	}
}

// TestLogTextAddsBlanksAndNothingElse holds LogText to its rule for text put
// together from the pieces the marks are made of. The tests above name the
// shapes somebody thought of.
func TestLogTextAddsBlanksAndNothingElse(t *testing.T) {
	pieces := []string{
		"#", "##", "###", "vso", "VSO", "a", "[", "]", ":", "::", " ", "\t", "\n", "\r", "\v",
		"\u00a0", "\u0085", "\u2028", "1", "-", "\u00e9", "\xff",
		"\x1b[0m", "\x1b[1;31m", "\x1b", "\x00", "\x7f", "\u009b", "\u200b", "\u0301",
	}
	r := rand.New(rand.NewSource(1))
	changed := 0
	for i := 0; i < 100000; i++ {
		var b strings.Builder
		for n := r.Intn(12); n > 0; n-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		in := b.String()
		out := LogText(in)

		if left := logMarks(out); len(left) > 0 {
			t.Fatalf("LogText(%q) = %q, which still holds %q", in, out, left)
		}
		if strings.ReplaceAll(out, " ", "") != strings.ReplaceAll(in, " ", "") {
			t.Fatalf("LogText(%q) = %q, which differs in more than blanks", in, out)
		}
		if again := LogText(out); again != out {
			t.Fatalf("LogText(%q) = %q, so a second pass changes what the first made of %q", out, again, in)
		}
		if len(logMarks(in)) == 0 && out != in {
			t.Fatalf("LogText(%q) = %q, but the text held no mark", in, out)
		}
		if out != in {
			changed++
		}
	}
	// Not one mark among the samples would satisfy every check above.
	if changed < 1000 {
		t.Errorf("only %d of the samples held a mark", changed)
	}
}

// TestTheMarkReaderFindsWhatItShould is the control for logMarks, which the
// test above rests on.
func TestTheMarkReaderFindsWhatItShould(t *testing.T) {
	for text, want := range map[string]int{
		"##[a]":                     1,
		"a ##Vso[b ##[c":            2,
		"###x[a]":                   1,
		"#\x1b[0m#\u200bx\x7f[a]":   1,
		"::a":                       1,
		"a\n \u00a0::b\r::":         2,
		"\x1b[31m :\u0301:b":        1,
		"## a[b] a::b #[c] ##\x1b[": 0,
	} {
		if got := logMarks(text); len(got) != want {
			t.Errorf("logMarks(%q) = %q, want %d of them", text, got, want)
		}
	}
}
