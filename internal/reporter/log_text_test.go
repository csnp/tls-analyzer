package reporter

import (
	"html/template"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// inEveryReport renders a result whose every string is text, in every format and
// both shapes, and hands each report to check.
//
// Each report also has to show the text, or one that printed none of the strings
// would pass: in the form of blank where a person reads the format, and in the form
// of escaped in JSON, SARIF and CBOM.
func inEveryReport(t *testing.T, text, blank, escaped string, check func(t *testing.T, out string)) {
	t.Helper()
	for name, tc := range map[string]struct {
		reporter Reporter
		shown    string
	}{
		"text":             {&TextReporter{NoColor: true}, blank},
		"text in color":    {&TextReporter{}, blank},
		"html":             {&HTMLReporter{IncludeCSS: true}, blank},
		"json":             {&JSONReporter{}, escaped},
		"json on one line": {&JSONReporter{Compact: true}, escaped},
		"sarif":            {&SARIFReporter{}, escaped},
		"cbom":             {&CBOMReporter{}, escaped},
	} {
		for _, shape := range []resultShape{shapeScanned, shapeFailed} {
			t.Run(name+"/"+string(shape), func(t *testing.T) {
				out := render(t, tc.reporter, filledScanResult(shape, text))
				check(t, out)
				if !strings.Contains(out, tc.shown) {
					t.Errorf("the report does not show %q, so none of the strings reached it", tc.shown)
				}
			})
		}
	}
}

// TestNoReportHoldsAMark puts the text of the sweep, which carries the marks, into
// every string.
//
// It fails when Report in text.go or writePage in html.go writes its text without
// sanitize.LogText, and when WriteJSON leaves a number sign as it is.
func TestNoReportHoldsAMark(t *testing.T) {
	inEveryReport(t, forgery, "## vso[a]", `\u0023\u0023vso[a]`, func(t *testing.T, out string) {
		if sanitize.LogText(out) != out {
			t.Errorf("the report holds a mark:\n%s", out)
		}
	})
}

// TestALineEndInAStringEndsNoLine puts a line feed and a carriage return into
// every string. No line of a report starts with what stands behind one of them.
//
// A page has line breaks of its own around a string, and none inside it. The text
// report wraps a long text at a blank, so a line can start with any word of it:
// this text is short enough to stay on one line.
//
// It fails when a line of text.go or html.go writes a string with either of them
// in it, and when WriteJSON leaves one as it is. The test below has the lines that
// this one never prints.
func TestALineEndInAStringEndsNoLine(t *testing.T) {
	inEveryReport(t, "front\nbehind1\rbehind2", "front behind1 behind2", `front\nbehind1\rbehind2`, noLineStartsBehind)
}

// TestALineEndBesideAKnownWordEndsNoLine covers the lines that stand in a report
// only beside a word the tool knows, such as a check that passed. The test above
// gives every string the same text, so it prints none of them.
func TestALineEndBesideAKnownWordEndsNoLine(t *testing.T) {
	const lineEnds = "\nbehind1\rbehind2"
	for check, shown := range map[types.CheckResult][]string{
		types.CheckPassed: {"asked", "instead"},
		types.CheckFailed: {"name", "chain", "instead"},
	} {
		for format, rep := range map[string]Reporter{
			"text": &TextReporter{NoColor: true}, "html": &HTMLReporter{IncludeCSS: true},
		} {
			t.Run(string(check)+"/"+format, func(t *testing.T) {
				result := filledScanResult(shapeScanned, "front")
				result.Certificate.NameMatch = check
				result.Certificate.RequestedName = "asked" + lineEnds
				result.Certificate.NameMismatchReason = "name" + lineEnds
				result.Certificate.ChainTrust = check
				result.Certificate.ChainTrustReason = "chain" + lineEnds
				result.CNSA2Timeline.Findings[0].Status = "prohibited"
				result.CNSA2Timeline.Findings[0].Replacement = "instead" + lineEnds

				out := render(t, rep, result)
				noLineStartsBehind(t, out)
				for _, first := range shown {
					if !strings.Contains(out, first+" behind1 behind2") {
						t.Errorf("the report does not show the text that begins with %q", first)
					}
				}
			})
		}
	}
}

// noLineStartsBehind fails the test when a line of a report starts with "behind",
// the word that both tests above put behind each line end.
func noLineStartsBehind(t *testing.T, out string) {
	t.Helper()
	for _, line := range strings.FieldsFunc(out, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if strings.HasPrefix(strings.TrimSpace(line), "behind") {
			t.Errorf("a line starts with what stands behind a line end in a string: %q", line)
		}
	}
}

// TestAWrappedLineDoesNotStartWithTwoColons covers a line that starts where the
// text report wrapped a longer text, not where the text itself starts.
func TestAWrappedLineDoesNotStartWithTwoColons(t *testing.T) {
	result := unreachedResult()
	result.Error = "cannot resolve " + strings.Repeat("a", 40) + " ::b::c"

	out := render(t, &TextReporter{NoColor: true}, result)

	if !strings.Contains(out, "\n    : :b::c\n") {
		t.Errorf("the end of the error does not stand on a line of its own with a blank between its colons:\n%s", out)
	}
}

// TestAnOrdinaryReportIsLeftAsItIs is the control for the tests above: the rule
// adds a blank to nothing the tool itself writes, and to no address. An IPv6
// address may start with two colons, and the reports print it after a label.
func TestAnOrdinaryReportIsLeftAsItIs(t *testing.T) {
	for shape, result := range map[string]*types.ScanResult{
		"every section": fullResult(), "a short scan": scannedResult(), "not scanned": unreachedResult(),
	} {
		result.Target = "::1"
		result.Host = "::1"
		result.IP = "::1"

		for name, rep := range map[string]*TextReporter{"text": {NoColor: true}, "text in color": {}} {
			var before strings.Builder
			rep.render(&before, result)
			if out := render(t, rep, result); out != before.String() || !strings.Contains(out, "::1") {
				t.Errorf("%s, %s: the rule changed the report, or the address is not in it:\n%s", name, shape, out)
			}
		}

		page := render(t, &HTMLReporter{IncludeCSS: true}, result)
		if !strings.Contains(page, "::1") {
			t.Errorf("html, %s: the page does not show the address:\n%s", shape, page)
		}
		for _, added := range []string{"## ", ": :1"} {
			if i := strings.Index(page, added); i >= 0 {
				t.Errorf("html, %s: a blank was added in %q", shape, contextAround(page, i))
			}
		}
	}
	for name, page := range map[string]string{
		"the report": htmlTemplate, "the page for a target that was not scanned": htmlUnreachedTemplate,
	} {
		if sanitize.LogText(page) != page {
			t.Errorf("the template of %s holds text that sanitize.LogText changes", name)
		}
	}
}

// TestAPageThatCannotBeRenderedIsNotWritten covers a template that fails after its
// first letter.
func TestAPageThatCannotBeRenderedIsNotWritten(t *testing.T) {
	halfway := template.Must(template.New("page").Parse("a{{.NoSuchField}}"))
	var out strings.Builder
	if err := writePage(&out, halfway, scannedResult()); err == nil || out.Len() > 0 {
		t.Errorf("writePage returned %v and wrote %q", err, out.String())
	}
}
