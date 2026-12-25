package reporter

import (
	"html/template"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// TestNoReportHoldsAMark renders the result of the sweep, whose every string
// carries the marks, in every format and both shapes.
//
// Each format also has to show the text in the form the rule gives it, or a
// report that printed none of the strings would pass.
//
// It fails when Report in text.go or writePage in html.go writes its text without
// sanitize.LogText, and when WriteJSON leaves a number sign as it is.
func TestNoReportHoldsAMark(t *testing.T) {
	blank := "## vso[a]"
	escaped := `\u0023\u0023vso[a]`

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
				out := render(t, tc.reporter, hostileScanResult(t, shape))
				if sanitize.LogText(out) != out {
					t.Errorf("the report holds a mark:\n%s", out)
				}
				if !strings.Contains(out, tc.shown) {
					t.Errorf("the report does not show %q, so none of the strings reached it", tc.shown)
				}
			})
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
