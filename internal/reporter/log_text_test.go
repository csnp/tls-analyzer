package reporter

import (
	"fmt"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// logMarksIn describes each mark of sanitize.LogText that a report still holds:
// those the forgery payload carries, looked for by name, and any other one.
func logMarksIn(out string) []string {
	var found []string
	lower := strings.ToLower(out)
	for _, mark := range []string{"##[", "##vso[", "##teamcity["} {
		if i := strings.Index(lower, mark); i >= 0 {
			found = append(found, fmt.Sprintf("%q in %q", mark, contextAround(out, i)))
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "::") {
			found = append(found, fmt.Sprintf("two colons at the start of the line %q", line))
		}
	}
	if sanitize.LogText(out) != out {
		found = append(found, "text that sanitize.LogText changes")
	}
	return found
}

// TestNoReportHoldsAMark renders the result of the sweep, whose every string
// carries the marks, in every format and both shapes.
//
// Each format also has to show the text in the form the rule gives it, or a
// report that printed none of the strings would pass.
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
				for _, mark := range logMarksIn(out) {
					t.Errorf("the report holds %s", mark)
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

	for _, mark := range logMarksIn(out) {
		t.Errorf("the report holds %s", mark)
	}
	if !strings.Contains(out, "\n    : :b::c\n") {
		t.Errorf("the end of the error does not stand on a line of its own:\n%s", out)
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
		for name, rep := range map[string]Reporter{
			"text": &TextReporter{NoColor: true}, "text in color": &TextReporter{}, "html": &HTMLReporter{IncludeCSS: true},
		} {
			out := render(t, rep, result)
			if !strings.Contains(out, "::1") {
				t.Errorf("%s, %s: the report does not show the address:\n%s", name, shape, out)
			}
			for _, added := range []string{"## ", ": :1", "\n: :"} {
				if i := strings.Index(out, added); i >= 0 {
					t.Errorf("%s, %s: a blank was added in %q", name, shape, contextAround(out, i))
				}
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

// TestTheMarkCheckFindsAMark is the control for logMarksIn.
func TestTheMarkCheckFindsAMark(t *testing.T) {
	for _, out := range []string{"a\n  ::b\n", "a ##[b]\n", "a ##Vso[b]\n", "##teamcity[a]"} {
		if len(logMarksIn(out)) == 0 {
			t.Errorf("logMarksIn finds nothing in %q", out)
		}
	}
	if found := logMarksIn("a\n  : :b\na ## [b] a::b\n"); len(found) > 0 {
		t.Errorf("logMarksIn finds %q in text that holds no mark", found)
	}
}
