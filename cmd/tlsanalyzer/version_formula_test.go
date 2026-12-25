package main

import (
	"regexp"
	"strings"
	"testing"
)

// TestVersionIsWhatTheFormulaLooksFor ties `tlsanalyzer version` to the test in
// the Homebrew formula: "brew test" fails when the program does not print the
// words that test looks for.
func TestVersionIsWhatTheFormulaLooksFor(t *testing.T) {
	formula := repoFile(t, "packaging", "brewformula", "testdata", "tlsanalyzer.rb")
	m := regexp.MustCompile(`assert_match "([^"]+)", shell_output\("#\{bin\}/tlsanalyzer version"\)`).FindStringSubmatch(formula)
	if m == nil {
		t.Fatal("the formula has no test of what tlsanalyzer version prints")
	}
	if want := strings.ReplaceAll(m[1], "#{version}", version); !strings.Contains(versionText(), want) {
		t.Errorf("the formula looks for %q in what tlsanalyzer version prints, which is:\n%s", want, versionText())
	}
}
