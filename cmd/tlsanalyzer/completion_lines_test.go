// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: MIT

package main

import (
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
)

// TestNoCompletionErrorHoldsAMark gives a completion request words with a mark of
// sanitize.LogText or a control character. cobra writes the error of such a
// request to os.Stderr itself, and not on the stream that rootCmd.SetErr sets. The
// error has to show the word all the same, in the form that the rule gives it.
func TestNoCompletionErrorHoldsAMark(t *testing.T) {
	for word, shown := range map[string]string{
		"##vso[a]b":  "## vso[a]b",
		"##[a]b":     "## [a]b",
		"a\n::b":     "a ::b",
		"a\r::b":     "a ::b",
		"a\x1b[31mb": "a [31mb",
		"a\u2028b":   "a b",
	} {
		for _, args := range [][]string{
			{"__complete", "--" + word, ""},
			{"__completeNoDesc", "-" + word, ""},
			{"__complete", "policies", "--" + word, ""},
			{"--no-color", "__complete", "--" + word, ""},
			// The word to complete is the last one. cobra repeats the name in it when
			// it is a flag with "=" that the command does not have.
			{"__complete", "--" + word + "=x"},
		} {
			t.Run(strconv.Quote(strings.Join(args, " ")), func(t *testing.T) {
				run := executeCLI(t, args...)
				if run.err != nil {
					t.Fatal(run.err)
				}
				if !strings.Contains(run.stderr, "[Debug] [Error] ") {
					t.Fatalf("the request was not answered with an error: %q", run.stderr)
				}
				if !strings.Contains(run.stderr, shown) {
					t.Errorf("stderr does not show the word as %q: %q", shown, run.stderr)
				}
				if sanitize.LogText(run.stderr) != run.stderr {
					t.Errorf("stderr holds a mark: %q", run.stderr)
				}
				for _, line := range strings.Split(run.stderr, "\n") {
					if strings.ContainsFunc(line, func(r rune) bool { return unicode.IsControl(r) || r == 0x2028 }) {
						t.Errorf("a line of stderr holds a control character: %q", line)
					}
				}
			})
		}
	}
}

// A completion request with nothing to change is answered as before. The empty
// word is what a shell sends when the word to complete has not begun.
func TestACompletionRequestWithoutAMarkKeepsItsAnswer(t *testing.T) {
	if run := executeCLI(t, "__complete", ""); !strings.Contains(run.stdout, "\npolicies\t") {
		t.Errorf("an empty word is not completed to the commands: %q", run.stdout)
	}
	if run := executeCLI(t, "__complete", "--form"); !strings.HasPrefix(run.stdout, "--format\t") {
		t.Errorf("--form is not completed to --format: %q", run.stdout)
	}
	if run := executeCLI(t, "__complete", "--format=json", "--out"); !strings.HasPrefix(run.stdout, "--output\t") {
		t.Errorf("--out is not completed to --output behind a flag with its value: %q", run.stdout)
	}
	if run := executeCLI(t, "__complete", "--formt", ""); !strings.Contains(run.stderr, "[--formt]: unknown flag: --formt\n") {
		t.Errorf("the error does not repeat the flag as it is: %q", run.stderr)
	}
}
