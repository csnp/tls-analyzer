package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
)

// writeTestFile writes text to a new file and returns its path.
func writeTestFile(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestNoErrorHoldsAMark runs the command line with a mark of sanitize.LogText in
// each place an error repeats: a flag, the value of a flag, a name, a path, and
// what a policy file holds.
//
// It fails without rootCmd.SetErr(errorLines{}) in main.go.
func TestNoErrorHoldsAMark(t *testing.T) {
	const given = "##vso[a]b"
	const shown = "## vso[a]b"

	missing := filepath.Join(t.TempDir(), given)
	folder := filepath.Join(t.TempDir(), given)
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"an unknown flag":                     {"--" + given},
		"an unknown flag of another command":  {"policies", "--" + given},
		"a value that is not a number":        {"--timeout", given},
		"a value that is not true or false":   {"--no-color=" + given},
		"an unknown format":                   {"--format", given, "host.invalid"},
		"an unknown policy":                   {"--policy", given, "host.invalid"},
		"an unknown policy to print":          {"print-policy", given},
		"two flags that name a policy":        {"--policy", given, "--policy-file", "a", "host.invalid"},
		"a targets file that is not there":    {"--targets", missing},
		"a targets file that is a folder":     {"--targets", folder},
		"a targets file that holds no target": {"--targets", writeTestFile(t, given, "# a\n")},
		"a targets file that holds another line": {
			"--targets", writeTestFile(t, given, "a b\n"),
		},
		"an output file in no folder":         {"--output", filepath.Join(missing, "a"), "host.invalid"},
		"a policy file that is not there":     {"--policy-file", missing, "host.invalid"},
		"a policy file that defines no rules": {"--policy-file", writeTestFile(t, "a", "name: '"+given+"'\n"), "host.invalid"},
		"a policy file that holds another key": {
			"--policy-file", writeTestFile(t, "a", "name: a\n'"+given+"': b\n"), "host.invalid",
		},
	} {
		t.Run(name, func(t *testing.T) {
			run := executeCLI(t, args...)
			if run.err == nil {
				t.Fatalf("%q was accepted, and printed:\n%s", args, run.stdout)
			}
			if out := run.stdout + run.stderr; sanitize.LogText(out) != out {
				t.Errorf("the output holds a mark: %q", out)
			}
			if !strings.Contains(run.stderr, shown) {
				t.Errorf("stderr does not show %q: %q", shown, run.stderr)
			}
		})
	}
}

// TestATargetThatHoldsAMarkIsRefused is why the note about a target that is
// listed twice goes to stderr as it is.
func TestATargetThatHoldsAMarkIsRefused(t *testing.T) {
	const given = "a##vso[a]b.invalid"
	for name, args := range map[string][]string{
		"on the command line": {given},
		"in a targets file":   {"--targets", writeTestFile(t, "targets.txt", given+"\n"+given+"\n")},
	} {
		run := executeCLI(t, args...)
		if run.err == nil {
			t.Errorf("%s: %q was accepted", name, given)
		}
		if strings.Contains(run.stdout+run.stderr, "vso") {
			t.Errorf("%s: the refusal repeats the target: %q", name, run.stdout+run.stderr)
		}
	}
}

// TestErrorLinesKeepsEveryOtherByte covers the stream itself: a line that starts
// with two colons, which no error above can start with, the text around it, and
// what a writer has to return.
func TestErrorLinesKeepsEveryOtherByte(t *testing.T) {
	path := writeTestFile(t, "stderr", "")
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	defer func() { os.Stderr = previous }()
	os.Stderr = file

	const text = "Error: a\n::b\n\tc ::1 \x1b[1m\n"
	n, err := rootCmd.ErrOrStderr().Write([]byte(text))
	if err != nil || n != len(text) {
		t.Errorf("Write returned %d, %v for %d bytes", n, err, len(text))
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Error: a\n: :b\n\tc ::1 \x1b[1m\n"; string(got) != want {
		t.Errorf("stderr reads %q, want %q", got, want)
	}

	// The file is closed, so this write fails, and the stream has to say so.
	if n, err := rootCmd.ErrOrStderr().Write([]byte(text)); err == nil || n != 0 {
		t.Errorf("a write to a closed file returned %d, %v", n, err)
	}
}
