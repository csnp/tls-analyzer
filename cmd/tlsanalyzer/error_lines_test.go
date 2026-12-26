package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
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

// refusedCommands returns command lines that end in an error, with given in each
// place an error repeats: a flag, the value of a flag, a name, a path, and what a
// policy file holds.
func refusedCommands(t *testing.T, given string) map[string][]string {
	t.Helper()
	missing := filepath.Join(t.TempDir(), given)
	folder := filepath.Join(t.TempDir(), given)
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	inYAML := strconv.Quote(given)
	return map[string][]string{
		"an unknown flag":                     {"--" + given},
		"an unknown short flag":               {"-" + given},
		"an unknown flag of another command":  {"policies", "--" + given},
		"a value that is not a number":        {"--timeout", given},
		"a value that is not true or false":   {"--no-color=" + given},
		"an unknown format":                   {"--format", given, "host.invalid"},
		"an unknown policy":                   {"--policy", given, "host.invalid"},
		"an unknown policy to print":          {"print-policy", given},
		"two flags that name a policy":        {"--policy", given, "--policy-file", given, "host.invalid"},
		"a targets file that is not there":    {"--targets", missing},
		"a targets file that is a folder":     {"--targets", folder},
		"a targets file that holds no target": {"--targets", writeTestFile(t, given, "# a\n")},
		"a targets file that holds another line": {
			"--targets", writeTestFile(t, given, "a b\n"),
		},
		"an output file in no folder":         {"--output", filepath.Join(missing, "a"), "host.invalid"},
		"a policy file that is not there":     {"--policy-file", missing, "host.invalid"},
		"a policy file that defines no rules": {"--policy-file", writeTestFile(t, "a", "name: "+inYAML+"\n"), "host.invalid"},
		"a policy file that holds another key": {
			"--policy-file", writeTestFile(t, "a", "name: a\n"+inYAML+": b\n"), "host.invalid",
		},
	}
}

// TestNoErrorHoldsAMark gives each of refusedCommands a mark of sanitize.LogText.
//
// It fails without rootCmd.SetErr(errorLines{}) in main.go.
func TestNoErrorHoldsAMark(t *testing.T) {
	const given = "##vso[a]b"
	const shown = "## vso[a]b"

	for name, args := range refusedCommands(t, given) {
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

// TestALineEndInAValueEndsNoErrorLine gives each of refusedCommands a line feed and
// a carriage return. No line of the output starts with what stands behind one of
// them, so a value cannot add a line to an error.
//
// It fails when an error in main.go repeats a value without sanitize.ForReport.
func TestALineEndInAValueEndsNoErrorLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no file name holds a line end on Windows")
	}
	for name, args := range refusedCommands(t, "zero\nbehind1\rbehind2") {
		t.Run(name, func(t *testing.T) {
			run := executeCLI(t, args...)
			if run.err == nil {
				t.Fatalf("%q was accepted, and printed:\n%s", args, run.stdout)
			}
			if !strings.Contains(run.stderr, "zero") {
				t.Errorf("stderr does not show the value: %q", run.stderr)
			}
			for _, line := range strings.FieldsFunc(run.stdout+run.stderr, func(r rune) bool { return r == '\n' || r == '\r' }) {
				if strings.HasPrefix(strings.TrimSpace(line), "behind") {
					t.Errorf("a line starts with what stands behind a line end in the value: %q", run.stderr)
				}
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
