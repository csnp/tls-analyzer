package main

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// TestTheOrganizationsNameHasOneSpelling looks for the name, in any spelling, in
// every file that git tracks. It is skipped where git cannot search them.
func TestTheOrganizationsNameHasOneSpelling(t *testing.T) {
	const name = "CyberSecurity Nonprofit (CSNP)"
	const anySpelling = `(CSNP \()?Cyber[ -]?[Ss]ecurity[ -][Nn]on[ -]?[Pp]rofit( \(CSNP\))?`

	found, err := exec.Command("git", "-C", "../..", "grep", "--no-color", "-I", "-n", "-o", "-E", anySpelling).Output()
	var ended *exec.ExitError
	if errors.As(err, &ended) && ended.ExitCode() == 1 {
		t.Fatal("no file holds the name, so this test looked at nothing")
	}
	if err != nil {
		t.Skipf("git cannot search the files here: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(found)), "\n") {
		if !strings.HasSuffix(line, ":"+name) {
			t.Errorf("%s: the name is written %q", line, name)
		}
	}
}
