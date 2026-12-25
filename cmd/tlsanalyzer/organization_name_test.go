package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestTheOrganizationsNameHasOneSpelling looks for the usual misspellings of the
// name, line by line, in every file that git tracks. It is skipped without git and
// outside a checkout.
func TestTheOrganizationsNameHasOneSpelling(t *testing.T) {
	const name = "CyberSecurity Nonprofit (CSNP)"
	const spellings = `(CSNP \()?Cyber[ -]?[Ss]ecurity[ -][Nn]on[ -]?[Pp]rofit( \(CSNP\))?`

	_, noGit := exec.LookPath("git")
	_, noCheckout := os.Stat("../../.git")
	if err := errors.Join(noGit, noCheckout); err != nil {
		t.Skip(err)
	}
	search := exec.Command("git", "-C", "../..", "grep", "--no-color", "-I", "-n", "-o", "-E", spellings)
	search.Stderr = os.Stderr
	found, err := search.Output()
	if err != nil {
		t.Fatalf("git found the name in no file: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(found)), "\n") {
		if !strings.HasSuffix(line, ":"+name) {
			t.Errorf("%s: write %q, on one line", line, name)
		}
	}
}
