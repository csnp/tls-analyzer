package scanner

import (
	"crypto/fips140"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// With GODEBUG=fips140=on, Go's crypto/tls leaves X25519 out of every
// ClientHello. The scanner checked only the three hybrid groups against a real
// ClientHello, so it probed X25519, the probe failed, and a server offering
// X25519 was reported as not supporting it, with no scan coverage note naming
// X25519. A server
// offering only X25519 failed the scan with an error that named the P-curve
// hybrids as the groups this scanner does not offer, and not X25519.
//
// The GODEBUG setting is read once when a process starts, so the tests that
// compare this build's group coverage with what crypto/tls does are run again
// in a child process started with it.

// fips140ChildEnv marks the child process TestGroupCoverageUnderFIPS140 starts.
const fips140ChildEnv = "TLSANALYZER_TEST_FIPS140_CHILD"

// fips140ChildTests run in the child process. Each compares the scanner with
// what crypto/tls does in the running process, so each holds in either mode.
var fips140ChildTests = []string{
	"TestFIPS140ModeIsOnInTheChild",
	"TestGroupsNotOfferedMatchesAHandshake",
	"TestAGroupThisBuildCannotNegotiateIsReportedNotProbed",
	"TestAHandshakeFailureNamesTheGroupsThisBuildLeavesOut",
}

// TestGroupCoverageUnderFIPS140 runs fips140ChildTests with GODEBUG=fips140=on
// and fails when any of them fails or does not run.
func TestGroupCoverageUnderFIPS140(t *testing.T) {
	if os.Getenv(fips140ChildEnv) != "" {
		t.Skip("this is the child process")
	}

	godebug := "fips140=on"
	if existing := os.Getenv("GODEBUG"); existing != "" {
		godebug = existing + "," + godebug
	}
	cmd := exec.Command(os.Args[0],
		"-test.run=^("+strings.Join(fips140ChildTests, "|")+")$",
		"-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), "GODEBUG="+godebug, fips140ChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("group coverage tests failed with GODEBUG=%s: %v\n%s", godebug, err, out)
	}

	for _, name := range fips140ChildTests {
		passed := strings.Contains(string(out), "--- PASS: "+name+" ")
		skipped := strings.Contains(string(out), "--- SKIP: "+name+" ")
		if !passed && !(skipped && name != "TestFIPS140ModeIsOnInTheChild") {
			t.Errorf("%s did not pass with GODEBUG=%s:\n%s", name, godebug, out)
		}
	}
}

// TestFIPS140ModeIsOnInTheChild fails the child when GODEBUG=fips140=on did not
// take effect, since the child would then repeat the parent's tests.
func TestFIPS140ModeIsOnInTheChild(t *testing.T) {
	if os.Getenv(fips140ChildEnv) == "" {
		t.Skip("runs only in the child process TestGroupCoverageUnderFIPS140 starts")
	}
	if !fips140.Enabled() {
		t.Fatal("GODEBUG=fips140=on did not enable FIPS 140-3 mode in this process")
	}
}
