package reporter

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// A certificate check that did not run is graded as failed, so every format
// has to say so. A pinned scan on macOS or Windows of a chain no trust store
// holds wrote a SARIF log with no results at all, while the same scan unpinned
// raised CERT_CHAIN_UNTRUSTED at error level: a CI gate reading SARIF passed
// the host only because the check had not run. CBOM said nothing either.

const unverifiedChainReason = "not verified: this scan was told where to connect, and on this " +
	"operating system verifying against the system trust store can fetch certificates over " +
	"the network outside that connection. Give the scan a root pool to verify it offline"

// withChainCheck returns a scanned result whose chain trust is in the given
// state, with the grade the grader gives it.
func withChainCheck(state types.CheckResult) *types.ScanResult {
	result := scannedResult()
	result.Certificate = &types.Certificate{
		Subject: "CN=example.com", Issuer: "CN=Test Root",
		SignatureAlgorithm: "ECDSA-SHA256", PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(240 * time.Hour),
		DaysUntilExpiry: 10, RequestedName: "example.com",
		NameMatch: types.CheckPassed, ChainTrust: state,
	}
	if state == types.CheckNotPerformed {
		result.Certificate.ChainTrustReason = unverifiedChainReason
		result.Grade.UnverifiedChecks = []string{types.CertificateCheckChainTrust}
		result.Grade.UnverifiedPenalty = 15
	}
	return result
}

func sarifResultsByRule(t *testing.T, out string) map[string]map[string]any {
	t.Helper()
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []map[string]any `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatalf("SARIF is not JSON: %v", err)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("SARIF has %d runs, want 1", len(log.Runs))
	}
	rules := map[string]bool{}
	for _, r := range log.Runs[0].Tool.Driver.Rules {
		rules[r.ID] = true
	}
	byRule := map[string]map[string]any{}
	for _, res := range log.Runs[0].Results {
		id, _ := res["ruleId"].(string)
		if !rules[id] {
			t.Errorf("result %q has no rule in tool.driver.rules", id)
		}
		byRule[id] = res
	}
	return byRule
}

func TestSARIFReportsAChainCheckThatDidNotRun(t *testing.T) {
	out := render(t, New(FormatSARIF), withChainCheck(types.CheckNotPerformed))
	res, ok := sarifResultsByRule(t, out)["CERT_CHAIN_NOT_VERIFIED"]
	if !ok {
		t.Fatalf("SARIF has no CERT_CHAIN_NOT_VERIFIED result for a chain that was not verified:\n%s", out)
	}
	if res["level"] != "error" {
		t.Errorf("level is %v, want error: the grade counts the check as a failed HIGH check", res["level"])
	}
	msg, _ := res["message"].(map[string]any)
	text, _ := msg["text"].(string)
	for _, want := range []string{"did not run", "was told where to connect", "counts this check as failed"} {
		if !strings.Contains(text, want) {
			t.Errorf("message does not say %q: %s", want, text)
		}
	}
}

// The control: a chain that was verified, passed or failed, is not reported as
// unverified.
func TestSARIFReportsNoUnverifiedCheckWhenTheChainCheckRan(t *testing.T) {
	for _, state := range []types.CheckResult{types.CheckPassed, types.CheckFailed} {
		out := render(t, New(FormatSARIF), withChainCheck(state))
		if _, ok := sarifResultsByRule(t, out)["CERT_CHAIN_NOT_VERIFIED"]; ok {
			t.Errorf("chain trust %s: SARIF reports the check as not run", state)
		}
	}
}

func TestEveryFormatNamesAChainCheckThatDidNotRun(t *testing.T) {
	checks := map[Format]string{
		FormatText:  "certificate chain trust not verified",
		FormatJSON:  `"unverifiedChecks": [`,
		FormatHTML:  "certificate chain trust: not verified",
		FormatSARIF: "CERT_CHAIN_NOT_VERIFIED",
		FormatCBOM:  `"qramm:unverifiedChecks"`,
	}
	for format, want := range checks {
		unverified := render(t, New(format), withChainCheck(types.CheckNotPerformed))
		if !strings.Contains(unverified, want) {
			t.Errorf("%s: an unverified chain does not show %q", format, want)
		}
		verified := render(t, New(format), withChainCheck(types.CheckPassed))
		if strings.Contains(verified, want) {
			t.Errorf("%s: a verified chain shows %q", format, want)
		}
	}
}

func TestBatchFormatsNameAChainCheckThatDidNotRun(t *testing.T) {
	results := []*types.ScanResult{withChainCheck(types.CheckNotPerformed)}
	var cbom, sarif strings.Builder
	if err := (&CBOMReporter{}).ReportBatch(&cbom, results); err != nil {
		t.Fatal(err)
	}
	if err := (&SARIFReporter{}).ReportBatch(&sarif, results); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cbom.String(), `"qramm:unverifiedChecks"`) {
		t.Errorf("batch CBOM does not name the unverified check:\n%s", cbom.String())
	}
	if !strings.Contains(sarif.String(), `"ruleId": "CERT_CHAIN_NOT_VERIFIED"`) {
		t.Errorf("batch SARIF does not report the unverified check:\n%s", sarif.String())
	}
}
