package analyzer

import (
	"encoding/json"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// HOW THIS FILE IS RED-PROVED.
//
// The defect: Evaluate set Compliant from the violation count alone, so a
// policy with a rule that was not checked and nothing failed reported
// "compliant": true beside "complete": false. The exit code was already 2, but
// CI scripts that read .policyResult.compliant, and saved JSON reports, read
// true. Setting Compliant from len(pr.Violations) == 0 again, without the
// skipped rules, is the mutation that kills the first two tests. Each test here
// reads the verdict through the JSON a reader sees. The file was run at
// 8e76d67, the commit before the change: the two not-checked cases failed on
// the compliant and status assertions, and the other two failed on status,
// which that commit did not emit.

// policyVerdictJSON is the policy verdict as the JSON report carries it.
func policyVerdictJSON(t *testing.T, pr *types.PolicyResult) map[string]any {
	t.Helper()
	raw, err := json.Marshal(pr)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

// assertVerdict checks the two fields a reader decides on. compliant must stay
// a plain boolean, never null, so a reader testing for true and a reader testing
// for false both get an answer.
func assertVerdict(t *testing.T, pr *types.PolicyResult, wantCompliant bool, wantStatus string) {
	t.Helper()
	out := policyVerdictJSON(t, pr)

	compliant, ok := out["compliant"].(bool)
	if !ok {
		t.Fatalf("compliant is %#v, want a plain true or false", out["compliant"])
	}
	if compliant != wantCompliant {
		t.Errorf("compliant = %v, want %v; complete=%v violations=%d skipped=%v",
			compliant, wantCompliant, pr.Complete, len(pr.Violations), pr.SkippedRules)
	}
	if status := out["status"]; status != wantStatus {
		t.Errorf("status = %#v, want %q", status, wantStatus)
	}
}

// TestARuleThisScannerCannotCheckIsNotReportedCompliant is the issue's own
// reproduction: a policy whose only rule is certificate.requireCt, against a
// host on which every other check passed.
func TestARuleThisScannerCannotCheckIsNotReportedCompliant(t *testing.T) {
	policy := &types.Policy{
		Name:  "ct",
		Rules: types.PolicyRules{Certificate: types.CertificateRules{RequireCT: true}},
	}

	pr := NewPolicyEvaluator().Evaluate(scanWithChainCheckResult(types.CheckPassed, types.CheckPassed), policy)

	if findSkippedRule(pr, "certificate.requireCt") == nil {
		t.Fatalf("certificate.requireCt was not recorded as not evaluated, so this test "+
			"would prove nothing; skipped=%v", pr.SkippedRules)
	}
	if len(pr.Violations) != 0 {
		t.Fatalf("the fixture raised violations, so this test would prove nothing; violations=%v",
			pr.Violations)
	}
	assertVerdict(t, pr, false, "compliance not established")
}

// TestASkippedQuantumAssessmentIsNotReportedCompliant is the --skip-quantum
// route to the same verdict.
func TestASkippedQuantumAssessmentIsNotReportedCompliant(t *testing.T) {
	policy := &types.Policy{
		Name:  "q",
		Rules: types.PolicyRules{Quantum: types.QuantumRules{MinQuantumScore: 50}},
	}

	pr := NewPolicyEvaluator().Evaluate(scanWithoutQuantumAssessment(), policy)

	if findSkippedRule(pr, "quantum.minQuantumScore") == nil {
		t.Fatalf("quantum.minQuantumScore was not recorded as not evaluated, so this test "+
			"would prove nothing; skipped=%v", pr.SkippedRules)
	}
	if len(pr.Violations) != 0 {
		t.Fatalf("the fixture raised violations, so this test would prove nothing; violations=%v",
			pr.Violations)
	}
	assertVerdict(t, pr, false, "compliance not established")
}

// TestAFailedRuleIsNonCompliantEvenWhenAnotherWasNotChecked keeps a failure
// from being softened to "not established" by an unrelated skipped rule.
func TestAFailedRuleIsNonCompliantEvenWhenAnotherWasNotChecked(t *testing.T) {
	policy := &types.Policy{
		Name: "q",
		Rules: types.PolicyRules{
			Protocol: types.ProtocolRules{MinVersion: "TLS 1.3"},
			Quantum:  types.QuantumRules{MinQuantumScore: 50},
		},
	}

	pr := NewPolicyEvaluator().Evaluate(scanWithoutQuantumAssessment(), policy)

	if findViolation(pr, "protocol.minVersion") == nil {
		t.Fatalf("the TLS 1.2 floor raised no violation, so this test would prove nothing; "+
			"violations=%v", pr.Violations)
	}
	if pr.Complete {
		t.Fatal("the skipped quantum rule left the verdict complete, so this test would prove nothing")
	}
	assertVerdict(t, pr, false, "non-compliant")
}

// TestAFullyCheckedPassingPolicyIsStillCompliant is the acceptance control: the
// issue's minQuantumScore 50 policy against a host that was assessed at 64.
func TestAFullyCheckedPassingPolicyIsStillCompliant(t *testing.T) {
	policy := &types.Policy{
		Name:  "q",
		Rules: types.PolicyRules{Quantum: types.QuantumRules{MinQuantumScore: 50}},
	}

	pr := NewPolicyEvaluator().Evaluate(scanWithChainCheckResult(types.CheckPassed, types.CheckPassed), policy)

	if !pr.Complete || len(pr.Violations) != 0 {
		t.Fatalf("the fixture is not a complete, passing evaluation, so this test would prove "+
			"nothing; complete=%v violations=%v skipped=%v", pr.Complete, pr.Violations, pr.SkippedRules)
	}
	assertVerdict(t, pr, true, "compliant")
}
