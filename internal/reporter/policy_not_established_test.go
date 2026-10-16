package reporter

import (
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// HOW THIS FILE IS RED-PROVED.
//
// The defect: the text verdict was chosen from Compliant alone, so an
// evaluation that failed nothing and skipped a rule printed "✓ COMPLIANT" with
// a not-comparable note beside it. Choosing the label from pr.Compliant again
// is the mutation that kills the not-established cases. The file was run at
// 8e76d67, the commit before the change, where both not-established cases
// failed on the status line.

func skippedRequireCt() []types.SkippedPolicyRule {
	return []types.SkippedPolicyRule{{
		Rule:   "certificate.requireCt",
		Reason: "this scanner does not collect signed certificate timestamps",
	}}
}

func TestPolicyVerdictSaysComplianceIsNotEstablishedWhenARuleWasNotChecked(t *testing.T) {
	tests := []struct {
		name string
		pr   *types.PolicyResult
	}{
		{
			// What Evaluate now produces for a rule it could not check.
			name: "compliant false",
			pr: &types.PolicyResult{
				PolicyName:   "ct",
				Compliant:    false,
				Complete:     false,
				Score:        100,
				SkippedRules: skippedRequireCt(),
			},
		},
		{
			// What Evaluate produced before, which a caller of pkg/types can
			// still build. Nothing failed, so it is not non-compliant either.
			name: "compliant true",
			pr: &types.PolicyResult{
				PolicyName:   "ct",
				Compliant:    true,
				Complete:     false,
				Score:        100,
				SkippedRules: skippedRequireCt(),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status := lineContaining(t, policyReport(t, tt.pr), "Status:")

			if !strings.Contains(status, "COMPLIANCE NOT ESTABLISHED") {
				t.Errorf("status line = %q, want COMPLIANCE NOT ESTABLISHED", status)
			}
			if strings.Contains(status, "✓") || strings.Contains(status, "NON-COMPLIANT") {
				t.Errorf("status line = %q, want neither a check mark nor NON-COMPLIANT "+
					"when nothing failed and a rule was not checked", status)
			}
			if !strings.Contains(status, "not comparable") {
				t.Errorf("status line = %q, want the not-comparable note kept", status)
			}
		})
	}
}

// TestPolicyVerdictStaysNonCompliantWhenARuleFailedAndAnotherWasNotChecked
// keeps a failure from being softened by an unrelated skipped rule.
func TestPolicyVerdictStaysNonCompliantWhenARuleFailedAndAnotherWasNotChecked(t *testing.T) {
	pr := completeVerdict()
	pr.Complete = false
	pr.SkippedRules = skippedRequireCt()

	status := lineContaining(t, policyReport(t, pr), "Status:")

	if !strings.Contains(status, "✗ NON-COMPLIANT") {
		t.Errorf("status line = %q, want ✗ NON-COMPLIANT", status)
	}
	if strings.Contains(status, "NOT ESTABLISHED") {
		t.Errorf("status line = %q: a failed rule was reported as not established", status)
	}
}

// TestPolicyVerdictStaysCompliantWhenEveryRuleWasCheckedAndPassed is the
// acceptance control.
func TestPolicyVerdictStaysCompliantWhenEveryRuleWasCheckedAndPassed(t *testing.T) {
	pr := &types.PolicyResult{PolicyName: "q", Compliant: true, Complete: true, Score: 100}

	status := lineContaining(t, policyReport(t, pr), "Status:")

	if !strings.Contains(status, "✓ COMPLIANT") {
		t.Errorf("status line = %q, want ✓ COMPLIANT", status)
	}
	if strings.Contains(status, "not comparable") || strings.Contains(status, "NOT ESTABLISHED") {
		t.Errorf("status line = %q: a complete, passing evaluation is labelled", status)
	}
}
