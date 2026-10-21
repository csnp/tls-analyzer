package analyzer

import (
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// A policy rule that was not evaluated left the JSON verdict reading
// "compliant": true beside "complete": false. Compliant was set from the
// violations alone, so a policy whose only rule is certificate.requireCt, which
// this scanner cannot evaluate, wrote compliant true while the run exited 2
// with "compliance is not established", and a pipeline reading
// .policyResult.compliant passed what the exit status failed.
//
// Mutations that kill TestARuleThatWasNotEvaluatedLeavesTheVerdictNotCompliant:
// Evaluate setting Compliant from len(pr.Violations) == 0 alone, as it did
// before this change (the compliant assertion), and Evaluate leaving Status
// unset (the status assertions).
func TestARuleThatWasNotEvaluatedLeavesTheVerdictNotCompliant(t *testing.T) {
	cases := []struct {
		name          string
		rules         types.PolicyRules
		scan          *types.ScanResult
		wantViolation bool
		wantComplete  bool
		wantCompliant bool
		wantStatus    string
	}{
		{
			name:       "certificate.requireCt, which this scanner cannot evaluate",
			rules:      types.PolicyRules{Certificate: types.CertificateRules{RequireCT: true}},
			scan:       scanWithQuantumAssessment(64),
			wantStatus: types.PolicyStatusNotEstablished,
		},
		{
			name:       "quantum.minQuantumScore when the quantum assessment did not run",
			rules:      types.PolicyRules{Quantum: types.QuantumRules{MinQuantumScore: 50}},
			scan:       scanWithoutQuantumAssessment(),
			wantStatus: types.PolicyStatusNotEstablished,
		},
		{
			// A violation is a failure whatever else was skipped, so this one is
			// non-compliant rather than not established.
			name: "a violation beside a rule that was not evaluated",
			rules: types.PolicyRules{
				Certificate: types.CertificateRules{RequireCT: true},
				Quantum:     types.QuantumRules{MinQuantumScore: 90},
			},
			scan:          scanWithQuantumAssessment(64),
			wantViolation: true,
			wantStatus:    types.PolicyStatusNonCompliant,
		},
		{
			// The acceptance control. Without it, every case above would pass for
			// an evaluator that wrote compliant false on every policy.
			name:          "control: the same quantum rule, measured and met",
			rules:         types.PolicyRules{Quantum: types.QuantumRules{MinQuantumScore: 50}},
			scan:          scanWithQuantumAssessment(64),
			wantComplete:  true,
			wantCompliant: true,
			wantStatus:    types.PolicyStatusCompliant,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy := &types.Policy{Name: "p", Rules: tc.rules}
			pr := NewPolicyEvaluator().Evaluate(tc.scan, policy)

			// These two are the case's premise, not its subject. If either is
			// wrong, the fixture no longer stands for the shape the case is named
			// after and the assertions below would measure something else.
			if got := len(pr.Violations) > 0; got != tc.wantViolation {
				t.Fatalf("violations = %+v, want a violation: %v", pr.Violations, tc.wantViolation)
			}
			if pr.Complete != tc.wantComplete {
				t.Fatalf("complete = %v, want %v (skipped rules: %+v)",
					pr.Complete, tc.wantComplete, pr.SkippedRules)
			}

			if pr.Compliant != tc.wantCompliant {
				t.Errorf("compliant = %v beside complete %v and %d violation(s), want %v. "+
					"Compliant is true only when no rule failed and none was skipped, so a "+
					"reader testing it for true and a reader testing it for false both stop "+
					"when a rule was not evaluated",
					pr.Compliant, pr.Complete, len(pr.Violations), tc.wantCompliant)
			}
			if pr.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q", pr.Status, tc.wantStatus)
			}
			if pr.Status != pr.VerdictStatus() {
				t.Errorf("status = %q, but the verdict every report format shows for the same "+
					"result is %q", pr.Status, pr.VerdictStatus())
			}
		})
	}
}
