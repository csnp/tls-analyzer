package types

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestVerdictStatusIsOneRuleForEveryShape pins the rule the evaluator sets
// Status from and every report format and the exit status apply, including to
// shapes the evaluator does not write: one decoded from a report written before
// Compliant took skipped rules into account, and one nothing filled in.
func TestVerdictStatusIsOneRuleForEveryShape(t *testing.T) {
	violation := []PolicyViolation{{Rule: "cipher.minKeySize", Severity: SeverityHigh}}

	cases := []struct {
		name string
		pr   PolicyResult
		want string
	}{
		{"complete with no violation",
			PolicyResult{Compliant: true, Complete: true}, PolicyStatusCompliant},
		{"complete with a violation",
			PolicyResult{Complete: true, Violations: violation}, PolicyStatusNonCompliant},
		{"a rule skipped and a violation",
			PolicyResult{Violations: violation}, PolicyStatusNonCompliant},
		{"a rule skipped and no violation, as the evaluator writes it",
			PolicyResult{Compliant: false, Complete: false}, PolicyStatusNotEstablished},
		{"a rule skipped and no violation, with compliant true as earlier reports wrote it",
			PolicyResult{Compliant: true, Complete: false}, PolicyStatusNotEstablished},
		{"complete, compliant false and no violation listed",
			PolicyResult{Compliant: false, Complete: true}, PolicyStatusNonCompliant},
		{"a violation under compliant true",
			PolicyResult{Compliant: true, Complete: true, Violations: violation}, PolicyStatusNonCompliant},
		{"nothing filled in",
			PolicyResult{}, PolicyStatusNotEstablished},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.pr.VerdictStatus(); got != tc.want {
				t.Errorf("VerdictStatus() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestStatusIsEncodedBesideCompliant keeps the status next to the flag it
// explains, so a reader of the JSON sees "compliant": false and the reason for
// it together.
func TestStatusIsEncodedBesideCompliant(t *testing.T) {
	encoded, err := json.Marshal(PolicyResult{PolicyName: "ct", Status: PolicyStatusNotEstablished})
	if err != nil {
		t.Fatalf("marshalling a policy result failed: %v", err)
	}
	want := `"compliant":false,"status":"compliance not established"`
	if !strings.Contains(string(encoded), want) {
		t.Errorf("encoded policy result = %s, want it to carry %s", encoded, want)
	}
}
