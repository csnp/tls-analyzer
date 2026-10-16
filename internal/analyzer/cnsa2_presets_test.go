package analyzer

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

var cnsa2PresetNames = []string{"cnsa-2.0-2027", "cnsa-2.0-2030", "cnsa-2.0-2035"}

func violationFor(pr *types.PolicyResult, rule string) (types.PolicyViolation, bool) {
	for _, v := range pr.Violations {
		if v.Rule == rule {
			return v, true
		}
	}
	return types.PolicyViolation{}, false
}

func skippedFor(pr *types.PolicyResult, rule string) (types.SkippedPolicyRule, bool) {
	for _, s := range pr.SkippedRules {
		if s.Rule == rule {
			return s, true
		}
	}
	return types.SkippedPolicyRule{}, false
}

// TestCNSA2PresetsRequireLevelVParameters guards presets that carry the CNSA 2.0
// name while accepting parameter sets the NSA does not approve.
//
// All three accepted ML-KEM-768, and cnsa-2.0-2035 accepted ML-DSA-65 and
// SLH-DSA. The NSA CNSA 2.0 table and FAQ name ML-KEM-1024 and ML-DSA-87 for all
// classification levels, and the FAQ says SLH-DSA is not part of CNSA.
func TestCNSA2PresetsRequireLevelVParameters(t *testing.T) {
	evaluator := NewPolicyEvaluator()

	for _, name := range cnsa2PresetNames {
		t.Run(name, func(t *testing.T) {
			policy, ok := evaluator.GetPolicy(name)
			if !ok {
				t.Fatalf("the built-in %s policy is missing", name)
			}

			got := policy.Rules.Quantum.RequiredKeyExchangeAlgorithms
			if len(got) != 1 || got[0] != "ML-KEM-1024" {
				t.Errorf("quantum.requiredKeyExchangeAlgorithms = %v, want [ML-KEM-1024]", got)
			}
			for _, group := range policy.Rules.Cipher.RequiredKeyExchange {
				if !CNSA2ApprovedKeyExchange[group] {
					t.Errorf("cipher.requiredKeyExchange accepts %s, which is not a CNSA 2.0 key exchange", group)
				}
			}

			raw, err := json.Marshal(policy.Rules)
			if err != nil {
				t.Fatalf("marshal rules: %v", err)
			}
			for _, wrong := range []string{"768", "ML-DSA-65", "ML-DSA-44", "SLH-DSA"} {
				if strings.Contains(string(raw), wrong) {
					t.Errorf("the %s rules still accept %s", name, wrong)
				}
			}

			result := mlkem768Server()
			pr := evaluator.Evaluate(result, policy)
			if _, ok := violationFor(pr, "quantum.requiredKeyExchangeAlgorithms"); !ok {
				t.Errorf("an ML-KEM-768 server satisfies %s quantum.requiredKeyExchangeAlgorithms", name)
			}
			if len(policy.Rules.Cipher.RequiredKeyExchange) > 0 {
				v, ok := violationFor(pr, "cipher.requiredKeyExchange")
				if !ok {
					t.Errorf("an ML-KEM-768 server satisfies %s cipher.requiredKeyExchange", name)
				} else if strings.Contains(v.Remediation, "MLKEM768") || !strings.Contains(v.Remediation, "SecP384r1MLKEM1024") {
					t.Errorf("the %s remediation is %q, which does not name the group the rule requires", name, v.Remediation)
				}
			}

			// Acceptance control: a Level V server meets both rules.
			met := evaluator.Evaluate(levelVOnlyServer(), policy)
			for _, rule := range []string{"quantum.requiredKeyExchangeAlgorithms", "cipher.requiredKeyExchange"} {
				if v, ok := violationFor(met, rule); ok {
					t.Errorf("an ML-KEM-1024 server violates %s %s: %+v", name, rule, v)
				}
			}
		})
	}

	policy, _ := evaluator.GetPolicy("cnsa-2.0-2035")
	if got := policy.Rules.Certificate.RequiredSignatureAlgorithms; len(got) != 1 || got[0] != "ML-DSA-87" {
		t.Errorf("cnsa-2.0-2035 certificate.requiredSignatureAlgorithms = %v, want [ML-DSA-87]", got)
	}
	mldsa65 := levelVOnlyServer()
	mldsa65.Certificate.SignatureAlgorithm = "ML-DSA-65"
	if _, ok := violationFor(evaluator.Evaluate(mldsa65, policy), "certificate.requiredSignatureAlgorithms"); !ok {
		t.Error("an ML-DSA-65 certificate satisfies cnsa-2.0-2035")
	}
	if v, ok := violationFor(evaluator.Evaluate(levelVOnlyServer(), policy), "certificate.requiredSignatureAlgorithms"); ok {
		t.Errorf("an ML-DSA-87 certificate violates cnsa-2.0-2035: %+v", v)
	}

	// The 2030 preset described itself as "TLS 1.3 required", which is the
	// federal date, not a CNSA 2.0 milestone.
	p2030, _ := evaluator.GetPolicy("cnsa-2.0-2030")
	if strings.Contains(p2030.Description, "TLS 1.3") {
		t.Errorf("cnsa-2.0-2030 is described as %q", p2030.Description)
	}
}

// TestAnUnprobedRequiredGroupSkipsTheRuleInsteadOfFailingIt keeps the Level V
// requirement from failing every host on a build that cannot offer the one
// ML-KEM-1024 group the scanner knows. Absence of an unprobed group is not a
// measurement, so the rule is recorded as not evaluated.
func TestAnUnprobedRequiredGroupSkipsTheRuleInsteadOfFailingIt(t *testing.T) {
	evaluator := NewPolicyEvaluator()
	policy, _ := evaluator.GetPolicy("cnsa-2.0-2027")

	result := mlkem768Server()
	result.UnprobedKeyExchanges = []types.KeyExchange{
		{Name: "SecP384r1MLKEM1024", Type: "hybrid", PQCAlgorithm: "ML-KEM-1024", HybridClassical: "P-384"},
	}
	pr := evaluator.Evaluate(result, policy)

	for _, rule := range []string{"quantum.requiredKeyExchangeAlgorithms", "cipher.requiredKeyExchange"} {
		if v, ok := violationFor(pr, rule); ok {
			t.Errorf("%s reports a measured absence of a group that was never probed: %+v", rule, v)
		}
		skipped, ok := skippedFor(pr, rule)
		if !ok {
			t.Errorf("%s is neither a violation nor recorded as not evaluated", rule)
			continue
		}
		if !strings.Contains(skipped.Reason, "SecP384r1MLKEM1024") || !strings.Contains(skipped.Reason, "Go 1.26") {
			t.Errorf("%s skip reason does not name the group and the remedy: %q", rule, skipped.Reason)
		}
	}
	if pr.Complete {
		t.Error("a policy with unevaluated rules is reported as a complete evaluation")
	}

	// Control: a requirement met by a detected group is evaluated normally even
	// when an unrelated group was not probed.
	met := levelVOnlyServer()
	met.UnprobedKeyExchanges = []types.KeyExchange{
		{Name: "SecP256r1MLKEM768", Type: "hybrid", PQCAlgorithm: "ML-KEM-768", HybridClassical: "P-256"},
	}
	metResult := evaluator.Evaluate(met, policy)
	for _, rule := range []string{"quantum.requiredKeyExchangeAlgorithms", "cipher.requiredKeyExchange"} {
		if _, ok := skippedFor(metResult, rule); ok {
			t.Errorf("%s was skipped although the required group was detected", rule)
		}
	}
}
