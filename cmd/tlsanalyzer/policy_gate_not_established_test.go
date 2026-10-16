package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/internal/analyzer"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// HOW THIS FILE IS RED-PROVED.
//
// The gate read Compliant first, so once Evaluate reports a rule that was not
// checked as not compliant, a gate that still reads Compliant first says the
// policy was "not satisfied" by a host on which nothing failed. Choosing the
// message from pr.Compliant rather than from the verdict rule is the mutation
// that kills this test. The file was run at 8e76d67 with this change applied to
// pkg/types/policy.go and internal/analyzer/policy.go and main.go as it was,
// and it failed on the message.

// TestAPolicyWithAnUncheckedRuleExitsAsNotFullyEvaluated drives the gate with
// what Evaluate returns for a certificate.requireCt policy, the rule this
// scanner cannot check, against a host that passed everything else.
func TestAPolicyWithAnUncheckedRuleExitsAsNotFullyEvaluated(t *testing.T) {
	result := &types.ScanResult{
		Target: "ct.example",
		Certificate: &types.Certificate{
			NameMatch:  types.CheckPassed,
			ChainTrust: types.CheckPassed,
		},
	}
	policy := &types.Policy{
		Name:  "ct",
		Rules: types.PolicyRules{Certificate: types.CertificateRules{RequireCT: true}},
	}
	result.PolicyResult = analyzer.NewPolicyEvaluator().Evaluate(result, policy)

	if len(result.PolicyResult.Violations) != 0 || result.PolicyResult.Complete {
		t.Fatalf("the fixture is not a no-failure, incomplete evaluation, so this test "+
			"would prove nothing; violations=%v complete=%v",
			result.PolicyResult.Violations, result.PolicyResult.Complete)
	}

	err := policyOutcome([]*types.ScanResult{result})
	if err == nil {
		t.Fatal("the gate passed a policy that was not fully evaluated")
	}
	var gate *policyGateError
	if !errors.As(err, &gate) {
		t.Fatalf("the failure would not exit 2: %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "could not be fully evaluated") {
		t.Errorf("message = %q, want it to say the policy could not be fully evaluated", err)
	}
	if strings.Contains(err.Error(), "not satisfied") {
		t.Errorf("message = %q: nothing failed, so the policy was not shown to be unsatisfied", err)
	}
}
