package reporter

import (
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// The evaluator writes compliant false for an evaluation that skipped a rule and
// found no violation, with a status saying compliance was not established. The
// text report, the HTML page, SARIF and CBOM decided NON-COMPLIANT from
// compliant false before looking at complete, so that result would have told an
// operator a rule failed when none had.
//
// Mutations that kill TestAnUnevaluatedRuleReadsNotEstablishedInEveryFormat:
// policyStatus or policyStatusWord deciding NON-COMPLIANT from !pr.Compliant
// before reading pr.Complete, as both did before this change. Mutation that
// kills TestSARIFAndCBOMDeriveCompliantFromTheStatus: SARIF or CBOM copying
// pr.Compliant instead of deriving it from the status.

// unevaluatedVerdict is the result the evaluator writes for a policy whose only
// rule, certificate.requireCt, this scanner cannot evaluate.
func unevaluatedVerdict() *types.PolicyResult {
	return &types.PolicyResult{
		PolicyName: "ct",
		Compliant:  false,
		Status:     types.PolicyStatusNotEstablished,
		Complete:   false,
		Score:      100,
		SkippedRules: []types.SkippedPolicyRule{{
			Rule:   "certificate.requireCt",
			Reason: "this scanner does not collect signed certificate timestamps",
		}},
		Violations: []types.PolicyViolation{},
		Warnings:   []types.PolicyViolation{},
	}
}

func TestAnUnevaluatedRuleReadsNotEstablishedInEveryFormat(t *testing.T) {
	result := withPolicy(unevaluatedVerdict())

	t.Run("text", func(t *testing.T) {
		status := lineContaining(t, policyReport(t, unevaluatedVerdict()), "Status:")
		if !strings.Contains(status, "? COMPLIANCE NOT ESTABLISHED") {
			t.Errorf("text status line = %q, want ? COMPLIANCE NOT ESTABLISHED", status)
		}
		if strings.Contains(status, "NON-COMPLIANT") {
			t.Errorf("no rule failed, and the text report says one did: %q", status)
		}
		if !strings.Contains(status, "not comparable") {
			t.Errorf("text status line = %q, want the not-comparable note kept", status)
		}
	})

	t.Run("html", func(t *testing.T) {
		section := htmlSection(t, render(t, &HTMLReporter{}, result), "policy")
		if !strings.Contains(section, "COMPLIANCE NOT ESTABLISHED") {
			t.Errorf("the policy section does not say compliance was not established:\n%s", section)
		}
		if strings.Contains(section, "NON-COMPLIANT") {
			t.Errorf("no rule failed, and the HTML page says one did:\n%s", section)
		}
	})

	t.Run("sarif", func(t *testing.T) {
		verdict := sarifPolicyProperties(t, sarifRunOf(t, render(t, &SARIFReporter{}, result)))
		if verdict["status"] != types.PolicyStatusNotEstablished {
			t.Errorf("status = %v, want %q", verdict["status"], types.PolicyStatusNotEstablished)
		}
		if verdict["compliant"] != false || verdict["complete"] != false {
			t.Errorf("verdict = %v, want compliant false and complete false", verdict)
		}
	})

	t.Run("cbom", func(t *testing.T) {
		props := cbomProperties(t, render(t, &CBOMReporter{}, result))
		if props["qramm:policyStatus"] != types.PolicyStatusNotEstablished {
			t.Errorf("qramm:policyStatus = %q, want %q",
				props["qramm:policyStatus"], types.PolicyStatusNotEstablished)
		}
		if props["qramm:policyCompliant"] != "false" {
			t.Errorf("qramm:policyCompliant = %q, want false", props["qramm:policyCompliant"])
		}
	})

	t.Run("json", func(t *testing.T) {
		doc := decodeJSON(t, render(t, &JSONReporter{}, result))
		policy, _ := doc["policyResult"].(map[string]any)
		if policy["status"] != types.PolicyStatusNotEstablished {
			t.Errorf("policyResult.status = %v, want %q", policy["status"], types.PolicyStatusNotEstablished)
		}
		if policy["compliant"] != false || policy["complete"] != false {
			t.Errorf("policyResult = %v, want compliant false and complete false", policy)
		}
	})
}

// TestSARIFAndCBOMDeriveCompliantFromTheStatus feeds them a result shaped the
// way reports written before this change carried an evaluation that skipped a
// rule: compliant true beside complete false. Each document carries the flag
// next to the status words, and the two must not disagree.
func TestSARIFAndCBOMDeriveCompliantFromTheStatus(t *testing.T) {
	result := withPolicy(incompleteVerdict())
	if !result.PolicyResult.Compliant || result.PolicyResult.Complete {
		t.Fatalf("incompleteVerdict is no longer compliant true beside complete false, so "+
			"this test measures nothing: %+v", result.PolicyResult)
	}

	verdict := sarifPolicyProperties(t, sarifRunOf(t, render(t, &SARIFReporter{}, result)))
	if verdict["status"] != types.PolicyStatusNotEstablished || verdict["compliant"] != false {
		t.Errorf("SARIF verdict = %v, want status %q with compliant false",
			verdict, types.PolicyStatusNotEstablished)
	}

	props := cbomProperties(t, render(t, &CBOMReporter{}, result))
	if props["qramm:policyStatus"] != types.PolicyStatusNotEstablished || props["qramm:policyCompliant"] != "false" {
		t.Errorf("CBOM status = %q and compliant = %q, want %q with false",
			props["qramm:policyStatus"], props["qramm:policyCompliant"], types.PolicyStatusNotEstablished)
	}

	t.Run("control: a complete compliant evaluation", func(t *testing.T) {
		result := withPolicy(compliantVerdict())
		verdict := sarifPolicyProperties(t, sarifRunOf(t, render(t, &SARIFReporter{}, result)))
		if verdict["status"] != types.PolicyStatusCompliant || verdict["compliant"] != true {
			t.Errorf("SARIF verdict = %v, want status compliant with compliant true", verdict)
		}
		props := cbomProperties(t, render(t, &CBOMReporter{}, result))
		if props["qramm:policyStatus"] != types.PolicyStatusCompliant || props["qramm:policyCompliant"] != "true" {
			t.Errorf("CBOM status = %q and compliant = %q, want compliant with true",
				props["qramm:policyStatus"], props["qramm:policyCompliant"])
		}
	})
}
