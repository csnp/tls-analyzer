package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/internal/analyzer"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// A host that meets every rule of cnsa-2.0-2027 the scanner can measure exits
// 2 with compliance not established, because the policy requires MLKEM1024 and
// the scanner cannot offer it. It does not fail with a violation saying the
// host lacks ML-KEM-1024, and it does not pass.
func TestAnUnofferableRequiredGroupExitsTwoAsNotEstablished(t *testing.T) {
	result := &types.ScanResult{
		Target:    "cnsa.example",
		Protocols: []types.Protocol{{Version: "TLS 1.3", Supported: true}},
		KeyExchanges: []types.KeyExchange{{
			Name: "X25519MLKEM768", Type: "hybrid", HybridClassical: "X25519",
			PQCAlgorithm: "ML-KEM-768", QuantumSafe: true, Negotiated: true,
		}},
		CipherSuites: []types.CipherSuite{{
			Name: "TLS_AES_256_GCM_SHA384", Encryption: "AES-GCM", Bits: 256, ForwardSecrecy: true,
		}},
		Certificate: &types.Certificate{
			PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 384, SignatureAlgorithm: "ECDSA-SHA384",
			DaysUntilExpiry: 90, NameMatch: types.CheckPassed, ChainTrust: types.CheckPassed,
		},
		QuantumRisk: types.QuantumRiskAssessment{Assessed: true, Score: 64, Level: types.RiskMedium},
	}
	evaluator := analyzer.NewPolicyEvaluator()
	policy, ok := evaluator.GetPolicy("cnsa-2.0-2027")
	if !ok {
		t.Fatal("cnsa-2.0-2027 is missing")
	}
	result.PolicyResult = evaluator.Evaluate(result, policy)

	for _, v := range result.PolicyResult.Violations {
		if strings.Contains(v.Rule, "KeyExchange") {
			t.Errorf("violation %s: %s / %s", v.Rule, v.Expected, v.Actual)
		}
	}
	notEvaluated := false
	for _, s := range result.PolicyResult.SkippedRules {
		if s.Rule == "cipher.requiredKeyExchange" {
			notEvaluated = true
		}
	}
	if !notEvaluated {
		t.Errorf("cipher.requiredKeyExchange is not listed as not evaluated: %+v", result.PolicyResult.SkippedRules)
	}

	err := policyOutcome([]*types.ScanResult{result})
	var gate *policyGateError
	if !errors.As(err, &gate) {
		t.Fatalf("outcome %v, want the policy gate error that exits %d", err, exitPolicyFailed)
	}
	if !strings.Contains(err.Error(), "compliance is not established") {
		t.Errorf("outcome %q does not say compliance is not established", err)
	}
}
