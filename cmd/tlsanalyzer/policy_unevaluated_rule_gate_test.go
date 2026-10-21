package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/internal/analyzer"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// `tlsanalyzer example.com --policy-file ct.yaml --format json`, with a policy
// whose only rule is certificate.requireCt, exited 2 with "compliance is not
// established" and wrote "compliant": true beside "complete": false. This runs
// the same path with the real evaluator and the JSON reporter and pins both
// halves: the JSON says compliant false and names the status, and the exit
// message still says the policy could not be fully evaluated rather than that
// it was not satisfied.
//
// Mutations that kill it: Evaluate setting Compliant from the violations alone
// (the JSON assertions), and policyOutcome reading compliant false as a failed
// rule (the message assertions), which is how it read before this change.

// passingHostScan is a host that satisfies every measurable rule in the cases
// below. quantumAssessed false is what --skip-quantum leaves behind.
func passingHostScan(quantumAssessed bool) scanFunc {
	return func(ctx context.Context, target string) (*types.ScanResult, error) {
		return &types.ScanResult{
			Target: target,
			Protocols: []types.Protocol{
				{Version: "TLS 1.3", Supported: true, Preferred: true},
				{Version: "TLS 1.2", Supported: true},
			},
			CipherSuites: []types.CipherSuite{{
				Name: "TLS_AES_256_GCM_SHA384", Bits: 256,
				ForwardSecrecy: true, Encryption: "AES", KeyExchange: "ECDHE",
			}},
			Certificate: &types.Certificate{
				PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 384,
				SignatureAlgorithm: "ECDSA-SHA384", DaysUntilExpiry: 90,
				NameMatch: types.CheckPassed, ChainTrust: types.CheckPassed,
			},
			QuantumRisk: types.QuantumRiskAssessment{Assessed: quantumAssessed, Score: 64},
		}, nil
	}
}

func TestAnUnevaluatedRuleWritesCompliantFalseAndKeepsTheExitMessage(t *testing.T) {
	previousFormat, previousSkipCNSA2 := outputFormat, skipCNSA2
	outputFormat, skipCNSA2 = "json", true
	defer func() { outputFormat, skipCNSA2 = previousFormat, previousSkipCNSA2 }()

	ct := &types.Policy{Name: "ct", Rules: types.PolicyRules{
		Certificate: types.CertificateRules{RequireCT: true},
	}}
	q50 := &types.Policy{Name: "q50", Rules: types.PolicyRules{
		Quantum: types.QuantumRules{MinQuantumScore: 50},
	}}

	cases := []struct {
		name          string
		policy        *types.Policy
		scan          scanFunc
		wantCompliant bool
		wantComplete  bool
		wantStatus    string
	}{
		{
			name:       "certificate.requireCt, which this scanner cannot evaluate",
			policy:     ct,
			scan:       passingHostScan(true),
			wantStatus: "compliance not established",
		},
		{
			name:       "quantum.minQuantumScore under --skip-quantum",
			policy:     q50,
			scan:       passingHostScan(false),
			wantStatus: "compliance not established",
		},
		{
			name:          "control: a policy the host fully satisfies",
			policy:        q50,
			scan:          passingHostScan(true),
			wantCompliant: true,
			wantComplete:  true,
			wantStatus:    "compliant",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := scanSingleTarget(context.Background(), tc.scan,
				analyzer.NewCNSA2Analyzer(), analyzer.NewPolicyEvaluator(), "a.example", tc.policy, &buf)

			var report struct {
				PolicyResult map[string]any `json:"policyResult"`
			}
			if decodeErr := json.Unmarshal(buf.Bytes(), &report); decodeErr != nil {
				t.Fatalf("the report is not JSON: %v\n%s", decodeErr, buf.String())
			}
			verdict := report.PolicyResult
			if verdict["compliant"] != tc.wantCompliant || verdict["complete"] != tc.wantComplete {
				t.Errorf("policyResult has compliant %v and complete %v, want %v and %v",
					verdict["compliant"], verdict["complete"], tc.wantCompliant, tc.wantComplete)
			}
			if verdict["status"] != tc.wantStatus {
				t.Errorf("policyResult.status = %v, want %q", verdict["status"], tc.wantStatus)
			}

			if tc.wantCompliant {
				if err != nil {
					t.Fatalf("a host that satisfies the whole policy failed the gate: %v", err)
				}
				return
			}

			var gate *policyGateError
			if !errors.As(err, &gate) {
				t.Fatalf("the run did not fail the policy gate, so it would not exit %d: %v",
					exitPolicyFailed, err)
			}
			if !strings.Contains(err.Error(), "could not be fully evaluated") {
				t.Errorf("the message does not say the policy could not be fully evaluated: %v", err)
			}
			if strings.Contains(err.Error(), "not satisfied") {
				t.Errorf("no rule failed, and the message says the policy was not satisfied: %v", err)
			}
		})
	}
}
