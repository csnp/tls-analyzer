package scanner

import (
	"slices"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// A certificate check that did not run must never grade higher than the same
// check run and failed. pkg/analyze proves it end to end against a local
// server, but only where the pinned scan skips the chain check (macOS and
// Windows); this proves the grader itself on every system, Linux CI included.
//
// Mutants it is written to catch, each observed to fail it:
//   - scoreCertificate zeroing only on CheckFailed (the 0.5.0 release
//     blocker): the not-performed certificate scores 25 of 25;
//   - leaving the not-run check out of the points and the maximum, as
//     --skip-quantum leaves its dimension out: the renormalized grade is
//     still above the failed one;
//   - dropping the assumed penalty: the failed scan carries a HIGH finding
//     the unverified one does not.
func TestAnUnverifiedCertificateCheckNeverGradesAboveAFailedOne(t *testing.T) {
	cert := func(name, chain types.CheckResult) *types.Certificate {
		return &types.Certificate{
			PublicKeyAlgorithm: "ECDSA",
			PublicKeyBits:      256,
			SignatureAlgorithm: "ECDSA-SHA256",
			DaysUntilExpiry:    200,
			RequestedName:      "example.test",
			NameMatch:          name,
			ChainTrust:         chain,
		}
	}
	finding := map[string]types.Vulnerability{
		"chain": {ID: "CERT_CHAIN_UNTRUSTED", Severity: types.SeverityHigh},
		"name":  {ID: "CERT_NAME_MISMATCH", Severity: types.SeverityHigh},
	}

	cases := []struct {
		name               string
		unverified, failed *types.Certificate
		failedFindings     []string
		wantChecks         []string
	}{
		{"chain", cert(types.CheckPassed, types.CheckNotPerformed),
			cert(types.CheckPassed, types.CheckFailed), []string{"chain"},
			[]string{CheckNameChainTrust}},
		{"name", cert(types.CheckNotPerformed, types.CheckPassed),
			cert(types.CheckFailed, types.CheckPassed), []string{"name"},
			[]string{CheckNameNameMatch}},
		{"both", cert(types.CheckNotPerformed, types.CheckNotPerformed),
			cert(types.CheckFailed, types.CheckFailed), []string{"chain", "name"},
			[]string{CheckNameChainTrust, CheckNameNameMatch}},
	}

	protocolSets := [][]types.Protocol{
		{{Version: "TLS 1.3", Supported: true}},
		{{Version: "TLS 1.2", Supported: true}, {Version: "TLS 1.0", Supported: true}},
	}
	cipherSets := [][]types.CipherSuite{
		{{Name: "TLS_AES_256_GCM_SHA384", Bits: 256, ForwardSecrecy: true}},
		{{Name: "TLS_RSA_WITH_AES_128_CBC_SHA", Bits: 128}},
	}

	for _, tc := range cases {
		for _, quantum := range []int{0, 64, 100} {
			for _, vulns := range []bool{true, false} {
				for pi, protocols := range protocolSets {
					for ci, ciphers := range cipherSets {
						cfg := DefaultConfig()
						cfg.CheckVulns = vulns
						s := New(cfg)
						base := func(c *types.Certificate) *types.ScanResult {
							return &types.ScanResult{
								Protocols:    protocols,
								CipherSuites: ciphers,
								Certificate:  c,
								QuantumRisk:  types.QuantumRiskAssessment{Score: quantum},
							}
						}
						unverified := base(tc.unverified)
						failed := base(tc.failed)
						if vulns {
							for _, f := range tc.failedFindings {
								failed.Vulnerabilities = append(failed.Vulnerabilities, finding[f])
							}
						}

						u := s.calculateGrade(unverified)
						f := s.calculateGrade(failed)
						if u.Score > f.Score {
							t.Errorf("%s not run (quantum %d, vulns %v, protocols %d, ciphers %d): "+
								"graded %s %d, above %s %d for the same check run and failed",
								tc.name, quantum, vulns, pi, ci, u.Letter, u.Score, f.Letter, f.Score)
						}
						if !slices.Equal(u.UnverifiedChecks, tc.wantChecks) {
							t.Errorf("%s: unverifiedChecks = %v, want %v", tc.name, u.UnverifiedChecks, tc.wantChecks)
						}
						if len(f.UnverifiedChecks) != 0 {
							t.Errorf("%s: a check that ran and failed is listed as not run: %v",
								tc.name, f.UnverifiedChecks)
						}
						if got := u.DimensionScore - u.VulnerabilityPenalty - u.UnverifiedPenalty; got >= 0 && got != u.Score {
							t.Errorf("%s: score %d is not subtotal %d less penalties %d and %d",
								tc.name, u.Score, u.DimensionScore, u.VulnerabilityPenalty, u.UnverifiedPenalty)
						}
					}
				}
			}
		}
	}
}

// An expired leaf is a measured result: the chain check steps aside for it on
// every scan, pinned or not, so it is not counted as an unverified check.
func TestAnExpiredLeafIsNotAnUnverifiedCheck(t *testing.T) {
	c := &types.Certificate{Expired: true, NameMatch: types.CheckPassed, ChainTrust: types.CheckNotPerformed}
	if got := unverifiedCertificateChecks(c); len(got) != 0 {
		t.Errorf("an expired leaf lists unverified checks %v", got)
	}
}

// describeCertScore said "name or chain verification did not run" whenever
// either had not, including a pinned scan whose name check passed. It names
// exactly the check that did not run.
func TestCertificateDetailsNameTheCheckThatDidNotRun(t *testing.T) {
	cases := []struct {
		name, chain types.CheckResult
		want, not   []string
	}{
		{types.CheckPassed, types.CheckNotPerformed,
			[]string{"valid for example.test", CheckNameChainTrust + " not verified"},
			[]string{CheckNameNameMatch, "name or chain"}},
		{types.CheckNotPerformed, types.CheckPassed,
			[]string{CheckNameNameMatch + " not verified"},
			[]string{CheckNameChainTrust, "valid for", "name or chain"}},
		{types.CheckNotPerformed, types.CheckNotPerformed,
			[]string{CheckNameChainTrust + " and " + CheckNameNameMatch + " not verified"},
			[]string{"valid for", "name or chain"}},
	}
	for _, tc := range cases {
		got := describeCertScore(&types.Certificate{
			RequestedName: "example.test", DaysUntilExpiry: 200,
			NameMatch: tc.name, ChainTrust: tc.chain,
		})
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("name %s, chain %s: %q does not say %q", tc.name, tc.chain, got, w)
			}
		}
		for _, n := range tc.not {
			if strings.Contains(got, n) {
				t.Errorf("name %s, chain %s: %q says %q", tc.name, tc.chain, got, n)
			}
		}
	}
}
