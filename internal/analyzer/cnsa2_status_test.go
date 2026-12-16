package analyzer

import (
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// The CNSA 2.0 status of each algorithm, held to the NSA advisory "Announcing
// the Commercial National Security Algorithm Suite 2.0" (September 2022),
// Table IV. CNSA 2.0 approves AES-256 only for symmetric encryption, ML-KEM-1024
// only for key establishment, ML-DSA-87 only for general signatures, LMS and
// XMSS for software and firmware signing, and SHA-384 and SHA-512. Before
// 0.5.0 the analyzer approved ChaCha20-Poly1305 (any 256-bit cipher),
// ML-KEM-768, X25519MLKEM768, SecP256r1MLKEM768, ML-DSA-65 and SLH-DSA.

func TestCNSA2SymmetricStatus(t *testing.T) {
	cases := []struct {
		suite types.CipherSuite
		want  string
	}{
		{types.CipherSuite{Name: "TLS_AES_256_GCM_SHA384", Encryption: "AES-GCM", Bits: 256}, StatusApproved},
		{types.CipherSuite{Name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", Encryption: "AES", Bits: 256}, StatusApproved},
		{types.CipherSuite{Name: "TLS_CHACHA20_POLY1305_SHA256", Encryption: "ChaCha20-Poly1305", Bits: 256}, StatusNotApproved},
		{types.CipherSuite{Name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", Encryption: "ChaCha20-Poly1305", Bits: 256}, StatusNotApproved},
		{types.CipherSuite{Name: "TLS_AES_128_GCM_SHA256", Encryption: "AES-GCM", Bits: 128}, StatusNotApproved},
		{types.CipherSuite{Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", Encryption: "3DES", Bits: 168, Deprecated: true}, StatusDeprecated},
		{types.CipherSuite{Name: "TLS_RSA_WITH_RC4_128_SHA", Encryption: "RC4", Bits: 128, Deprecated: true}, StatusDeprecated},
	}
	for _, c := range cases {
		if got := CNSA2SymmetricStatus(c.suite); got != c.want {
			t.Errorf("%s: CNSA 2.0 status %q, want %q", c.suite.Name, got, c.want)
		}
	}
}

func TestCNSA2KeyExchangeStatus(t *testing.T) {
	cases := []struct {
		ke   types.KeyExchange
		want string
	}{
		{types.KeyExchange{Name: "MLKEM1024", Type: "pqc", PQCAlgorithm: "ML-KEM-1024"}, StatusApproved},
		{types.KeyExchange{Name: "MLKEM768", Type: "pqc", PQCAlgorithm: "ML-KEM-768"}, StatusNotApproved},
		{types.KeyExchange{Name: "MLKEM512", Type: "pqc", PQCAlgorithm: "ML-KEM-512"}, StatusNotApproved},
		{types.KeyExchange{Name: "X25519MLKEM768", Type: "hybrid", HybridClassical: "X25519", PQCAlgorithm: "ML-KEM-768"}, StatusNotApproved},
		{types.KeyExchange{Name: "SecP256r1MLKEM768", Type: "hybrid", HybridClassical: "P-256", PQCAlgorithm: "ML-KEM-768"}, StatusNotApproved},
		// The ML-KEM-1024 half is approved and the P-384 half is CNSA 1.0, not
		// CNSA 2.0, so the group is not approved as CNSA 2.0 compliant.
		{types.KeyExchange{Name: "SecP384r1MLKEM1024", Type: "hybrid", HybridClassical: "P-384", PQCAlgorithm: "ML-KEM-1024"}, StatusNotApproved},
		{types.KeyExchange{Name: "secp384r1", Type: "classical"}, StatusTransitional},
		{types.KeyExchange{Name: "X25519", Type: "classical"}, StatusNotApproved},
		{types.KeyExchange{Name: "secp256r1", Type: "classical"}, StatusNotApproved},
		{types.KeyExchange{Name: "secp521r1", Type: "classical"}, StatusNotApproved},
	}
	for _, c := range cases {
		if got := CNSA2KeyExchangeStatus(c.ke); got != c.want {
			t.Errorf("%s: CNSA 2.0 status %q, want %q", c.ke.Name, got, c.want)
		}
	}
}

func TestCNSA2SignatureStatus(t *testing.T) {
	cases := []struct {
		alg  string
		want string
	}{
		{"ML-DSA-87", StatusApproved},
		{"ML-DSA-65", StatusNotApproved},
		{"ML-DSA-44", StatusNotApproved},
		{"SLH-DSA-SHA2-256s", StatusNotApproved},
		{"SLH-DSA-SHAKE-128f", StatusNotApproved},
		// Approved for software and firmware signing only, not for a TLS
		// certificate.
		{"LMS", StatusNotApproved},
		{"XMSS", StatusNotApproved},
		{"ECDSA-SHA384", StatusTransitional},
		{"SHA384-RSA", StatusTransitional},
		{"ECDSA-SHA256", StatusNotApproved},
		{"SHA256-RSA", StatusNotApproved},
		{"SHA1-RSA", StatusDeprecated},
		{"MD5-RSA", StatusDeprecated},
	}
	for _, c := range cases {
		if got := CNSA2SignatureStatus(c.alg); got != c.want {
			t.Errorf("%s: CNSA 2.0 status %q, want %q", c.alg, got, c.want)
		}
	}
}

func TestCNSA2PublicKeyStatus(t *testing.T) {
	cases := []struct {
		alg  string
		bits int
		want string
	}{
		{"ML-DSA-87", 0, StatusApproved},
		{"ML-DSA", 0, StatusNotApproved},
		{"SLH-DSA", 0, StatusNotApproved},
		{"ECDSA", 384, StatusTransitional},
		{"ECDSA", 256, StatusNotApproved},
		{"ECDSA", 521, StatusNotApproved},
		{"RSA", 3072, StatusTransitional},
		{"RSA", 2048, StatusDeprecated},
		{"Ed25519", 256, StatusNotApproved},
	}
	for _, c := range cases {
		if got := CNSA2PublicKeyStatus(c.alg, c.bits); got != c.want {
			t.Errorf("%s-%d: CNSA 2.0 status %q, want %q", c.alg, c.bits, got, c.want)
		}
	}
}

// The approved lists hold exactly what Table IV lists, so an entry added
// without a source fails here.
func TestCNSA2ApprovedListsMatchTheAdvisory(t *testing.T) {
	want := map[string]map[string]bool{
		"key exchange":       {"ML-KEM-1024": true, "MLKEM1024": true},
		"signatures":         {"ML-DSA-87": true},
		"firmware signature": {"LMS": true, "XMSS": true},
		"symmetric":          {"AES-256": true},
		"hash":               {"SHA-384": true, "SHA-512": true},
	}
	got := map[string]map[string]bool{
		"key exchange":       CNSA2ApprovedKeyExchange,
		"signatures":         CNSA2ApprovedSignatures,
		"firmware signature": CNSA2ApprovedFirmwareSignatures,
		"symmetric":          CNSA2ApprovedSymmetric,
		"hash":               CNSA2ApprovedHash,
	}
	for list, names := range want {
		if len(got[list]) != len(names) {
			t.Errorf("approved %s list is %v, want %v", list, got[list], names)
			continue
		}
		for name := range names {
			if !got[list][name] {
				t.Errorf("approved %s list is %v, want %v", list, got[list], names)
			}
		}
	}
}

// hybridChaCha is a server negotiating X25519MLKEM768 with ChaCha20-Poly1305,
// which earned "approved" on both lines before 0.5.0.
func hybridChaCha() *types.ScanResult {
	return &types.ScanResult{
		Target:    "hybrid-chacha.example",
		Protocols: []types.Protocol{{Version: "TLS 1.3", Supported: true}},
		KeyExchanges: []types.KeyExchange{{
			Name: "X25519MLKEM768", Type: "hybrid", HybridClassical: "X25519",
			PQCAlgorithm: "ML-KEM-768", QuantumSafe: true, Negotiated: true,
		}},
		CipherSuites: []types.CipherSuite{{
			Name: "TLS_CHACHA20_POLY1305_SHA256", Encryption: "ChaCha20-Poly1305",
			Bits: 256, ForwardSecrecy: true, Negotiated: true,
		}},
	}
}

func TestAHybridChaChaServerIsNotCNSA2Approved(t *testing.T) {
	timeline := NewCNSA2Analyzer().Analyze(hybridChaCha())
	for _, f := range timeline.Findings {
		if f.Status == StatusApproved {
			t.Errorf("%s %s is reported approved", f.Category, f.Algorithm)
		}
	}
	nss := findMilestone(t, timeline, "New NSS Systems")
	if nss.Status == "compliant" {
		t.Error("the New NSS Systems milestone is met by X25519MLKEM768 with ChaCha20-Poly1305")
	}
	gaps := strings.Join(nss.Gap, "\n")
	for _, want := range []string{"ML-KEM-1024", "X25519MLKEM768", "AES-256"} {
		if !strings.Contains(gaps, want) {
			t.Errorf("the milestone gap does not name %s: %q", want, gaps)
		}
	}
}

// The built-in CNSA 2.0 policies agree with the analyzer: a ChaCha20 suite
// fails them, and a hybrid ML-KEM-768 group does not satisfy the key exchange
// rules. Both passed in 0.4.1. The key exchange rules require MLKEM1024, which
// the scanner cannot offer, so they are not evaluated rather than failed.
func TestBuiltInCNSA2PoliciesFailAHybridChaChaServer(t *testing.T) {
	evaluator := NewPolicyEvaluator()
	for _, name := range []string{"cnsa-2.0-2027", "cnsa-2.0-2030", "cnsa-2.0-2035"} {
		policy, ok := evaluator.GetPolicy(name)
		if !ok {
			t.Fatalf("built-in policy %s is missing", name)
		}
		pr := evaluator.Evaluate(hybridChaCha(), policy)
		if pr.Compliant {
			t.Errorf("%s: compliant", name)
		}
		if findViolation(pr, "cipher.bannedAlgorithms") == nil {
			t.Errorf("%s: no cipher.bannedAlgorithms violation for ChaCha20", name)
		}
		for _, rule := range []string{"cipher.requiredKeyExchange", "quantum.requiredKeyExchangeAlgorithms"} {
			if findViolation(pr, rule) != nil {
				t.Errorf("%s: %s is reported violated, but the scanner cannot offer MLKEM1024", name, rule)
			}
			if findSkipped(pr, rule) == nil {
				t.Errorf("%s: %s is neither violated nor listed as not evaluated", name, rule)
			}
		}
	}
}

// cnsa2027Satisfied is a host that meets every rule of cnsa-2.0-2027 that this
// scanner can measure: TLS 1.3, AES-256 suites only with forward secrecy, a
// hybrid ML-KEM group, a P-384 certificate with a verified chain, and a quantum
// score above 50. Only ML-KEM-1024 key exchange is unobserved, because the
// scanner cannot offer MLKEM1024.
func cnsa2027Satisfied() *types.ScanResult {
	return &types.ScanResult{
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
}

// A rule the scanner cannot measure is not evaluated, never failed: the
// violation it raised said the host lacked ML-KEM-1024, which no scan from this
// build can observe either way.
func TestAnUnofferableRequiredGroupIsNotEvaluatedNotFailed(t *testing.T) {
	evaluator := NewPolicyEvaluator()
	policy, _ := evaluator.GetPolicy("cnsa-2.0-2027")
	pr := evaluator.Evaluate(cnsa2027Satisfied(), policy)

	if len(pr.Violations) != 0 {
		t.Errorf("violations %+v, want none: every measurable rule is met", pr.Violations)
	}
	if !pr.Compliant || pr.Complete {
		t.Errorf("compliant %v complete %v, want compliant with the evaluation incomplete, "+
			"so compliance is not established", pr.Compliant, pr.Complete)
	}
	skipped := findSkipped(pr, "cipher.requiredKeyExchange")
	if skipped == nil {
		t.Fatalf("cipher.requiredKeyExchange is not listed as not evaluated: %+v", pr.SkippedRules)
	}
	for _, want := range []string{"MLKEM1024", "cannot offer", "not evaluated"} {
		if !strings.Contains(skipped.Reason, want) {
			t.Errorf("the reason does not say %q: %s", want, skipped.Reason)
		}
	}

	// Control: the same host observed negotiating MLKEM1024 is fully evaluated.
	observed := cnsa2027Satisfied()
	observed.KeyExchanges = append(observed.KeyExchanges,
		types.KeyExchange{Name: "MLKEM1024", Type: "pqc", PQCAlgorithm: "ML-KEM-1024"})
	if pr := evaluator.Evaluate(observed, policy); !pr.Compliant || !pr.Complete {
		t.Errorf("with MLKEM1024 observed: compliant %v complete %v, want both", pr.Compliant, pr.Complete)
	}
}

// A required group the scanner can offer, and did not observe, is still a
// violation: the skip applies only where the absence was not measured.
func TestAnOfferableRequiredGroupThatIsAbsentIsStillAViolation(t *testing.T) {
	evaluator := NewPolicyEvaluator()
	policy := &types.Policy{Name: "p521", Rules: types.PolicyRules{
		Cipher: types.CipherRules{RequiredKeyExchange: []string{"secp521r1"}},
	}}
	pr := evaluator.Evaluate(cnsa2027Satisfied(), policy)
	if findViolation(pr, "cipher.requiredKeyExchange") == nil {
		t.Errorf("secp521r1 is offered by the scanner and absent, and no violation was raised: %+v", pr)
	}
	if findSkipped(pr, "cipher.requiredKeyExchange") != nil {
		t.Error("a measured absence is listed as not evaluated")
	}
}
