// Package analyzer provides advanced analysis capabilities.
package analyzer

import (
	"fmt"
	"strings"
	"time"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// CNSA2Analyzer performs CNSA 2.0 compliance analysis.
type CNSA2Analyzer struct{}

// NewCNSA2Analyzer creates a new CNSA 2.0 analyzer.
func NewCNSA2Analyzer() *CNSA2Analyzer {
	return &CNSA2Analyzer{}
}

// CNSA2Source names the document every CNSA 2.0 status below is taken from:
// Table IV ("CNSA 2.0 algorithms") and Table V ("CNSA 1.0 algorithms") of the
// advisory, and its Timing section for the 2033 date.
const CNSA2Source = "NSA Cybersecurity Advisory \"Announcing the Commercial National " +
	"Security Algorithm Suite 2.0\" (U/OO/194427-22, PP-22-1338, September 2022, Ver. 1.0)"

// CNSA2SourceURL is where the advisory is published.
const CNSA2SourceURL = "https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF"

// CNSA 2.0 statuses of a finding.
//
// StatusNotApproved is an algorithm CNSA 2.0 does not list. It is kept apart
// from deprecated, which is reserved for algorithms that are broken or weak,
// because a post-quantum hybrid group such as X25519MLKEM768 is neither: it is
// post-quantum ready (the Q label) and still not CNSA 2.0 compliant.
const (
	StatusApproved     = "approved"
	StatusTransitional = "transitional"
	StatusNotApproved  = "not-approved"
	StatusDeprecated   = "deprecated"
	StatusProhibited   = "prohibited"
)

// cnsa1Deadline is when CNSA 1.0 algorithms stop being acceptable for the
// equipment this scanner looks at: the advisory's Timing section has web
// browsers, servers and cloud services "exclusively use CNSA 2.0 by 2033".
const cnsa1Deadline = "2033"

// CNSA 2.0 algorithm classifications, from Table IV of the advisory.
//
// Before 0.5.0 these approved ML-KEM-768, X25519MLKEM768, SecP256r1MLKEM768,
// ML-DSA-65, every SLH-DSA parameter set and SHA3, and the symmetric check
// approved any cipher of 256 bits or more, so ChaCha20-Poly1305 was reported
// approved. Table IV lists AES with 256-bit keys, CRYSTALS-Kyber and
// CRYSTALS-Dilithium at Level V parameters (standardized since as ML-KEM-1024
// in FIPS 203 and ML-DSA-87 in FIPS 204), SHA-384 and SHA-512, and LMS and XMSS
// for software and firmware signing only. Nothing else is approved.
var (
	// CNSA2ApprovedKeyExchange is ML-KEM-1024 on its own. A hybrid group is not
	// listed: a hybrid with a component CNSA 2.0 does not list is not CNSA 2.0
	// compliant, and the classical half of every hybrid TLS group (X25519,
	// P-256, P-384) is such a component.
	CNSA2ApprovedKeyExchange = map[string]bool{
		"ML-KEM-1024": true,
		"MLKEM1024":   true,
	}

	// CNSA2ApprovedSignatures is ML-DSA-87, the one general-use signature.
	CNSA2ApprovedSignatures = map[string]bool{
		"ML-DSA-87": true,
	}

	// CNSA2ApprovedFirmwareSignatures are approved for software and firmware
	// signing only (Table I), so they do not make a TLS certificate compliant.
	CNSA2ApprovedFirmwareSignatures = map[string]bool{
		"LMS":  true,
		"XMSS": true,
	}

	CNSA2ApprovedSymmetric = map[string]bool{
		"AES-256": true,
	}

	CNSA2ApprovedHash = map[string]bool{
		"SHA-384": true,
		"SHA-512": true,
	}

	// CNSA2Transitional lists the CNSA 1.0 algorithms (Table V of the advisory)
	// that a TLS server can use until CNSA 2.0 becomes exclusive, with that
	// date. Anything that is neither CNSA 2.0 nor CNSA 1.0 is not approved.
	CNSA2Transitional = map[string]string{
		"secp384r1":  cnsa1Deadline,
		"ECDH-P384":  cnsa1Deadline,
		"ECDSA-P384": cnsa1Deadline,
		"RSA-3072":   cnsa1Deadline,
		"RSA-4096":   cnsa1Deadline,
		"SHA-384":    cnsa1Deadline,
	}

	// CNSA2Deprecated lists algorithms that are broken or too weak to keep.
	CNSA2Deprecated = map[string]string{
		"RSA-2048": "Immediately",
		"SHA-1":    "Immediately",
		"3DES":     "Immediately",
		"RC4":      "Immediately",
	}
)

// CNSA2KeyExchangeStatus is the CNSA 2.0 status of a key exchange group.
func CNSA2KeyExchangeStatus(ke types.KeyExchange) string {
	switch {
	case ke.Type == "pqc" && (CNSA2ApprovedKeyExchange[ke.Name] || CNSA2ApprovedKeyExchange[ke.PQCAlgorithm]):
		return StatusApproved
	case ke.Type == "hybrid" || ke.Type == "pqc":
		return StatusNotApproved
	}
	if _, ok := CNSA2Transitional[ke.Name]; ok {
		return StatusTransitional
	}
	if _, ok := CNSA2Deprecated[ke.Name]; ok {
		return StatusDeprecated
	}
	return StatusNotApproved
}

// CNSA2SymmetricStatus is the CNSA 2.0 status of a cipher suite's bulk cipher.
// Only AES with a 256-bit key is approved, whatever else has 256 bits.
func CNSA2SymmetricStatus(cs types.CipherSuite) string {
	switch {
	case cs.Deprecated || cs.Bits < 128:
		return StatusDeprecated
	case strings.HasPrefix(cs.Encryption, "AES") && cs.Bits == 256:
		return StatusApproved
	}
	return StatusNotApproved
}

// CNSA2SignatureStatus is the CNSA 2.0 status of a certificate signature
// algorithm as crypto/x509 names it, for example "ECDSA-SHA384" or "ML-DSA-87".
func CNSA2SignatureStatus(sigAlgo string) string {
	upper := strings.ToUpper(sigAlgo)
	switch {
	case CNSA2ApprovedSignatures[upper]:
		return StatusApproved
	case containsSubstring(upper, "MD5", "SHA1"):
		return StatusDeprecated
	case containsSubstring(upper, "ML-DSA", "MLDSA", "SLH-DSA", "DILITHIUM", "SPHINCS", "LMS", "XMSS"):
		// A post-quantum signature other than ML-DSA-87, or one approved for
		// software and firmware signing only.
		return StatusNotApproved
	case containsSubstring(upper, "SHA384", "SHA512"):
		return StatusTransitional
	}
	return StatusNotApproved
}

// CNSA2PublicKeyStatus is the CNSA 2.0 status of a certificate's public key.
func CNSA2PublicKeyStatus(algorithm string, bits int) string {
	switch strings.ToUpper(algorithm) {
	case "RSA":
		switch {
		case bits >= 3072:
			return StatusTransitional
		case bits < 2048:
			return StatusDeprecated
		}
		return StatusDeprecated
	case "ECDSA":
		if bits == 384 {
			return StatusTransitional
		}
		return StatusNotApproved
	case "ML-DSA-87":
		return StatusApproved
	case "UNKNOWN", "":
		return "unknown"
	}
	// ML-DSA without a parameter set, ML-DSA-44 and -65, SLH-DSA, Ed25519 and
	// anything else this list does not name.
	return StatusNotApproved
}

// Milestones defines CNSA 2.0 timeline.
var CNSA2Milestones = []struct {
	Name         string
	Deadline     time.Time
	Description  string
	Requirements []string
}{
	{
		Name:        "Preparation Phase",
		Deadline:    time.Date(2025, 12, 31, 23, 59, 59, 0, time.UTC),
		Description: "Begin PQC integration planning",
		Requirements: []string{
			"Inventory cryptographic assets",
			"Identify quantum-vulnerable systems",
			"Begin testing PQC algorithms",
		},
	},
	{
		Name:        "New NSS Systems",
		Deadline:    time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		Description: "New National Security Systems must use CNSA 2.0 algorithms",
		Requirements: []string{
			"ML-KEM-1024 for key establishment",
			"ML-DSA-87 for signatures",
			"AES-256 for symmetric encryption",
			"SHA-384 or SHA-512 for hashing",
		},
	},
	{
		Name:        "TLS 1.3 Required",
		Deadline:    time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC),
		Description: "TLS 1.3 required for all systems",
		// Only what the check below measures: post-quantum key exchange is the
		// subject of the New NSS Systems milestone, and listing it here as well
		// printed "met" beside a requirement this check never looked at.
		Requirements: []string{
			"TLS 1.3 supported",
			"TLS 1.0 to 1.2 disabled",
		},
	},
	{
		Name:        "Legacy System Update",
		Deadline:    time.Date(2033, 1, 1, 0, 0, 0, 0, time.UTC),
		Description: "All legacy systems updated to CNSA 2.0",
		Requirements: []string{
			"Complete migration of existing systems",
			"PQC certificates widely deployed",
		},
	},
	{
		Name:        "Full PQC Transition",
		Deadline:    time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		Description: "Transition to pure PQC complete",
		Requirements: []string{
			"Pure PQC (no hybrid required)",
			"Classical algorithms fully retired",
		},
	},
}

// CNSA2TimelineScope states what a milestone status answers for.
//
// This section and a policy evaluation of the same CNSA 2.0 target year
// previously printed opposite verdicts for the same deadline, with nothing to
// tell a reader they were answering different questions: "cnsa-2.0-2027:
// NON-COMPLIANT, 0/100, 16 violations" beside "New NSS Systems (2027-01-01):
// compliant". Both are defensible, because a milestone asks whether the required
// algorithms are available at all while a policy asks whether everything the
// server still accepts qualifies. Each verdict now states its own scope and
// names the other.
const CNSA2TimelineScope = "milestone status reports whether this server can " +
	"negotiate the algorithms a milestone requires. A milestone can be met while " +
	"the server also still accepts weaker options, so a policy evaluation of the " +
	"same target year, which requires every accepted protocol and cipher suite to " +
	"qualify, can report non-compliant against the same deadline. Read the " +
	"milestones for adoption and the policy evaluation for exclusivity."

// Analyze performs CNSA 2.0 compliance analysis.
func (a *CNSA2Analyzer) Analyze(result *types.ScanResult) *types.CNSA2Timeline {
	now := time.Now()

	timeline := &types.CNSA2Timeline{
		AssessmentDate: now,
		Scope:          CNSA2TimelineScope,
		Milestones:     make([]types.CNSA2Milestone, 0),
		Findings:       make([]types.CNSA2Finding, 0),
	}

	// Analyze each milestone
	for _, m := range CNSA2Milestones {
		milestone := a.analyzeMilestone(result, m, now)
		timeline.Milestones = append(timeline.Milestones, milestone)
	}

	// Analyze algorithms
	timeline.Findings = append(timeline.Findings, a.analyzeKeyExchange(result)...)
	timeline.Findings = append(timeline.Findings, a.analyzeSignatures(result)...)
	timeline.Findings = append(timeline.Findings, a.analyzeSymmetric(result)...)

	// Calculate overall score and phase
	timeline.TimelineScore = a.calculateTimelineScore(timeline)
	timeline.CurrentPhase = a.determineCurrentPhase(timeline, now)
	timeline.DaysToNextDeadline = a.daysToNextDeadline(now)
	timeline.NextAction = a.determineNextAction(timeline)

	return timeline
}

func (a *CNSA2Analyzer) analyzeMilestone(result *types.ScanResult, m struct {
	Name         string
	Deadline     time.Time
	Description  string
	Requirements []string
}, now time.Time) types.CNSA2Milestone {

	milestone := types.CNSA2Milestone{
		Name:        m.Name,
		Deadline:    m.Deadline,
		Description: m.Description,
		Required:    m.Requirements,
		Current:     make([]string, 0),
		Gap:         make([]string, 0),
	}

	// Check compliance based on milestone
	switch m.Name {
	case "Preparation Phase":
		milestone.Status = "in-progress" // Assumed if scanning
		milestone.Current = append(milestone.Current, "Cryptographic scanning initiated")

	case "New NSS Systems":
		// CNSA 2.0 approves ML-KEM-1024 alone for key establishment. A hybrid
		// group such as X25519MLKEM768 is post-quantum and still not CNSA 2.0
		// compliant, and this milestone reported it as met before 0.5.0.
		hasApprovedKE, hasPQC := false, false
		var pqcNotApproved []string
		for _, ke := range result.KeyExchanges {
			if ke.Type != "hybrid" && ke.Type != "pqc" {
				continue
			}
			hasPQC = true
			if CNSA2KeyExchangeStatus(ke) == StatusApproved {
				hasApprovedKE = true
				milestone.Current = append(milestone.Current, "ML-KEM-1024 key exchange: "+ke.Name)
			} else {
				pqcNotApproved = append(pqcNotApproved, ke.Name)
				milestone.Current = append(milestone.Current,
					"post-quantum key exchange that CNSA 2.0 does not approve: "+ke.Name)
			}
		}
		if !hasApprovedKE {
			gap := "ML-KEM-1024 key exchange not detected"
			if len(pqcNotApproved) > 0 {
				gap += " (" + strings.Join(pqcNotApproved, ", ") +
					" is post-quantum but not CNSA 2.0 approved)"
			}
			milestone.Gap = append(milestone.Gap, gap)
		}

		// Check symmetric strength. An absent AES-256 suite previously recorded
		// no gap at all, so a server offering only 128-bit suites was reported
		// compliant against a milestone whose own requirement list names AES-256.
		// Only AES-256 counts: a 256-bit ChaCha20 suite is not CNSA 2.0. The gap
		// is only recorded when suites were actually observed: an unobserved
		// cipher list is not a measured absence.
		hasAES256 := false
		for _, cs := range result.CipherSuites {
			if CNSA2SymmetricStatus(cs) == StatusApproved {
				hasAES256 = true
				milestone.Current = append(milestone.Current, "AES-256 encryption detected")
				break
			}
		}
		if !hasAES256 && len(result.CipherSuites) > 0 {
			milestone.Gap = append(milestone.Gap,
				"no AES-256 cipher suite detected (CNSA 2.0 approves AES-256 only)")
		}

		if len(milestone.Gap) == 0 && hasApprovedKE {
			milestone.Status = "compliant"
		} else if hasPQC {
			milestone.Status = "partial"
		} else {
			milestone.Status = "non-compliant"
		}

	case "TLS 1.3 Required":
		hasTLS13 := false
		for _, p := range result.Protocols {
			if p.Version == "TLS 1.3" && p.Supported {
				hasTLS13 = true
				milestone.Current = append(milestone.Current, "TLS 1.3 supported")
				break
			}
		}
		if !hasTLS13 {
			milestone.Gap = append(milestone.Gap, "TLS 1.3 not supported")
		}

		hasLegacy := false
		for _, p := range result.Protocols {
			if p.Supported && (p.Version == "TLS 1.0" || p.Version == "TLS 1.1" || p.Version == "TLS 1.2") {
				hasLegacy = true
				milestone.Gap = append(milestone.Gap, "Legacy protocol still enabled: "+p.Version)
			}
		}

		if hasTLS13 && !hasLegacy {
			milestone.Status = "compliant"
		} else if hasTLS13 {
			milestone.Status = "partial"
		} else {
			milestone.Status = "non-compliant"
		}

	case "Legacy System Update", "Full PQC Transition":
		// Future milestones - check PQC certificate support
		if result.Certificate != nil && result.Certificate.QuantumSafe {
			milestone.Current = append(milestone.Current, "PQC certificate detected")
			milestone.Status = "compliant"
		} else {
			milestone.Gap = append(milestone.Gap, "PQC certificates not yet available")
			milestone.Status = "not-applicable" // Not yet required
		}
	}

	return milestone
}

func (a *CNSA2Analyzer) analyzeKeyExchange(result *types.ScanResult) []types.CNSA2Finding {
	var findings []types.CNSA2Finding

	for _, ke := range result.KeyExchanges {
		finding := types.CNSA2Finding{
			Category:  "key-exchange",
			Algorithm: ke.Name,
			Status:    CNSA2KeyExchangeStatus(ke),
		}
		switch finding.Status {
		case StatusTransitional:
			finding.Deadline = CNSA2Transitional[ke.Name]
			finding.Replacement = "ML-KEM-1024"
		case StatusDeprecated:
			finding.Deadline = CNSA2Deprecated[ke.Name]
			finding.Replacement = "ML-KEM-1024"
		case StatusNotApproved:
			finding.Replacement = "ML-KEM-1024"
		}
		findings = append(findings, finding)
	}

	// If no PQC key exchange detected
	if len(result.KeyExchanges) > 0 {
		hasPQC := false
		for _, ke := range result.KeyExchanges {
			if ke.Type == "hybrid" || ke.Type == "pqc" {
				hasPQC = true
				break
			}
		}
		if !hasPQC {
			findings = append(findings, types.CNSA2Finding{
				Category:    "key-exchange",
				Algorithm:   "classical-only",
				Status:      StatusProhibited,
				Replacement: "ML-KEM-1024 key establishment",
				Deadline:    cnsa1Deadline,
				References:  []string{CNSA2SourceURL},
			})
		}
	}

	return findings
}

func (a *CNSA2Analyzer) analyzeSignatures(result *types.ScanResult) []types.CNSA2Finding {
	var findings []types.CNSA2Finding

	if result.Certificate == nil {
		return findings
	}

	sigAlgo := result.Certificate.SignatureAlgorithm
	finding := types.CNSA2Finding{
		Category:  "signature",
		Algorithm: sigAlgo,
		Status:    CNSA2SignatureStatus(sigAlgo),
	}
	switch finding.Status {
	case StatusTransitional:
		finding.Deadline = cnsa1Deadline
		finding.Replacement = "ML-DSA-87"
	case StatusNotApproved:
		finding.Replacement = "ML-DSA-87"
	case StatusDeprecated:
		finding.Deadline = "Immediately"
		finding.Replacement = "ML-DSA-87"
	}
	findings = append(findings, finding)

	keyFinding := types.CNSA2Finding{
		Category:  "signature-key",
		Algorithm: result.Certificate.PublicKeyAlgorithm,
		Status:    CNSA2PublicKeyStatus(result.Certificate.PublicKeyAlgorithm, result.Certificate.PublicKeyBits),
	}
	switch keyFinding.Status {
	case StatusTransitional:
		keyFinding.Deadline = cnsa1Deadline
		keyFinding.Replacement = "ML-DSA-87 certificates (when available)"
	case StatusNotApproved:
		keyFinding.Replacement = "ML-DSA-87 certificates (when available)"
	case StatusDeprecated:
		keyFinding.Deadline = "Immediately"
		keyFinding.Replacement = "ML-DSA-87 certificates (when available)"
	}
	findings = append(findings, keyFinding)

	return findings
}

// analyzeSymmetric classifies each cipher suite's bulk cipher. It approved any
// cipher of 256 bits or more before 0.5.0, so ChaCha20-Poly1305 read approved;
// CNSA 2.0 approves AES with 256-bit keys only.
func (a *CNSA2Analyzer) analyzeSymmetric(result *types.ScanResult) []types.CNSA2Finding {
	var findings []types.CNSA2Finding

	for _, cs := range result.CipherSuites {
		finding := types.CNSA2Finding{
			Category:  "symmetric",
			Algorithm: symmetricAlgorithmName(cs),
			Status:    CNSA2SymmetricStatus(cs),
		}
		switch finding.Status {
		case StatusNotApproved:
			finding.Replacement = "AES-256"
		case StatusDeprecated:
			finding.Deadline = "Immediately"
			finding.Replacement = "AES-256-GCM"
		}
		findings = append(findings, finding)
	}

	return findings
}

// symmetricAlgorithmName names a suite's bulk cipher with its key size, so the
// approved AES-256 rows and the not-approved AES-128 rows do not read the same.
func symmetricAlgorithmName(cs types.CipherSuite) string {
	if cs.Encryption == "" {
		return cs.Name
	}
	return fmt.Sprintf("%s %d-bit", cs.Encryption, cs.Bits)
}

func (a *CNSA2Analyzer) calculateTimelineScore(timeline *types.CNSA2Timeline) int {
	if len(timeline.Milestones) == 0 {
		return 0
	}

	totalWeight := 0
	score := 0

	weights := map[string]int{
		"Preparation Phase":    10,
		"New NSS Systems":      30,
		"TLS 1.3 Required":     25,
		"Legacy System Update": 20,
		"Full PQC Transition":  15,
	}

	statusScores := map[string]int{
		"compliant":      100,
		"partial":        60,
		"in-progress":    40,
		"non-compliant":  0,
		"not-applicable": 100, // Future requirements don't penalize
	}

	for _, m := range timeline.Milestones {
		weight := weights[m.Name]
		totalWeight += weight
		score += weight * statusScores[m.Status] / 100
	}

	if totalWeight == 0 {
		return 0
	}

	return (score * 100) / totalWeight
}

func (a *CNSA2Analyzer) determineCurrentPhase(timeline *types.CNSA2Timeline, now time.Time) string {
	for _, m := range CNSA2Milestones {
		if now.Before(m.Deadline) {
			return m.Name
		}
	}
	return "Full PQC Transition"
}

func (a *CNSA2Analyzer) daysToNextDeadline(now time.Time) int {
	for _, m := range CNSA2Milestones {
		if now.Before(m.Deadline) {
			return int(m.Deadline.Sub(now).Hours() / 24)
		}
	}
	return 0
}

func (a *CNSA2Analyzer) determineNextAction(timeline *types.CNSA2Timeline) string {
	for _, m := range timeline.Milestones {
		if m.Status == "non-compliant" || m.Status == "partial" {
			if len(m.Gap) > 0 {
				return m.Gap[0]
			}
		}
	}

	// Find deprecated algorithms
	for _, f := range timeline.Findings {
		if f.Status == "deprecated" || f.Status == "prohibited" {
			return "Replace " + f.Algorithm + " with " + f.Replacement
		}
	}
	for _, f := range timeline.Findings {
		if f.Status == StatusNotApproved && f.Replacement != "" {
			return "Replace " + f.Algorithm + " with " + f.Replacement
		}
	}

	return "Continue monitoring PQC developments"
}

func containsSubstring(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if len(s) >= len(sub) {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}
