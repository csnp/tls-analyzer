// Package analyzer provides advanced analysis capabilities.
package analyzer

import (
	"fmt"
	"strings"
	"time"

	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// Sources for the dates and parameter sets in this file.
const (
	// NSA, "Announcing the Commercial National Security Algorithm Suite 2.0"
	// (PP-22-1338). Table IV gives Level V parameters for key establishment
	// and signatures, and "Other requirements for NSS" gives the per-category
	// dates.
	cnsa2AdvisoryReference = "https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF"

	// NSA, "The Commercial National Security Algorithm Suite 2.0 and Quantum
	// Computing FAQ" (PP-24-4014, December 2024). Names ML-KEM-1024 and
	// ML-DSA-87, states that SLH-DSA is not part of CNSA, and gives January 1,
	// 2027 for new NSS acquisitions.
	cnsa2FAQReference = "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF"

	// OMB M-26-15, "Execution of the Migration to Post-Quantum Cryptography",
	// section 4. It applies to federal agencies and not to national security
	// systems.
	ombM2615Reference = "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf"

	cnsa2Authority = "NSA CNSA 2.0"
)

// NSA product categories a TLS endpoint can belong to. The NSA table gives
// different dates for each, so the timeline lists the ones for the category the
// operator names, or both when it is not stated.
const (
	// CNSA2CategoryWeb is "web browsers/servers and cloud services".
	CNSA2CategoryWeb = "web"

	// CNSA2CategoryNetwork is "traditional networking equipment (e.g., virtual
	// private networks, routers)".
	CNSA2CategoryNetwork = "network"

	cnsa2CategoryUnknown = "unknown"
)

// ParseCNSA2Category validates a category value. An empty value means the
// category was not stated.
func ParseCNSA2Category(s string) (string, error) {
	switch s {
	case "", CNSA2CategoryWeb, CNSA2CategoryNetwork:
		return s, nil
	}
	return "", fmt.Errorf("unknown CNSA 2.0 category %s: use web for web servers and cloud "+
		"services, network for networking equipment such as VPNs and routers, or leave it "+
		"unset to list the dates for both", sanitize.ForReport(s, sanitize.MaxReportDetail))
}

// CNSA2Analyzer performs CNSA 2.0 compliance analysis.
type CNSA2Analyzer struct {
	// Category is CNSA2CategoryWeb, CNSA2CategoryNetwork, or empty when the
	// category of the target is not known.
	Category string
}

// NewCNSA2Analyzer creates a new CNSA 2.0 analyzer.
func NewCNSA2Analyzer() *CNSA2Analyzer {
	return &CNSA2Analyzer{}
}

// CNSA 2.0 algorithm classifications.
var (
	// Approved key establishment. The NSA table says "Use Level V parameters
	// for all classification levels", which is ML-KEM-1024. A hybrid group
	// counts when its post-quantum component is ML-KEM-1024. ML-KEM-768 is
	// quantum-resistant, but it is not a CNSA 2.0 parameter set.
	CNSA2ApprovedKeyExchange = map[string]bool{
		"ML-KEM-1024":        true,
		"MLKEM1024":          true,
		"SecP384r1MLKEM1024": true,
	}

	// Approved signatures. ML-DSA-87 is the Level V parameter set. SLH-DSA is
	// not part of CNSA, and LMS and XMSS are approved for software and firmware
	// signing only, not for TLS certificates.
	CNSA2ApprovedSignatures = map[string]bool{
		"ML-DSA-87": true,
	}

	CNSA2ApprovedSymmetric = map[string]bool{
		"AES-256":     true,
		"AES-256-GCM": true,
	}

	CNSA2ApprovedHash = map[string]bool{
		"SHA-384":  true,
		"SHA-512":  true,
		"SHA3-384": true,
		"SHA3-512": true,
	}

	// Transitional algorithms (allowed until deadline)
	CNSA2Transitional = map[string]string{
		"RSA-3072":   "2030",
		"RSA-4096":   "2030",
		"ECDSA-P384": "2030",
		"ECDH-P384":  "2030",
		"X25519":     "2030", // Only in hybrid mode
		"SHA-256":    "2030",
	}

	// Deprecated algorithms (should be phased out)
	CNSA2Deprecated = map[string]string{
		"RSA-2048":   "Immediately",
		"ECDSA-P256": "2027",
		"ECDH-P256":  "2027",
		"SHA-1":      "Immediately",
		"3DES":       "Immediately",
		"RC4":        "Immediately",
	}
)

// milestoneKind is what a milestone asks of the server.
type milestoneKind int

const (
	// adoptionMilestone asks whether the server can negotiate CNSA 2.0
	// algorithms: "support and prefer", and new acquisitions.
	adoptionMilestone milestoneKind = iota

	// exclusiveMilestone asks whether the server accepts nothing else:
	// "exclusively use", and the 2035 completion date.
	exclusiveMilestone

	// tls13SupportMilestone asks whether the server supports TLS 1.3. It is a
	// federal requirement, not a CNSA 2.0 one.
	tls13SupportMilestone
)

// CNSA2MilestoneDefinition is one dated requirement and where it comes from.
type CNSA2MilestoneDefinition struct {
	Name      string
	Authority string
	Reference string

	// Category limits the milestone to one NSA product category. Empty means
	// it applies to every TLS endpoint.
	Category string

	// DeadlineStated is the date as the source states it, and Deadline the
	// instant it is evaluated against. A year-only date is the end of that year.
	DeadlineStated string
	Deadline       time.Time

	Description  string
	Requirements []string

	// Weight is the milestone's share of the timeline score.
	Weight int

	kind milestoneKind
}

func endOfYear(year int) time.Time {
	return time.Date(year, 12, 31, 23, 59, 59, 0, time.UTC)
}

var cnsa2AdoptionRequirements = []string{
	"ML-KEM-1024 key establishment offered, for example the SecP384r1MLKEM1024 group",
	"AES-256 cipher suites offered",
	"CNSA 2.0 algorithms preferred when a client offers them (this scan does not measure preference)",
}

var cnsa2ExclusiveRequirements = []string{
	"Only ML-KEM-1024 key establishment accepted (a hybrid group such as SecP384r1MLKEM1024 counts)",
	"Only AES-256 cipher suites accepted",
	"No TLS 1.2 or earlier, since those versions cannot negotiate ML-KEM",
	"Certificate signed with ML-DSA-87",
}

// CNSA2Milestones is the NSA timetable as it applies to a TLS endpoint, in
// deadline order.
//
// This list previously flattened the NSA table into "Legacy System Update"
// (2033) and "Full PQC Transition" (2035), and carried "TLS 1.3 Required"
// (2030-01-02, "TLS 1.3 with PQC required for all systems"), which is the
// federal TLS 1.3 date from OMB M-26-15 and is neither a CNSA 2.0 date nor a
// post-quantum requirement. That date is now in FederalMilestones.
var CNSA2Milestones = []CNSA2MilestoneDefinition{
	{
		Name:           "Web and cloud: support and prefer CNSA 2.0",
		Authority:      cnsa2Authority,
		Reference:      cnsa2AdvisoryReference,
		Category:       CNSA2CategoryWeb,
		DeadlineStated: "2025",
		Deadline:       endOfYear(2025),
		Description:    "Web browsers, web servers and cloud services support and prefer CNSA 2.0 algorithms",
		Requirements:   cnsa2AdoptionRequirements,
		Weight:         30,
		kind:           adoptionMilestone,
	},
	{
		Name:           "Network equipment: support and prefer CNSA 2.0",
		Authority:      cnsa2Authority,
		Reference:      cnsa2AdvisoryReference,
		Category:       CNSA2CategoryNetwork,
		DeadlineStated: "2026",
		Deadline:       endOfYear(2026),
		Description:    "Traditional networking equipment, such as VPNs and routers, supports and prefers CNSA 2.0 algorithms",
		Requirements:   cnsa2AdoptionRequirements,
		Weight:         30,
		kind:           adoptionMilestone,
	},
	{
		Name:           "New NSS Systems",
		Authority:      cnsa2Authority,
		Reference:      cnsa2FAQReference,
		DeadlineStated: "2027-01-01",
		Deadline:       time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		Description:    "New National Security System acquisitions must be CNSA 2.0 compliant",
		Requirements: []string{
			"ML-KEM-1024 for key establishment",
			"ML-DSA-87 for signatures",
			"AES-256 for symmetric encryption",
			"SHA-384 or SHA-512 for hashing",
		},
		Weight: 30,
		kind:   adoptionMilestone,
	},
	{
		Name:           "Network equipment: CNSA 2.0 only",
		Authority:      cnsa2Authority,
		Reference:      cnsa2AdvisoryReference,
		Category:       CNSA2CategoryNetwork,
		DeadlineStated: "2030",
		Deadline:       endOfYear(2030),
		Description:    "Traditional networking equipment, such as VPNs and routers, uses CNSA 2.0 algorithms exclusively",
		Requirements:   cnsa2ExclusiveRequirements,
		Weight:         15,
		kind:           exclusiveMilestone,
	},
	{
		Name:           "Web and cloud: CNSA 2.0 only",
		Authority:      cnsa2Authority,
		Reference:      cnsa2AdvisoryReference,
		Category:       CNSA2CategoryWeb,
		DeadlineStated: "2033",
		Deadline:       endOfYear(2033),
		Description:    "Web browsers, web servers and cloud services use CNSA 2.0 algorithms exclusively",
		Requirements:   cnsa2ExclusiveRequirements,
		Weight:         15,
		kind:           exclusiveMilestone,
	},
	{
		Name:           "All NSS: transition complete",
		Authority:      cnsa2Authority,
		Reference:      cnsa2AdvisoryReference,
		DeadlineStated: "2035",
		Deadline:       endOfYear(2035),
		Description:    "The transition to quantum-resistant algorithms is complete for all National Security Systems",
		Requirements:   cnsa2ExclusiveRequirements,
		Weight:         15,
		kind:           exclusiveMilestone,
	},
}

// FederalMilestones are dated requirements from federal civilian guidance that
// are not part of CNSA 2.0. They are reported beside the timeline and are not
// part of its score, its current phase or its next deadline.
var FederalMilestones = []CNSA2MilestoneDefinition{
	{
		Name:           "Federal agencies: support TLS 1.3",
		Authority:      "OMB M-26-15 (federal agencies; not part of CNSA 2.0)",
		Reference:      ombM2615Reference,
		DeadlineStated: "2030-01-02",
		Deadline:       time.Date(2030, 1, 2, 23, 59, 59, 0, time.UTC),
		Description: "Federal agencies support TLS 1.3 or a successor version as soon as " +
			"practicable, and not later than January 2, 2030. This does not apply to " +
			"national security systems",
		Requirements: []string{"TLS 1.3 or a successor version supported"},
		kind:         tls13SupportMilestone,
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
	return a.analyzeAt(result, time.Now())
}

func (a *CNSA2Analyzer) analyzeAt(result *types.ScanResult, now time.Time) *types.CNSA2Timeline {
	definitions := a.milestones()

	timeline := &types.CNSA2Timeline{
		AssessmentDate: now,
		Scope:          CNSA2TimelineScope,
		TargetCategory: a.targetCategory(),
		Milestones:     make([]types.CNSA2Milestone, 0, len(definitions)),
		Federal:        make([]types.CNSA2Milestone, 0, len(FederalMilestones)),
		Findings:       make([]types.CNSA2Finding, 0),
	}

	for _, m := range definitions {
		timeline.Milestones = append(timeline.Milestones, evaluateMilestone(result, m, now))
	}
	for _, m := range FederalMilestones {
		timeline.Federal = append(timeline.Federal, evaluateMilestone(result, m, now))
	}

	// Analyze algorithms
	timeline.Findings = append(timeline.Findings, a.analyzeKeyExchange(result)...)
	timeline.Findings = append(timeline.Findings, a.analyzeSignatures(result)...)
	timeline.Findings = append(timeline.Findings, a.analyzeSymmetric(result)...)

	// Calculate overall score and phase
	timeline.TimelineScore = a.calculateTimelineScore(definitions, timeline.Milestones)
	timeline.CurrentPhase = a.determineCurrentPhase(definitions, now)
	timeline.DaysToNextDeadline = a.daysToNextDeadline(definitions, now)
	timeline.NextAction = a.determineNextAction(timeline)

	return timeline
}

// milestones returns the NSA milestones for this analyzer's category. With no
// category stated, the dates for every category are listed.
func (a *CNSA2Analyzer) milestones() []CNSA2MilestoneDefinition {
	selected := make([]CNSA2MilestoneDefinition, 0, len(CNSA2Milestones))
	for _, m := range CNSA2Milestones {
		if m.Category == "" || a.Category == "" || m.Category == a.Category {
			selected = append(selected, m)
		}
	}
	return selected
}

func (a *CNSA2Analyzer) targetCategory() string {
	if a.Category == "" {
		return cnsa2CategoryUnknown
	}
	return a.Category
}

func evaluateMilestone(result *types.ScanResult, m CNSA2MilestoneDefinition, now time.Time) types.CNSA2Milestone {
	milestone := types.CNSA2Milestone{
		Name:           m.Name,
		Authority:      m.Authority,
		Reference:      m.Reference,
		DeadlineStated: m.DeadlineStated,
		Deadline:       m.Deadline,
		Description:    m.Description,
		Required:       m.Requirements,
		Current:        make([]string, 0),
		Gap:            make([]string, 0),
	}

	switch m.kind {
	case adoptionMilestone:
		evaluateAdoption(result, &milestone)
	case exclusiveMilestone:
		evaluateExclusive(result, &milestone, now)
	case tls13SupportMilestone:
		evaluateTLS13Support(result, &milestone)
	}

	return milestone
}

// isCNSA2KeyExchange reports whether a group carries CNSA 2.0 key establishment.
func isCNSA2KeyExchange(ke types.KeyExchange) bool {
	return CNSA2ApprovedKeyExchange[ke.Name] || CNSA2ApprovedKeyExchange[ke.PQCAlgorithm]
}

func isPostQuantumKeyExchange(ke types.KeyExchange) bool {
	return ke.Type == "hybrid" || ke.Type == "pqc"
}

// unprobedCNSA2Groups returns the CNSA 2.0 groups this build could not offer.
func unprobedCNSA2Groups(result *types.ScanResult) []string {
	var names []string
	for _, ke := range result.UnprobedKeyExchanges {
		if isCNSA2KeyExchange(ke) {
			names = append(names, ke.Name)
		}
	}
	return names
}

func unprobedGroupsGap(names []string) string {
	return fmt.Sprintf("%s was not probed because this build of the scanner cannot offer it, "+
		"so ML-KEM-1024 support was not measured. A build made with Go 1.26 or later probes it",
		strings.Join(names, ", "))
}

func belowLevelVGap(ke types.KeyExchange) string {
	parameterSet := ke.PQCAlgorithm
	if parameterSet == "" {
		parameterSet = "a parameter set other than ML-KEM-1024"
	}
	return fmt.Sprintf("%s uses %s, which CNSA 2.0 does not approve: the NSA requires "+
		"ML-KEM-1024 at every classification level", ke.Name, parameterSet)
}

// evaluateAdoption checks that the server can negotiate CNSA 2.0 algorithms.
func evaluateAdoption(result *types.ScanResult, m *types.CNSA2Milestone) {
	hasCNSA2KeyExchange := false
	for _, ke := range result.KeyExchanges {
		if isCNSA2KeyExchange(ke) {
			hasCNSA2KeyExchange = true
			m.Current = append(m.Current, "CNSA 2.0 key exchange: "+ke.Name)
		}
	}

	// A hybrid group with ML-KEM-768 met this milestone, although the NSA table
	// approves Level V parameters only. And on a build that cannot offer
	// SecP384r1MLKEM1024, its absence is missing evidence rather than a refusal.
	keyExchangeUnmeasured := false
	if !hasCNSA2KeyExchange {
		if unprobed := unprobedCNSA2Groups(result); len(unprobed) > 0 {
			keyExchangeUnmeasured = true
			m.Gap = append(m.Gap, unprobedGroupsGap(unprobed))
		} else {
			m.Gap = append(m.Gap, "no ML-KEM-1024 key exchange detected (CNSA 2.0 requires "+
				"ML-KEM-1024, for example the SecP384r1MLKEM1024 group)")
		}
		for _, ke := range result.KeyExchanges {
			if isPostQuantumKeyExchange(ke) {
				m.Gap = append(m.Gap, belowLevelVGap(ke))
			}
		}
	}

	// Check symmetric strength. An absent 256-bit suite previously recorded
	// no gap at all, so a server offering only 128-bit suites was reported
	// compliant against a milestone whose own requirement list names AES-256.
	// The gap is only recorded when suites were actually observed: an
	// unobserved cipher list is not a measured absence.
	hasAES256 := false
	for _, cs := range result.CipherSuites {
		if cs.Bits >= 256 {
			hasAES256 = true
			m.Current = append(m.Current, "AES-256 encryption detected")
			break
		}
	}
	missingAES256 := !hasAES256 && len(result.CipherSuites) > 0
	if missingAES256 {
		m.Gap = append(m.Gap,
			"no 256-bit symmetric cipher suite detected (CNSA 2.0 requires AES-256)")
	}

	switch {
	case hasCNSA2KeyExchange && len(m.Gap) == 0:
		m.Status = "compliant"
	case hasCNSA2KeyExchange:
		m.Status = "partial"
	case keyExchangeUnmeasured && !missingAES256:
		m.Status = "not-measured"
	default:
		m.Status = "non-compliant"
	}
}

// evaluateExclusive checks that the server accepts nothing but CNSA 2.0
// algorithms. Before the deadline an unmet milestone is not yet required, and
// its gaps are still listed so the work is visible.
func evaluateExclusive(result *types.ScanResult, m *types.CNSA2Milestone, now time.Time) {
	measuredFailure := false

	var legacy []string
	for _, p := range result.Protocols {
		if p.Supported && protocolVersionOrder[p.Version] < protocolVersionOrder["TLS 1.3"] {
			legacy = append(legacy, p.Version)
		}
	}
	if len(legacy) > 0 {
		measuredFailure = true
		m.Gap = append(m.Gap, fmt.Sprintf("still accepts %s, which cannot negotiate ML-KEM, "+
			"so those connections use classical key exchange", strings.Join(legacy, ", ")))
	}

	var otherGroups []string
	for _, ke := range result.KeyExchanges {
		if !isCNSA2KeyExchange(ke) {
			otherGroups = append(otherGroups, ke.Name)
		}
	}
	switch {
	case len(otherGroups) > 0:
		measuredFailure = true
		m.Gap = append(m.Gap, "still accepts key exchange other than ML-KEM-1024: "+
			listSome(otherGroups))
	case len(result.KeyExchanges) == 0:
		m.Gap = append(m.Gap, "no key exchange groups were observed, so exclusive use of "+
			"ML-KEM-1024 was not measured")
	default:
		m.Current = append(m.Current, "only ML-KEM-1024 key exchange accepted")
	}

	// TLS_AES_256_GCM_SHA384 is the one TLS 1.3 suite that is AES-256. A
	// 256-bit key length alone would also admit ChaCha20.
	var otherSuites []string
	for _, cs := range result.CipherSuites {
		if !strings.Contains(cs.Name, "AES_256") {
			otherSuites = append(otherSuites, cs.Name)
		}
	}
	switch {
	case len(otherSuites) > 0:
		measuredFailure = true
		m.Gap = append(m.Gap, "still accepts cipher suites other than AES-256: "+
			listSome(otherSuites))
	case len(result.CipherSuites) == 0:
		m.Gap = append(m.Gap, "no cipher suites were observed, so exclusive use of AES-256 "+
			"was not measured")
	default:
		m.Current = append(m.Current, "only AES-256 cipher suites accepted")
	}

	switch cert := result.Certificate; {
	case cert == nil:
		m.Gap = append(m.Gap, "no certificate was observed, so ML-DSA-87 use was not measured")
	case containsFold(cert.SignatureAlgorithm, "ML-DSA-87"):
		m.Current = append(m.Current, "certificate signed with ML-DSA-87")
	case signatureAlgorithmUnidentified(cert.SignatureAlgorithm):
		m.Gap = append(m.Gap, "the certificate signature algorithm could not be identified, "+
			"so ML-DSA-87 use was not measured")
	default:
		measuredFailure = true
		m.Gap = append(m.Gap, fmt.Sprintf("certificate is signed with %s, and CNSA 2.0 "+
			"requires ML-DSA-87", cert.SignatureAlgorithm))
	}

	switch {
	case len(m.Gap) == 0:
		m.Status = "compliant"
	case now.Before(m.Deadline):
		m.Status = "not-applicable"
	case measuredFailure:
		m.Status = "non-compliant"
	default:
		m.Status = "not-measured"
	}
}

// listSome joins up to three names and counts the rest. A server can accept a
// dozen suites, and the same gap is listed under each exclusive-use milestone.
func listSome(names []string) string {
	const shown = 3
	if len(names) <= shown {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:shown], ", "), len(names)-shown)
}

// signatureAlgorithmUnidentified reports a signature algorithm the certificate
// parser could not name. Go's x509 package prints an unknown algorithm as its
// numeric value.
func signatureAlgorithmUnidentified(s string) bool {
	if s == "" || strings.EqualFold(s, "unknown") {
		return true
	}
	return strings.Trim(s, "0123456789") == ""
}

// evaluateTLS13Support checks the federal TLS 1.3 date. M-26-15 requires
// support for TLS 1.3, so TLS 1.2 still being enabled is not a gap here.
func evaluateTLS13Support(result *types.ScanResult, m *types.CNSA2Milestone) {
	if len(result.Protocols) == 0 {
		m.Gap = append(m.Gap, "no protocol versions were observed, so TLS 1.3 support was not measured")
		m.Status = "not-measured"
		return
	}
	for _, p := range result.Protocols {
		if p.Version == "TLS 1.3" && p.Supported {
			m.Current = append(m.Current, "TLS 1.3 supported")
			m.Status = "compliant"
			return
		}
	}
	m.Gap = append(m.Gap, "TLS 1.3 not supported")
	m.Status = "non-compliant"
}

func (a *CNSA2Analyzer) analyzeKeyExchange(result *types.ScanResult) []types.CNSA2Finding {
	var findings []types.CNSA2Finding

	for _, ke := range result.KeyExchanges {
		finding := types.CNSA2Finding{
			Category:  "key-exchange",
			Algorithm: ke.Name,
		}

		if isCNSA2KeyExchange(ke) {
			finding.Status = "approved"
		} else if isPostQuantumKeyExchange(ke) {
			// Quantum-resistant, but not at the parameter set CNSA 2.0 names.
			// This was reported approved.
			finding.Status = "not-approved"
			finding.Replacement = "SecP384r1MLKEM1024 (ML-KEM-1024)"
			finding.References = []string{cnsa2FAQReference}
		} else if deadline, ok := CNSA2Transitional[ke.Name]; ok {
			finding.Status = "transitional"
			finding.Deadline = deadline
			finding.Replacement = "SecP384r1MLKEM1024 (ML-KEM-1024)"
		} else if deadline, ok := CNSA2Deprecated[ke.Name]; ok {
			finding.Status = "deprecated"
			finding.Deadline = deadline
			finding.Replacement = "SecP384r1MLKEM1024 (ML-KEM-1024)"
		} else {
			// Classical algorithm
			finding.Status = "deprecated"
			finding.Deadline = "2030"
			finding.Replacement = "SecP384r1MLKEM1024 (ML-KEM-1024)"
		}

		findings = append(findings, finding)
	}

	// If no PQC key exchange detected
	if len(result.KeyExchanges) > 0 {
		hasPQC := false
		for _, ke := range result.KeyExchanges {
			if isPostQuantumKeyExchange(ke) {
				hasPQC = true
				break
			}
		}
		if !hasPQC {
			findings = append(findings, types.CNSA2Finding{
				Category:    "key-exchange",
				Algorithm:   "classical-only",
				Status:      "prohibited",
				Replacement: "Enable ML-KEM-1024 key exchange, for example SecP384r1MLKEM1024",
				Deadline:    "2027-01-01 for new NSS acquisitions; see the milestones for this endpoint",
				References:  []string{cnsa2AdvisoryReference, cnsa2FAQReference},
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

	finding := types.CNSA2Finding{
		Category:  "signature",
		Algorithm: result.Certificate.SignatureAlgorithm,
	}

	sigAlgo := result.Certificate.SignatureAlgorithm

	if CNSA2ApprovedSignatures[sigAlgo] || containsFold(sigAlgo, "ML-DSA-87") {
		finding.Status = "approved"
	} else if containsFold(sigAlgo, "ML-DSA") || containsFold(sigAlgo, "SLH-DSA") ||
		containsFold(sigAlgo, "SPHINCS") {
		// Post-quantum, but ML-DSA-44 and ML-DSA-65 are not Level V and SLH-DSA
		// is not part of CNSA. These were reported approved.
		finding.Status = "not-approved"
		finding.Replacement = "ML-DSA-87"
		finding.References = []string{cnsa2FAQReference}
	} else if containsSubstring(sigAlgo, "SHA384", "SHA512") {
		finding.Status = "transitional"
		finding.Deadline = "2033"
		finding.Replacement = "ML-DSA-87"
	} else if containsSubstring(sigAlgo, "SHA256") {
		finding.Status = "transitional"
		finding.Deadline = "2030"
		finding.Replacement = "ML-DSA-87"
	} else {
		finding.Status = "deprecated"
		finding.Deadline = "Immediately"
		finding.Replacement = "Reissue with SHA-384+ (transitional) or ML-DSA-87 (target)"
	}

	findings = append(findings, finding)

	// Check key algorithm
	keyFinding := types.CNSA2Finding{
		Category:  "signature-key",
		Algorithm: result.Certificate.PublicKeyAlgorithm,
	}

	switch result.Certificate.PublicKeyAlgorithm {
	case "RSA":
		if result.Certificate.PublicKeyBits >= 3072 {
			keyFinding.Status = "transitional"
			keyFinding.Deadline = "2030"
		} else {
			keyFinding.Status = "deprecated"
			keyFinding.Deadline = "Immediately"
		}
		keyFinding.Replacement = "ML-DSA-87 certificates (when available)"
	case "ECDSA":
		if result.Certificate.PublicKeyBits >= 384 {
			keyFinding.Status = "transitional"
			keyFinding.Deadline = "2030"
		} else {
			keyFinding.Status = "deprecated"
			keyFinding.Deadline = "2027"
		}
		keyFinding.Replacement = "ML-DSA-87 certificates (when available)"
	case "ML-DSA", "CRYSTALS-Dilithium":
		// The key algorithm alone does not name the parameter set, so it is
		// read from the signature.
		switch {
		case containsFold(sigAlgo, "ML-DSA-87"):
			keyFinding.Status = "approved"
		case containsFold(sigAlgo, "ML-DSA"):
			keyFinding.Status = "not-approved"
			keyFinding.Replacement = "ML-DSA-87"
		default:
			keyFinding.Status = "unknown"
		}
	case "SLH-DSA", "SPHINCS+":
		keyFinding.Status = "not-approved"
		keyFinding.Replacement = "ML-DSA-87"
	default:
		keyFinding.Status = "unknown"
	}

	findings = append(findings, keyFinding)

	return findings
}

func (a *CNSA2Analyzer) analyzeSymmetric(result *types.ScanResult) []types.CNSA2Finding {
	var findings []types.CNSA2Finding

	for _, cs := range result.CipherSuites {
		finding := types.CNSA2Finding{
			Category:  "symmetric",
			Algorithm: cs.Encryption,
		}

		if cs.Bits >= 256 {
			finding.Status = "approved"
		} else if cs.Bits >= 128 {
			finding.Status = "transitional"
			finding.Deadline = "2030"
			finding.Replacement = "AES-256"
		} else {
			finding.Status = "deprecated"
			finding.Deadline = "Immediately"
			finding.Replacement = "AES-256-GCM"
		}

		findings = append(findings, finding)
	}

	return findings
}

// calculateTimelineScore weights each milestone status.
//
// A milestone that was not measured keeps its weight and earns no credit.
// Leaving it out of the total instead raised the score: a Go 1.25 build, which
// cannot probe ML-KEM-1024, scored 100/100 from the future milestones alone. Not
// measuring something must never read as an improvement.
func (a *CNSA2Analyzer) calculateTimelineScore(definitions []CNSA2MilestoneDefinition,
	milestones []types.CNSA2Milestone) int {

	statusScores := map[string]int{
		"compliant":      100,
		"partial":        60,
		"non-compliant":  0,
		"not-measured":   0,
		"not-applicable": 100, // Future requirements don't penalize
	}

	totalWeight := 0
	score := 0
	for i, m := range milestones {
		weight := definitions[i].Weight
		totalWeight += weight
		score += weight * statusScores[m.Status] / 100
	}

	if totalWeight == 0 {
		return 0
	}

	return (score * 100) / totalWeight
}

func (a *CNSA2Analyzer) determineCurrentPhase(definitions []CNSA2MilestoneDefinition, now time.Time) string {
	for _, m := range definitions {
		if now.Before(m.Deadline) {
			return m.Name
		}
	}
	if len(definitions) == 0 {
		return ""
	}
	return definitions[len(definitions)-1].Name
}

func (a *CNSA2Analyzer) daysToNextDeadline(definitions []CNSA2MilestoneDefinition, now time.Time) int {
	for _, m := range definitions {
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

	// A quantum-resistant group below Level V is added to, not replaced: the
	// "support and prefer" dates ask for ML-KEM-1024 to be offered, and
	// removing X25519MLKEM768 would take post-quantum protection away from
	// clients that offer only that group.
	for _, f := range timeline.Findings {
		if f.Status != "not-approved" {
			continue
		}
		if f.Category == "key-exchange" {
			return "Offer " + f.Replacement + " as well; " + f.Algorithm +
				" is not a CNSA 2.0 parameter set"
		}
		return "Reissue the certificate with " + f.Replacement + "; " + f.Algorithm +
			" is not a CNSA 2.0 parameter set"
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
