package types

import "time"

// ComplianceFramework represents a security compliance standard.
type ComplianceFramework string

const (
	FrameworkCNSA2   ComplianceFramework = "CNSA 2.0"
	FrameworkNIST    ComplianceFramework = "NIST 800-53"
	FrameworkCMMC    ComplianceFramework = "CMMC"
	FrameworkPCIDSS  ComplianceFramework = "PCI-DSS"
	FrameworkFedRAMP ComplianceFramework = "FedRAMP"
	FrameworkHIPAA   ComplianceFramework = "HIPAA"
	FrameworkSOC2    ComplianceFramework = "SOC 2"
)

// CNSA2Timeline represents NSA's Commercial National Security Algorithm Suite 2.0 milestones.
type CNSA2Timeline struct {
	// Current assessment date
	AssessmentDate time.Time `json:"assessmentDate"`

	// Scope states what question the milestone statuses answer. Without it, this
	// section and a policy evaluation of the same standard can print opposite
	// verdicts for the same deadline with nothing to tell a reader that they
	// measure different things.
	Scope string `json:"scope"`

	// TargetCategory is the NSA product category the milestones were chosen
	// for: "web" (web browsers, servers and cloud services), "network"
	// (traditional networking equipment such as VPNs and routers), or "unknown"
	// when it was not stated, in which case the dates for both are listed.
	TargetCategory string `json:"targetCategory"`

	// Milestone compliance status
	Milestones []CNSA2Milestone `json:"milestones"`

	// Federal lists dated requirements from federal civilian guidance that are
	// not part of CNSA 2.0, such as the TLS 1.3 date in OMB M-26-15. They are
	// kept out of Milestones and out of the timeline score so that a federal
	// date is never read as an NSA one.
	Federal []CNSA2Milestone `json:"federal"`

	// Overall timeline score (0-100)
	TimelineScore int `json:"timelineScore"`

	// Current phase
	CurrentPhase string `json:"currentPhase"`

	// Days until next deadline
	DaysToNextDeadline int `json:"daysToNextDeadline"`

	// Next required action
	NextAction string `json:"nextAction"`

	// Detailed findings
	Findings []CNSA2Finding `json:"findings"`
}

// CNSA2Milestone represents one dated requirement and the document it comes from.
type CNSA2Milestone struct {
	Name string `json:"name"`

	// Authority names who set the requirement, for example "NSA CNSA 2.0".
	Authority string `json:"authority"`

	// Reference is the URL of the document that states the date.
	Reference string `json:"reference"`

	// DeadlineStated is the date as the source states it. The NSA table gives
	// most dates as a year only ("by 2033"), and printing Deadline for those
	// would show a day the source never named.
	DeadlineStated string `json:"deadlineStated"`

	// Deadline is the instant the status is computed against. A year-only date
	// is held as the last second of that year.
	Deadline time.Time `json:"deadline"`

	Description string   `json:"description"`
	Status      string   `json:"status"` // compliant, partial, non-compliant, not-applicable, not-measured
	Required    []string `json:"required"`
	Current     []string `json:"current"`
	Gap         []string `json:"gap,omitempty"`
}

// CNSA2Finding represents a specific CNSA 2.0 compliance finding.
type CNSA2Finding struct {
	Category    string   `json:"category"` // key-exchange, signature, symmetric, hash
	Algorithm   string   `json:"algorithm"`
	Status      string   `json:"status"` // approved, transitional, deprecated, prohibited
	Replacement string   `json:"replacement,omitempty"`
	Deadline    string   `json:"deadline,omitempty"`
	References  []string `json:"references,omitempty"`
}

// ComplianceResult represents compliance against a specific framework.
type ComplianceResult struct {
	Framework    ComplianceFramework `json:"framework"`
	Version      string              `json:"version"`
	AssessedAt   time.Time           `json:"assessedAt"`
	OverallScore int                 `json:"overallScore"`
	Status       string              `json:"status"` // compliant, non-compliant, partial
	Controls     []ControlMapping    `json:"controls"`
	Findings     []ComplianceFinding `json:"findings"`
}

// ControlMapping maps a finding to specific compliance controls.
type ControlMapping struct {
	ControlID   string `json:"controlId"`
	ControlName string `json:"controlName"`
	Status      string `json:"status"`
	Evidence    string `json:"evidence"`
}

// ComplianceFinding represents a specific compliance issue.
type ComplianceFinding struct {
	ID          string   `json:"id"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	Controls    []string `json:"controls"` // Affected control IDs
	References  []string `json:"references,omitempty"`
}

// NIST80053Controls maps common TLS issues to NIST 800-53 controls.
var NIST80053Controls = map[string]ControlMapping{
	"TLS_VERSION": {
		ControlID:   "SC-8",
		ControlName: "Transmission Confidentiality and Integrity",
	},
	"CIPHER_STRENGTH": {
		ControlID:   "SC-13",
		ControlName: "Cryptographic Protection",
	},
	"CERTIFICATE": {
		ControlID:   "IA-5",
		ControlName: "Authenticator Management",
	},
	"KEY_MANAGEMENT": {
		ControlID:   "SC-12",
		ControlName: "Cryptographic Key Establishment and Management",
	},
	"PQC_READINESS": {
		ControlID:   "SC-13(4)",
		ControlName: "Cryptographic Protection | Quantum Resistance",
	},
}

// CMMCControls maps TLS issues to CMMC controls.
var CMMCControls = map[string]ControlMapping{
	"TLS_VERSION": {
		ControlID:   "SC.L2-3.13.8",
		ControlName: "Cryptographic Protection",
	},
	"CIPHER_STRENGTH": {
		ControlID:   "SC.L2-3.13.11",
		ControlName: "FIPS Validated Cryptography",
	},
}

// PCIDSSControls maps TLS issues to PCI-DSS requirements.
var PCIDSSControls = map[string]ControlMapping{
	"TLS_VERSION": {
		ControlID:   "4.1",
		ControlName: "Strong Cryptography for Transmission",
	},
	"WEAK_CIPHER": {
		ControlID:   "2.2.5",
		ControlName: "Remove Insecure Services and Protocols",
	},
}
