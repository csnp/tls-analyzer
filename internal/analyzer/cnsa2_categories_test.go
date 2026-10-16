package analyzer

import (
	"strings"
	"testing"
	"time"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// These tests pin the CNSA 2.0 timeline to the NSA's own table. The timeline
// previously flattened that table into "Legacy System Update 2033" and "Full PQC
// Transition 2035", and listed the federal TLS 1.3 date as a CNSA 2.0 milestone
// that required post-quantum key exchange, which neither source says.

const (
	cnsa2AdvisoryURL = "https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF"
	cnsa2FAQURL      = "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF"
	ombM2615URL      = "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf"
)

// assessedOn is a fixed assessment date, so a deadline passing does not change
// what these tests observe.
var assessedOn = time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)

// levelVOnlyServer accepts nothing but CNSA 2.0 algorithms at the parameter
// sets the NSA table names.
func levelVOnlyServer() *types.ScanResult {
	return &types.ScanResult{
		Target: "levelv.example",
		Protocols: []types.Protocol{
			{Version: "TLS 1.3", Supported: true},
			{Version: "TLS 1.2", Supported: false},
		},
		KeyExchanges: []types.KeyExchange{
			{Name: "SecP384r1MLKEM1024", Type: "hybrid", PQCAlgorithm: "ML-KEM-1024",
				HybridClassical: "P-384", QuantumSafe: true, Negotiated: true},
		},
		CipherSuites: []types.CipherSuite{
			{Name: "TLS_AES_256_GCM_SHA384", Bits: 256, ForwardSecrecy: true, Encryption: "AES-GCM"},
		},
		Certificate: &types.Certificate{
			PublicKeyAlgorithm: "ML-DSA",
			SignatureAlgorithm: "ML-DSA-87",
			QuantumSafe:        true,
			DaysUntilExpiry:    365,
		},
	}
}

// mlkem768Server is quantum-resistant, but only at ML-KEM-768, which the NSA
// table does not approve for any classification level.
func mlkem768Server() *types.ScanResult {
	return &types.ScanResult{
		Target: "mlkem768.example",
		Protocols: []types.Protocol{
			{Version: "TLS 1.3", Supported: true},
			{Version: "TLS 1.2", Supported: true},
		},
		KeyExchanges: []types.KeyExchange{
			{Name: "X25519MLKEM768", Type: "hybrid", PQCAlgorithm: "ML-KEM-768",
				HybridClassical: "X25519", QuantumSafe: true, Negotiated: true},
			{Name: "X25519", Type: "classical"},
		},
		CipherSuites: []types.CipherSuite{
			{Name: "TLS_AES_256_GCM_SHA384", Bits: 256, ForwardSecrecy: true, Encryption: "AES-GCM"},
			{Name: "TLS_AES_128_GCM_SHA256", Bits: 128, ForwardSecrecy: true, Encryption: "AES-GCM"},
		},
		Certificate: &types.Certificate{
			PublicKeyAlgorithm: "ECDSA",
			PublicKeyBits:      384,
			SignatureAlgorithm: "ECDSA-SHA384",
			DaysUntilExpiry:    365,
		},
	}
}

func analyzeAs(category string, result *types.ScanResult, now time.Time) *types.CNSA2Timeline {
	return (&CNSA2Analyzer{Category: category}).analyzeAt(result, now)
}

func gapsContain(m types.CNSA2Milestone, substr string) bool {
	for _, gap := range m.Gap {
		if strings.Contains(gap, substr) {
			return true
		}
	}
	return false
}

// TestCNSA2MilestonesFollowTheNSACategoryOfTheTarget pins the per-category dates.
//
// The NSA table gives web browsers, servers and cloud services "support and
// prefer by 2025, exclusively use by 2033", and traditional networking equipment
// such as VPNs and routers "support and prefer by 2026, exclusively use by 2030".
// When the category of the target is not stated, both are shown.
func TestCNSA2MilestonesFollowTheNSACategoryOfTheTarget(t *testing.T) {
	type want struct{ name, stated, reference string }
	webSupport := want{"Web and cloud: support and prefer CNSA 2.0", "2025", cnsa2AdvisoryURL}
	netSupport := want{"Network equipment: support and prefer CNSA 2.0", "2026", cnsa2AdvisoryURL}
	newNSS := want{"New NSS Systems", "2027-01-01", cnsa2FAQURL}
	netOnly := want{"Network equipment: CNSA 2.0 only", "2030", cnsa2AdvisoryURL}
	webOnly := want{"Web and cloud: CNSA 2.0 only", "2033", cnsa2AdvisoryURL}
	allNSS := want{"All NSS: transition complete", "2035", cnsa2AdvisoryURL}

	for _, tt := range []struct {
		category     string
		wantCategory string
		want         []want
	}{
		{CNSA2CategoryWeb, "web", []want{webSupport, newNSS, webOnly, allNSS}},
		{CNSA2CategoryNetwork, "network", []want{netSupport, newNSS, netOnly, allNSS}},
		{"", "unknown", []want{webSupport, netSupport, newNSS, netOnly, webOnly, allNSS}},
	} {
		t.Run(tt.wantCategory, func(t *testing.T) {
			timeline := analyzeAs(tt.category, levelVOnlyServer(), assessedOn)

			if timeline.TargetCategory != tt.wantCategory {
				t.Errorf("TargetCategory = %q, want %q", timeline.TargetCategory, tt.wantCategory)
			}

			if len(timeline.Milestones) != len(tt.want) {
				t.Fatalf("got %d milestones, want %d: %+v", len(timeline.Milestones), len(tt.want), timeline.Milestones)
			}
			for i, w := range tt.want {
				m := timeline.Milestones[i]
				if m.Name != w.name {
					t.Errorf("milestone %d is %q, want %q", i, m.Name, w.name)
				}
				if m.DeadlineStated != w.stated {
					t.Errorf("%s: deadline stated as %q, want %q", w.name, m.DeadlineStated, w.stated)
				}
				if m.Reference != w.reference {
					t.Errorf("%s: reference %q, want %q", w.name, m.Reference, w.reference)
				}
				if m.Authority != "NSA CNSA 2.0" {
					t.Errorf("%s: authority %q, want NSA CNSA 2.0", w.name, m.Authority)
				}

				// A year-only date is held as the end of that year, so a
				// requirement "by 2025" is not reported missed on 2025-01-01.
				if len(w.stated) == 4 {
					if got := m.Deadline.Format("2006-01-02"); got != w.stated+"-12-31" {
						t.Errorf("%s: deadline instant is %s, want the end of %s", w.name, got, w.stated)
					}
				} else if got := m.Deadline.Format("2006-01-02"); got != w.stated {
					t.Errorf("%s: deadline instant is %s, want %s", w.name, got, w.stated)
				}
			}
		})
	}
}

// TestTheFederalTLS13DateIsASeparateFederalItem guards the conflation of the
// federal TLS 1.3 date with CNSA 2.0.
//
// "TLS 1.3 Required 2030-01-02, TLS 1.3 with PQC required for all systems" was
// listed as a CNSA 2.0 milestone. The date is OMB M-26-15 section 4, which
// requires agencies to support TLS 1.3 by January 2, 2030, says nothing about
// disabling TLS 1.2 and does not apply to national security systems.
func TestTheFederalTLS13DateIsASeparateFederalItem(t *testing.T) {
	timeline := analyzeAs("", mlkem768Server(), assessedOn)

	for _, m := range timeline.Milestones {
		if strings.Contains(m.Name, "TLS 1.3") {
			t.Errorf("the CNSA 2.0 milestones still carry %q, a federal TLS date", m.Name)
		}
		if m.Deadline.Format("2006-01-02") == "2030-01-02" {
			t.Errorf("the CNSA 2.0 milestone %q carries the federal date 2030-01-02", m.Name)
		}
	}

	if len(timeline.Federal) != 1 {
		t.Fatalf("got %d federal items, want exactly the TLS 1.3 support date", len(timeline.Federal))
	}
	federal := timeline.Federal[0]

	if federal.Name != "Federal agencies: support TLS 1.3" {
		t.Errorf("federal item named %q", federal.Name)
	}
	if federal.DeadlineStated != "2030-01-02" || federal.Deadline.Format("2006-01-02") != "2030-01-02" {
		t.Errorf("federal deadline is %q (%s), want 2030-01-02",
			federal.DeadlineStated, federal.Deadline.Format("2006-01-02"))
	}
	if !strings.Contains(federal.Authority, "OMB M-26-15") || !strings.Contains(federal.Authority, "not part of CNSA 2.0") {
		t.Errorf("federal authority %q does not name M-26-15 and say it is separate from CNSA 2.0", federal.Authority)
	}
	if federal.Reference != ombM2615URL {
		t.Errorf("federal reference %q, want %q", federal.Reference, ombM2615URL)
	}
	for _, text := range append([]string{federal.Description}, federal.Required...) {
		lower := strings.ToLower(text)
		for _, claim := range []string{"pqc", "post-quantum", "hybrid", "ml-kem"} {
			if strings.Contains(lower, claim) {
				t.Errorf("the federal item says %q, but M-26-15 requires TLS 1.3 support only", text)
			}
		}
	}

	// Support, not exclusivity: TLS 1.2 still enabled is not a gap.
	if federal.Status != "compliant" || len(federal.Gap) != 0 {
		t.Errorf("a server supporting TLS 1.3 and TLS 1.2 is %q with gaps %v; M-26-15 asks only for TLS 1.3 support",
			federal.Status, federal.Gap)
	}

	tls12Only := mlkem768Server()
	tls12Only.Protocols = []types.Protocol{
		{Version: "TLS 1.3", Supported: false},
		{Version: "TLS 1.2", Supported: true},
	}
	missing := analyzeAs("", tls12Only, assessedOn)
	if got := missing.Federal[0]; got.Status != "non-compliant" || !gapsContain(got, "TLS 1.3") {
		t.Errorf("a server without TLS 1.3 is %q with gaps %v", got.Status, got.Gap)
	}

	// The federal item is not a CNSA 2.0 requirement, so it must not move the
	// CNSA 2.0 timeline score.
	if missing.TimelineScore != timeline.TimelineScore {
		t.Errorf("removing TLS 1.3 moved the CNSA 2.0 timeline score from %d to %d, so the federal item is still scored as CNSA 2.0",
			timeline.TimelineScore, missing.TimelineScore)
	}
}

// TestCNSA2KeyExchangeMilestonesRequireMLKEM1024 guards a milestone being met by
// a parameter set the NSA does not approve. The table says "Use Level V
// parameters for all classification levels", which is ML-KEM-1024.
func TestCNSA2KeyExchangeMilestonesRequireMLKEM1024(t *testing.T) {
	timeline := analyzeAs("", mlkem768Server(), assessedOn)

	for _, name := range []string{"New NSS Systems", "Web and cloud: support and prefer CNSA 2.0",
		"Network equipment: support and prefer CNSA 2.0"} {
		m := findMilestone(t, timeline, name)
		if m.Status != "non-compliant" {
			t.Errorf("%s: an ML-KEM-768 server is %q, want non-compliant", name, m.Status)
		}
		if !gapsContain(m, "ML-KEM-1024") {
			t.Errorf("%s: no gap names ML-KEM-1024: %v", name, m.Gap)
		}
		if !gapsContain(m, "X25519MLKEM768") {
			t.Errorf("%s: no gap explains why X25519MLKEM768 does not count: %v", name, m.Gap)
		}
	}

	// Acceptance control: the check has to be reachable.
	met := analyzeAs("", levelVOnlyServer(), assessedOn)
	for _, name := range []string{"New NSS Systems", "Web and cloud: support and prefer CNSA 2.0",
		"Network equipment: support and prefer CNSA 2.0"} {
		if m := findMilestone(t, met, name); m.Status != "compliant" {
			t.Errorf("%s: an ML-KEM-1024 server is %q with gaps %v", name, m.Status, m.Gap)
		}
	}
}

// TestAnUnprobedMLKEM1024GroupIsNotAMeasuredAbsence keeps the Level V check from
// failing every server on a build that cannot offer SecP384r1MLKEM1024. Builds
// made with Go 1.25 skip that group, so its absence is missing evidence.
func TestAnUnprobedMLKEM1024GroupIsNotAMeasuredAbsence(t *testing.T) {
	result := mlkem768Server()
	result.UnprobedKeyExchanges = []types.KeyExchange{
		{Name: "SecP384r1MLKEM1024", Type: "hybrid", PQCAlgorithm: "ML-KEM-1024", HybridClassical: "P-384"},
	}

	m := findMilestone(t, analyzeAs("", result, assessedOn), "New NSS Systems")
	if m.Status != "not-measured" {
		t.Errorf("an unprobed ML-KEM-1024 group gave %q, want not-measured", m.Status)
	}
	if !gapsContain(m, "not probed") {
		t.Errorf("no gap says the group was not probed: %v", m.Gap)
	}
	if gapsContain(m, "no ML-KEM-1024 key exchange detected") {
		t.Errorf("the gap reports an unprobed group as a measured absence: %v", m.Gap)
	}

	// Control: the same server with the group probed and refused is a measured
	// failure.
	if probed := findMilestone(t, analyzeAs("", mlkem768Server(), assessedOn), "New NSS Systems"); probed.Status != "non-compliant" {
		t.Errorf("with the group probed the milestone is %q, want non-compliant", probed.Status)
	}

	// Not measuring must never read as an improvement. Leaving the unmeasured
	// milestones out of the total scored a Go 1.25 build 100/100 against a host
	// that offers ML-KEM-768 only.
	for _, category := range []string{"", CNSA2CategoryWeb, CNSA2CategoryNetwork} {
		unprobed := analyzeAs(category, result, assessedOn)
		probed := analyzeAs(category, mlkem768Server(), assessedOn)
		if unprobed.TimelineScore > probed.TimelineScore {
			t.Errorf("category %q: not probing ML-KEM-1024 scored %d, above the %d of the same server measured without it",
				category, unprobed.TimelineScore, probed.TimelineScore)
		}

		withTimeline := mlkem768Server()
		withTimeline.UnprobedKeyExchanges = result.UnprobedKeyExchanges
		withTimeline.CNSA2Timeline = unprobed
		section := sectionBody(t, renderTextReport(t, withTimeline), "CNSA 2.0 COMPLIANCE TIMELINE")
		if !strings.Contains(section, "not comparable") {
			t.Errorf("category %q: the timeline score is printed without saying milestones were not measured", category)
		}
	}
}

// TestCNSA2OnlyMilestonesBecomeBindingAtTheirDeadline pins the exclusive-use
// dates: before the date an unmet requirement is "not yet required" with its gaps
// listed, after it the same server is non-compliant.
func TestCNSA2OnlyMilestonesBecomeBindingAtTheirDeadline(t *testing.T) {
	before := findMilestone(t, analyzeAs(CNSA2CategoryWeb, mlkem768Server(), assessedOn),
		"Web and cloud: CNSA 2.0 only")
	if before.Status != "not-applicable" {
		t.Errorf("before 2033 an unmet exclusive-use milestone is %q, want not-applicable", before.Status)
	}
	for _, want := range []string{"TLS 1.2", "X25519", "TLS_AES_128_GCM_SHA256", "ML-DSA-87"} {
		if !gapsContain(before, want) {
			t.Errorf("the exclusive-use gaps do not mention %q: %v", want, before.Gap)
		}
	}

	after := findMilestone(t, analyzeAs(CNSA2CategoryWeb, mlkem768Server(),
		time.Date(2034, 1, 1, 0, 0, 0, 0, time.UTC)), "Web and cloud: CNSA 2.0 only")
	if after.Status != "non-compliant" {
		t.Errorf("after 2033 the same server is %q, want non-compliant", after.Status)
	}

	network := findMilestone(t, analyzeAs(CNSA2CategoryNetwork, mlkem768Server(),
		time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)), "Network equipment: CNSA 2.0 only")
	if network.Status != "non-compliant" {
		t.Errorf("after 2030 the network exclusive-use milestone is %q, want non-compliant", network.Status)
	}

	clean := analyzeAs("", levelVOnlyServer(), time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, name := range []string{"Web and cloud: CNSA 2.0 only", "Network equipment: CNSA 2.0 only",
		"All NSS: transition complete"} {
		if m := findMilestone(t, clean, name); m.Status != "compliant" || len(m.Gap) != 0 {
			t.Errorf("%s: a server offering only CNSA 2.0 algorithms is %q with gaps %v", name, m.Status, m.Gap)
		}
	}
}

// TestCNSA2ApprovesOnlyLevelVParameters guards the algorithm findings. ML-KEM-768,
// ML-DSA-65 and SLH-DSA were listed as CNSA 2.0 approved; the NSA FAQ names
// ML-KEM-1024 and ML-DSA-87 and says SLH-DSA is not part of CNSA.
func TestCNSA2ApprovesOnlyLevelVParameters(t *testing.T) {
	for _, name := range []string{"ML-KEM-768", "X25519MLKEM768", "SecP256r1MLKEM768"} {
		if CNSA2ApprovedKeyExchange[name] {
			t.Errorf("%s is listed as a CNSA 2.0 approved key exchange", name)
		}
	}
	for _, name := range []string{"ML-KEM-1024", "SecP384r1MLKEM1024"} {
		if !CNSA2ApprovedKeyExchange[name] {
			t.Errorf("%s is missing from the CNSA 2.0 approved key exchanges", name)
		}
	}
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "SLH-DSA-SHA2-256s", "SLH-DSA-SHAKE-256f"} {
		if CNSA2ApprovedSignatures[name] {
			t.Errorf("%s is listed as a CNSA 2.0 approved signature", name)
		}
	}
	if !CNSA2ApprovedSignatures["ML-DSA-87"] {
		t.Error("ML-DSA-87 is missing from the CNSA 2.0 approved signatures")
	}

	timeline := analyzeAs("", mlkem768Server(), assessedOn)
	for _, f := range timeline.Findings {
		if f.Algorithm == "X25519MLKEM768" {
			if f.Status == "approved" {
				t.Error("X25519MLKEM768 is reported as CNSA 2.0 approved")
			}
			if !strings.Contains(f.Replacement, "SecP384r1MLKEM1024") {
				t.Errorf("X25519MLKEM768 replacement %q does not name a Level V group", f.Replacement)
			}
		}
		for _, wrong := range []string{"MLKEM768", "ML-KEM-768", "ML-DSA-65"} {
			if strings.Contains(f.Replacement, wrong) {
				t.Errorf("finding for %s recommends %q as a CNSA 2.0 replacement", f.Algorithm, f.Replacement)
			}
		}
	}

	for _, cert := range []*types.Certificate{
		{PublicKeyAlgorithm: "ML-DSA", SignatureAlgorithm: "ML-DSA-65", QuantumSafe: true},
		{PublicKeyAlgorithm: "SLH-DSA", SignatureAlgorithm: "SLH-DSA-SHA2-256s", QuantumSafe: true},
	} {
		result := levelVOnlyServer()
		result.Certificate = cert
		for _, f := range analyzeAs("", result, assessedOn).Findings {
			if (f.Category == "signature" || f.Category == "signature-key") && f.Status == "approved" {
				t.Errorf("%s %s is reported as CNSA 2.0 approved", f.Category, f.Algorithm)
			}
		}
	}

	// Acceptance control.
	approved := 0
	for _, f := range analyzeAs("", levelVOnlyServer(), assessedOn).Findings {
		if f.Status == "approved" {
			approved++
		}
	}
	if approved == 0 {
		t.Error("a Level V server has no approved findings at all, so the classification can no longer approve anything")
	}
}

// TestAnMLKEM768GroupIsAddedToNotReplaced guards advice that would remove
// working protection. The "support and prefer" dates ask for ML-KEM-1024 to be
// offered; telling an operator to replace X25519MLKEM768 would take
// post-quantum key exchange away from clients that offer only that group.
func TestAnMLKEM768GroupIsAddedToNotReplaced(t *testing.T) {
	result := mlkem768Server()
	result.KeyExchanges = result.KeyExchanges[:1] // X25519MLKEM768 only
	result.UnprobedKeyExchanges = []types.KeyExchange{
		{Name: "SecP384r1MLKEM1024", Type: "hybrid", PQCAlgorithm: "ML-KEM-1024", HybridClassical: "P-384"},
	}
	result.CNSA2Timeline = analyzeAs("", result, assessedOn)

	next := result.CNSA2Timeline.NextAction
	if strings.HasPrefix(next, "Replace X25519MLKEM768") || !strings.Contains(next, "SecP384r1MLKEM1024") {
		t.Errorf("next action is %q, want advice to offer SecP384r1MLKEM1024 alongside X25519MLKEM768", next)
	}

	section := sectionBody(t, renderTextReport(t, result), "CNSA 2.0 COMPLIANCE TIMELINE")
	if strings.Contains(section, "Replace with: SecP384r1MLKEM1024") {
		t.Error("the X25519MLKEM768 finding tells the reader to replace it")
	}
}

func TestParseCNSA2Category(t *testing.T) {
	for _, ok := range []string{"", "web", "network"} {
		if got, err := ParseCNSA2Category(ok); err != nil || got != ok {
			t.Errorf("ParseCNSA2Category(%q) = %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{"vpn", "Web", "both", "cloud"} {
		_, err := ParseCNSA2Category(bad)
		if err == nil {
			t.Errorf("ParseCNSA2Category(%q) was accepted", bad)
			continue
		}
		if !strings.Contains(err.Error(), "web") || !strings.Contains(err.Error(), "network") {
			t.Errorf("the refusal of %q does not name the accepted values: %v", bad, err)
		}
	}
}

// TestTheTimelineReportShowsTheCategoryAndTheFederalItemSeparately checks what a
// reader sees: which category the dates are for, year-only NSA dates printed as
// years, and the federal date under its own heading.
func TestTheTimelineReportShowsTheCategoryAndTheFederalItemSeparately(t *testing.T) {
	result := mlkem768Server()
	result.CNSA2Timeline = analyzeAs("", result, assessedOn)

	section := sectionBody(t, renderTextReport(t, result), "CNSA 2.0 COMPLIANCE TIMELINE")

	for _, want := range []string{
		"--cnsa2-category",
		"Web and cloud: support and prefer CNSA 2.0 (2025)",
		"Network equipment: support and prefer CNSA 2.0 (2026)",
		"New NSS Systems (2027-01-01)",
		"Federal agencies: support TLS 1.3 (2030-01-02)",
		"OMB M-26-15",
		"not part of CNSA 2.0",
		ombM2615URL,
		cnsa2AdvisoryURL,
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the timeline section does not show %q", want)
		}
	}

	if strings.Index(section, "Federal agencies") < strings.Index(section, "All NSS: transition complete") {
		t.Error("the federal item is printed among the CNSA 2.0 milestones rather than after them")
	}
	if strings.Contains(section, "(2025-12-31)") {
		t.Error("a year-only NSA date is printed as a day the NSA did not state")
	}
}
