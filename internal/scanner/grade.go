package scanner

import (
	"fmt"
	"strings"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// calculateGrade computes the overall TLS configuration grade.
func (s *Scanner) calculateGrade(result *types.ScanResult) types.Grade {
	var factors []types.GradeFactor
	totalScore := 0
	maxTotal := 0

	// Protocol score (max 25 points)
	protoScore, protoMax := scoreProtocols(result.Protocols)
	factors = append(factors, types.GradeFactor{
		Category: "Protocol Support",
		Score:    protoScore,
		MaxScore: protoMax,
		Details:  describeProtocolScore(result.Protocols),
	})
	totalScore += protoScore
	maxTotal += protoMax

	// Cipher score (max 25 points)
	cipherScore, cipherMax := scoreCiphers(result.CipherSuites)
	factors = append(factors, types.GradeFactor{
		Category: "Cipher Strength",
		Score:    cipherScore,
		MaxScore: cipherMax,
		Details:  describeCipherScore(result.CipherSuites),
	})
	totalScore += cipherScore
	maxTotal += cipherMax

	// Certificate score (max 25 points)
	certScore, certMax := scoreCertificate(result.Certificate)
	unverified := unverifiedCertificateChecks(result.Certificate)
	factors = append(factors, types.GradeFactor{
		Category: "Certificate",
		Score:    certScore,
		MaxScore: certMax,
		Details:  describeCertScore(result.Certificate),
	})
	totalScore += certScore
	maxTotal += certMax

	// Quantum readiness score (max 25 points).
	//
	// Only counted when the assessment actually ran. Skipping it with
	// --skip-quantum previously left the score at zero while still charging the
	// full 25 points against the total, so declining to run an analysis dropped
	// the grade a whole band and reported a quantum score of 0 for servers that
	// verifiably negotiate a hybrid ML-KEM group. A check that was not run
	// contributes neither points nor maximum.
	var skippedDimensions []string
	if s.config.CheckQuantum {
		quantumScore := result.QuantumRisk.Score / 4 // Scale 0-100 to 0-25
		factors = append(factors, types.GradeFactor{
			Category: "Quantum Readiness",
			Score:    quantumScore,
			MaxScore: 25,
			Details:  describeQuantumScore(result.QuantumRisk),
		})
		totalScore += quantumScore
		maxTotal += 25
	} else {
		// Excluding the dimension keeps the score honest about what it measured,
		// but it also renormalizes over the remaining dimensions, and quantum
		// readiness is the one most servers score worst on. So skipping it RAISES
		// the reported grade. Recording which dimension was dropped is what lets
		// the report say the number is not comparable with a full scan's.
		skippedDimensions = append(skippedDimensions, "Quantum Readiness")
	}

	// Normalize the dimensions to a percentage.
	dimensionScore := 0
	if maxTotal > 0 {
		dimensionScore = (totalScore * 100) / maxTotal
	}
	if dimensionScore > 100 {
		dimensionScore = 100
	}
	if dimensionScore < 0 {
		dimensionScore = 0
	}

	// Apply vulnerability penalties, and record them. The deduction is real and
	// consistently applied, but it was never reported, so a breakdown printing
	// "Protocol 10 + Cipher 15 + Certificate 25 + Quantum 16" under a headline of
	// 21/100 gave a reader no way to reconcile the two numbers.
	penalties, penaltyTotal := vulnerabilityPenalties(result.Vulnerabilities)

	// A certificate check that did not run is graded as if it had failed, and
	// that includes the finding a failure raises. See unverifiedCertificateChecks
	// for why the grade takes the lower bound rather than leaving the check out.
	// Without the vulnerability checks a failure raises no finding either, so
	// there is nothing to assume.
	unverifiedPenalty := 0
	if s.config.CheckVulns {
		unverifiedPenalty = len(unverified) * failedCertificateCheckPenalty()
	}

	finalScore := dimensionScore - penaltyTotal - unverifiedPenalty
	penaltyFloored := false
	if finalScore < 0 {
		finalScore = 0
		penaltyFloored = true
	}
	if finalScore > 100 {
		finalScore = 100
	}

	grade := types.Grade{
		Letter:  scoresToLetter(finalScore),
		Score:   finalScore,
		Factors: factors,

		DimensionScore:     dimensionScore,
		DimensionPoints:    totalScore,
		DimensionMaxPoints: maxTotal,
		SkippedDimensions:  skippedDimensions,

		VulnerabilityPenalty: penaltyTotal,
		Penalties:            penalties,
		PenaltyFloored:       penaltyFloored,

		// A skipped check leaves the penalty unmeasured, not zero. Recording
		// which it was is what stops "--skip-vulns" reading as an improvement:
		// on cloudflare.com it moved the reported grade from F (21/100) to
		// C (66/100) purely by declining to look.
		VulnerabilitiesAssessed: s.config.CheckVulns,

		UnverifiedChecks:  unverified,
		UnverifiedPenalty: unverifiedPenalty,
	}

	// Only assign a quantum letter when the assessment ran. Deriving one from a
	// zero-valued, never-populated assessment reported "QV" (quantum
	// vulnerable) for servers that verifiably negotiate a hybrid ML-KEM group.
	if s.config.CheckQuantum {
		grade.QuantumGrade = quantumScoreToLetter(result.QuantumRisk.Score)
	} else {
		grade.QuantumGrade = types.QuantumGradeNotAssessed
	}

	return grade
}

// vulnerabilityPenaltyPoints is the deduction applied per finding at each
// severity, in the order the breakdown prints them. LOW and INFO findings do not
// move the score, which is why they are absent rather than listed as zero.
var vulnerabilityPenaltyPoints = []struct {
	Severity types.Severity
	Points   int
}{
	{types.SeverityCritical, 30},
	{types.SeverityHigh, 15},
	{types.SeverityMedium, 5},
}

// vulnerabilityPenalties itemizes the score deduction by severity and returns
// the total. Splitting it out is what lets the report show the penalty as its
// own line instead of leaving it as the unexplained gap between the dimension
// subtotal and the headline score.
func vulnerabilityPenalties(vulns []types.Vulnerability) ([]types.GradePenalty, int) {
	counts := make(map[types.Severity]int, len(vulnerabilityPenaltyPoints))
	for _, v := range vulns {
		counts[v.Severity]++
	}

	var (
		itemized []types.GradePenalty
		total    int
	)
	for _, p := range vulnerabilityPenaltyPoints {
		count := counts[p.Severity]
		if count == 0 {
			continue
		}
		points := count * p.Points
		itemized = append(itemized, types.GradePenalty{
			Severity:    p.Severity,
			Count:       count,
			PointsEach:  p.Points,
			PointsTotal: points,
		})
		total += points
	}

	return itemized, total
}

func scoreProtocols(protocols []types.Protocol) (int, int) {
	score := 0
	maxScore := 25

	tls13 := false
	tls12 := false
	tls11 := false
	tls10 := false

	for _, p := range protocols {
		if p.Supported {
			switch p.Version {
			case "TLS 1.3":
				tls13 = true
			case "TLS 1.2":
				tls12 = true
			case "TLS 1.1":
				tls11 = true
			case "TLS 1.0":
				tls10 = true
			}
		}
	}

	// TLS 1.3 carries the full credit for this dimension on its own.
	//
	// The previous model added 15 for TLS 1.3 and a further 10 for TLS 1.2, so a
	// TLS 1.3-only server could not score above 15 of 25 and turning TLS 1.2 off
	// cost ten points. That is the configuration this tool's own `strict` and
	// `cnsa-2.0-2030` policies require, so following its advice lowered its grade,
	// and the best achievable protocol posture was structurally denied the top of
	// the dimension. TLS 1.2 alongside TLS 1.3 is neither a bonus nor a penalty:
	// it is still a secure protocol, and its presence is what the policy layer is
	// for. Only deprecated versions move the score down.
	if tls13 {
		score += 25
	} else if tls12 {
		score += 10 // Secure, but not modern.
	}
	if tls11 {
		score -= 5 // Penalty for TLS 1.1
	}
	if tls10 {
		score -= 10 // Larger penalty for TLS 1.0
	}

	if score < 0 {
		score = 0
	}
	if score > maxScore {
		score = maxScore
	}

	return score, maxScore
}

// scoreCiphers grades the cipher configuration by its weakest accepted suite.
//
// An attacker who can influence negotiation will steer it toward the weakest
// suite the server still accepts, so the security of the configuration is the
// security of that suite, not of the best one. This previously awarded bonuses
// per suite and saturated at the maximum: once the scanner began enumerating
// the full list rather than reporting only the negotiated suite, a server
// offering non-forward-secret RSA suites still scored 25/25 while the policy
// evaluator listed sixteen violations against the same configuration.
func scoreCiphers(ciphers []types.CipherSuite) (int, int) {
	maxScore := 25

	if len(ciphers) == 0 {
		return 0, maxScore
	}

	var (
		anyWithoutForwardSecrecy bool
		anyDeprecated            bool
		anyBelow128              bool
		strongest                int
	)

	for _, cs := range ciphers {
		if !cs.ForwardSecrecy {
			anyWithoutForwardSecrecy = true
		}
		if cs.Deprecated {
			anyDeprecated = true
		}
		if cs.Bits > 0 && cs.Bits < 128 {
			anyBelow128 = true
		}
		if cs.Bits > strongest {
			strongest = cs.Bits
		}
	}

	score := maxScore
	if anyWithoutForwardSecrecy {
		// Recorded traffic stays decryptable if the server key is ever
		// compromised, which is the same exposure post-quantum work targets.
		score -= 10
	}
	if anyDeprecated {
		// Accepting a broken cipher such as RC4, MD5 or 3DES undermines the
		// configuration regardless of what else is offered, since negotiation
		// can be steered toward it. This dimension scores zero rather than
		// taking a proportional penalty.
		return 0, maxScore
	}
	if anyBelow128 {
		score -= 10
	}
	if strongest < 256 {
		// CNSA 2.0 requires AES-256 for symmetric encryption.
		score -= 5
	}

	// Normalize to max score
	if score > maxScore {
		score = maxScore
	}
	if score < 0 {
		score = 0
	}

	return score, maxScore
}

func scoreCertificate(cert *types.Certificate) (int, int) {
	maxScore := 25

	if cert == nil {
		return 0, maxScore
	}

	score := 15 // Base score for having a valid cert

	// Validity. Both ends of the window score zero: a certificate whose validity
	// has not started is refused by every client exactly as an expired one is,
	// and it previously scored 25 of 25 because the chain check steps aside for
	// it and nothing else looked at notBefore.
	if cert.Expired || cert.NotYetValid {
		return 0, maxScore
	}

	// A certificate that is not valid for the name it was asked for, or that
	// does not chain to a trusted root, cannot authenticate the connection at
	// all: every client refuses it outright, exactly as it refuses an expired
	// one. So the dimension scores zero for the same reason expiry does.
	// wrong.host.badssl.com and untrusted-root.badssl.com both scored 25 of 25
	// before this, which told an operator the certificate was perfect.
	if cert.NameMatch == types.CheckFailed || cert.ChainTrust == types.CheckFailed {
		return 0, maxScore
	}

	// A name or chain check that did not run scores as a failed one. A pinned
	// scan on macOS or Windows does not verify the chain, and this dimension
	// gave such a certificate 25 of 25 because only CheckFailed zeroed it: a
	// chain no trust store holds graded A (86/100) pinned and D (46/100)
	// unpinned. Leaving the check out instead, as --skip-quantum leaves its
	// dimension out, renormalizes over what remains and still graded that
	// chain A. Only scoring it as failed keeps the grade of a scan that could
	// not look at or below the grade of one that did.
	if len(unverifiedCertificateChecks(cert)) > 0 {
		return 0, maxScore
	}

	if cert.DaysUntilExpiry > 30 {
		score += 5
	}

	// Key strength
	if cert.PublicKeyAlgorithm == "RSA" && cert.PublicKeyBits >= 4096 {
		score += 5
	} else if cert.PublicKeyAlgorithm == "RSA" && cert.PublicKeyBits >= 2048 {
		score += 3
	} else if cert.PublicKeyAlgorithm == "ECDSA" {
		score += 5 // ECDSA is more efficient
	}

	// Signature algorithm
	if containsAny(cert.SignatureAlgorithm, "SHA256", "SHA384", "SHA512") {
		score += 5
	}
	if containsAny(cert.SignatureAlgorithm, "SHA1", "MD5") {
		score -= 10
	}

	// Self-signed penalty
	if cert.IsSelfSigned {
		score -= 5
	}

	if score > maxScore {
		score = maxScore
	}
	if score < 0 {
		score = 0
	}

	return score, maxScore
}

// Names of the certificate checks, as Grade.UnverifiedChecks and the reports
// carry them.
const (
	CheckNameChainTrust = types.CertificateCheckChainTrust
	CheckNameNameMatch  = types.CertificateCheckNameMatch
)

// unverifiedCertificateChecks names the certificate checks that did not run
// and that the grade therefore counts as failed.
//
// A check that did not run is not evidence either way, so the grade cannot
// award its points. It cannot leave the check out either: the rule "a check
// that did not run contributes neither points nor maximum" renormalizes over
// what remains, and a failed check zeroes the whole certificate dimension and
// raises a HIGH finding, so leaving it out graded an untrusted chain A (88)
// pinned against D (51) unpinned on the same local server. A scan that skips a
// check must never grade higher than one that runs it, and the only grade
// that holds for every outcome of the skipped check is the one it gets when
// the check fails. The report labels that grade a lower bound and names each
// check counted this way.
//
// A chain check that stepped aside because the leaf is outside its validity
// window is not counted: that is a measured result, reported and scored as
// expiry, and an unpinned scan steps aside the same way. A certificate that
// was never received is outside this function too (issue 48).
func unverifiedCertificateChecks(cert *types.Certificate) []string {
	if cert == nil || cert.Expired || cert.NotYetValid {
		return nil
	}
	var checks []string
	if cert.ChainTrust != types.CheckPassed && cert.ChainTrust != types.CheckFailed {
		checks = append(checks, CheckNameChainTrust)
	}
	if cert.NameMatch != types.CheckPassed && cert.NameMatch != types.CheckFailed {
		checks = append(checks, CheckNameNameMatch)
	}
	return checks
}

// failedCertificateCheckPenalty is the penalty a failed name or chain check
// carries through the finding it raises: CERT_NAME_MISMATCH,
// CERT_CHAIN_UNTRUSTED and CERT_SELF_SIGNED on an untrusted chain are all HIGH.
func failedCertificateCheckPenalty() int {
	for _, p := range vulnerabilityPenaltyPoints {
		if p.Severity == types.SeverityHigh {
			return p.Points
		}
	}
	return 0
}

// GradeBand is one band of a letter grade: every score at or above Min, and
// below the Min of the band above it, gets this letter.
//
// The bands are exported and the --help text is RENDERED from them, rather than
// restated beside them. The help used to carry its own copy of what each grade
// requires and said "Q+ ready: hybrid or full PQC key exchange in place", which
// the grader does not do: hybrid key exchange with a classical certificate
// scores 64 and grades Q, and Q+ was never observed on a hybrid host. The tests
// written for that pinned the grader from both sides and read no help text at
// all, so they guarded the one direction that had not gone wrong. A restatement
// can be false; a rendering cannot.
type GradeBand struct {
	Letter string
	Min    int
}

// TLSGradeBands returns the TLS security bands, highest first.
func TLSGradeBands() []GradeBand {
	return []GradeBand{
		{"A+", 95}, {"A", 85}, {"B", 75}, {"C", 60}, {"D", 40}, {"F", 0},
	}
}

// QuantumGradeBands returns the quantum readiness bands, highest first.
func QuantumGradeBands() []GradeBand {
	return []GradeBand{
		{"Q+", 80}, {"Q", 50}, {"Q-", 20}, {"QV", 0},
	}
}

// DescribeBands renders the bands as the one line --help prints, for example
// "A+ 95-100   A 85-94   B 75-84   C 60-74   D 40-59   F below 40".
func DescribeBands(bands []GradeBand) string {
	parts := make([]string, 0, len(bands))
	for i, b := range bands {
		if i == len(bands)-1 {
			parts = append(parts, fmt.Sprintf("%s below %d", b.Letter, bands[i-1].Min))
			continue
		}
		upper := 100
		if i > 0 {
			upper = bands[i-1].Min - 1
		}
		parts = append(parts, fmt.Sprintf("%s %d-%d", b.Letter, b.Min, upper))
	}
	return strings.Join(parts, "   ")
}

// letterForScore reads the band table, so the table is the only place a band
// boundary is written down.
func letterForScore(score int, bands []GradeBand) string {
	for _, b := range bands {
		if score >= b.Min {
			return b.Letter
		}
	}
	return bands[len(bands)-1].Letter
}

func scoresToLetter(score int) string {
	return letterForScore(score, TLSGradeBands())
}

func quantumScoreToLetter(score int) string {
	return letterForScore(score, QuantumGradeBands())
}

// QuantumGradeFor and LetterForTLSScore are the exported forms, so the --help
// text and its tests can state the grade a score reaches by asking the grader
// rather than by restating its answer.
func QuantumGradeFor(score int) string {
	return quantumScoreToLetter(score)
}

// LetterForTLSScore returns the TLS security letter for a score.
func LetterForTLSScore(score int) string {
	return scoresToLetter(score)
}

func describeProtocolScore(protocols []types.Protocol) string {
	tls13 := false
	deprecated := false

	for _, p := range protocols {
		if p.Supported {
			if p.Version == "TLS 1.3" {
				tls13 = true
			}
			if p.Version == "TLS 1.0" || p.Version == "TLS 1.1" {
				deprecated = true
			}
		}
	}

	if tls13 && !deprecated {
		return "Excellent: TLS 1.3 supported, no deprecated protocols"
	}
	if tls13 && deprecated {
		return "Good: TLS 1.3 supported but deprecated protocols still enabled"
	}
	if !tls13 {
		return "Needs improvement: TLS 1.3 not supported"
	}
	return "Unknown"
}

func describeCipherScore(ciphers []types.CipherSuite) string {
	if len(ciphers) == 0 {
		return "No cipher information available"
	}

	allPFS := true
	hasDeprecated := false
	strongEncryption := true

	for _, cs := range ciphers {
		if !cs.ForwardSecrecy {
			allPFS = false
		}
		if cs.Deprecated {
			hasDeprecated = true
		}
		if cs.Bits < 128 {
			strongEncryption = false
		}
	}

	if allPFS && !hasDeprecated && strongEncryption {
		return "Excellent: All ciphers have forward secrecy and strong encryption"
	}
	if hasDeprecated {
		return "Poor: Deprecated cipher suites are enabled"
	}
	if !allPFS {
		return "Needs improvement: Some ciphers lack forward secrecy"
	}
	return "Good cipher configuration"
}

func describeCertScore(cert *types.Certificate) string {
	if cert == nil {
		return "No certificate found"
	}
	if cert.Expired {
		return "Critical: Certificate has expired"
	}
	if cert.NotYetValid {
		return "Critical: Certificate is not yet valid"
	}
	if cert.NameMatch == types.CheckFailed {
		return "Critical: Certificate is not valid for " + cert.RequestedName
	}
	if cert.ChainTrust == types.CheckFailed {
		return "Critical: Certificate does not chain to a trusted root"
	}
	// Name exactly the check that did not run. This said "name or chain
	// verification did not run" whenever either had not, including a pinned
	// scan whose name check passed.
	if unverified := unverifiedCertificateChecks(cert); len(unverified) > 0 {
		var passed string
		if cert.NameMatch == types.CheckPassed {
			passed = "valid for " + cert.RequestedName + "; "
		}
		return "Certificate is current; " + passed + strings.Join(unverified, " and ") +
			" not verified, so this dimension is scored as if it failed"
	}
	if cert.DaysUntilExpiry < 30 {
		return "Warning: Certificate expiring soon"
	}
	if cert.IsSelfSigned {
		return "Note: Self-signed certificate"
	}

	// Say what was checked rather than asserting more than that. This line read
	// "Valid certificate from trusted CA" while nothing verified the chain at
	// all, so untrusted-root.badssl.com carried it too.
	return "Certificate is current, valid for " + cert.RequestedName + ", and chains to a trusted root"
}

func describeQuantumScore(qr types.QuantumRiskAssessment) string {
	switch qr.Level {
	case types.RiskCritical:
		return "Critical: No quantum protection, vulnerable to future attacks"
	case types.RiskHigh:
		return "High risk: Minimal quantum protection"
	case types.RiskMedium:
		return "Medium risk: Partial quantum protection"
	case types.RiskLow:
		return "Good: Hybrid or full PQC protection in place"
	default:
		return "Unknown quantum readiness"
	}
}
