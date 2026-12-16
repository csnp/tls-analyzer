package reporter

import (
	"strings"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// unverifiedCheck is a certificate check that did not run and that the grade
// counted as failed, as a machine-readable format reports it.
//
// The grade has scored such a check as failed since 0.5.0, and the text, JSON
// and HTML reports named it, but SARIF and CBOM did not. A pinned scan on macOS
// or Windows of a chain no trust store holds produced a SARIF log with no
// results at all, the document a clean host produces, while the same scan
// unpinned raised CERT_CHAIN_UNTRUSTED at error level. A CI gate reading SARIF
// passed the host only because the check had not run.
type unverifiedCheck struct {
	// RuleID is the SARIF rule id. It is apart from the id of the finding a
	// failed check raises, because the check did not fail: it did not run.
	RuleID string
	Name   string
	Check  string
	Reason string
}

// unverifiedChecks lists the checks Grade.UnverifiedChecks names, in that
// order, each with the reason it did not run.
func unverifiedChecks(result *types.ScanResult) []unverifiedCheck {
	var checks []unverifiedCheck
	for _, check := range result.Grade.UnverifiedChecks {
		c := unverifiedCheck{Check: check}
		switch check {
		case types.CertificateCheckChainTrust:
			c.RuleID = "CERT_CHAIN_NOT_VERIFIED"
			c.Name = "Certificate Chain Trust Not Verified"
			if result.Certificate != nil {
				c.Reason = result.Certificate.ChainTrustReason
			}
		case types.CertificateCheckNameMatch:
			c.RuleID = "CERT_NAME_NOT_VERIFIED"
			c.Name = "Certificate Name Match Not Verified"
			if result.Certificate != nil {
				c.Reason = result.Certificate.NameMismatchReason
			}
		default:
			// A check added to the grader later is still reported, under an id
			// derived from its name, rather than dropped.
			c.RuleID = "CERT_" + strings.ToUpper(strings.NewReplacer(" ", "_", "-", "_").Replace(
				strings.TrimPrefix(check, "certificate "))) + "_NOT_VERIFIED"
			c.Name = check + " not verified"
		}
		checks = append(checks, c)
	}
	return checks
}

// Text states that the check did not run, why, and how the grade counted it.
func (c unverifiedCheck) Text() string {
	reason := strings.TrimSpace(strings.TrimPrefix(c.Reason, "not verified: "))
	text := "The " + c.Check + " check did not run"
	if reason != "" {
		text += ": " + reason
	}
	text = strings.TrimRight(text, ".") + ". The grade counts this check as failed, so the " +
		"reported grade is a lower bound. A client that verifies the connection may refuse it."
	return text
}

// unverifiedCheckHelp is the remediation for a check that did not run.
const unverifiedCheckHelp = "Re-run the scan where the check can run: without --connect-to, " +
	"from Linux, or with a root pool to verify the chain against offline. Until then, treat " +
	"the check as failed."
