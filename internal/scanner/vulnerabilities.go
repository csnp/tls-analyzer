package scanner

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// Every finding carries WHAT (Description), VERIFY (Verify, with
// VerifyExpected saying what it shows) and FIX (Remediation). Verify is an
// openssl s_client command against the scanned host and port, asking for the
// same server name the scan asked for, so the reader can see the condition for
// themselves before and after changing anything.
//
// The protocol and cipher fixes name the configuration line for nginx
// (ssl_protocols, ssl_ciphers) and Apache httpd (SSLProtocol, SSLCipherSuite),
// written against each server's own module documentation, and keep one plain
// sentence for every other server.

// protocolFixLines is the protocol setting that leaves TLS 1.2 and TLS 1.3 on
// and everything older off, for the two servers most readers run.
const protocolFixLines = `nginx: "ssl_protocols TLSv1.2 TLSv1.3;". ` +
	`Apache httpd: "SSLProtocol -all +TLSv1.2 +TLSv1.3".`

// cipherFixBase is nginx's own default cipher list, which the cipher fixes
// extend with the exclusion that removes their cause.
const cipherFixBase = "HIGH:!aNULL:!MD5"

// handshakeExpected is what an s_client probe prints when the server accepts
// what was offered, and when it no longer does.
func handshakeExpected(onceFixed string) string {
	return `Prints "Cipher is" and a suite name now, and "Cipher is (NONE)" once ` + onceFixed + "."
}

// checkVulnerabilities analyzes the scan result for known vulnerabilities.
func (s *Scanner) checkVulnerabilities(result *types.ScanResult) []types.Vulnerability {
	var vulns []types.Vulnerability
	target := s.opensslTarget(result)

	// Check for deprecated protocols
	for _, proto := range result.Protocols {
		if proto.Supported {
			switch proto.Version {
			case "TLS 1.0":
				vulns = append(vulns, types.Vulnerability{
					ID:          "TLS10_ENABLED",
					Name:        "TLS 1.0 Enabled",
					Severity:    types.SeverityHigh,
					Description: "TLS 1.0 is deprecated and has known vulnerabilities including BEAST and POODLE.",
					CVE:         "CVE-2011-3389",
					Remediation: "Turn TLS 1.0 off and keep TLS 1.2 and TLS 1.3 on. " + protocolFixLines +
						" On other servers, set the minimum TLS version to 1.2.",
					References: []string{"https://datatracker.ietf.org/doc/rfc8996/"},
					Verify:     target.connect + " -tls1 -cipher 'DEFAULT@SECLEVEL=0' </dev/null",
					VerifyExpected: handshakeExpected("TLS 1.0 is off") +
						" LibreSSL, the openssl that macOS ships, refuses the -cipher value, so leave that option off there.",
				})
			case "TLS 1.1":
				vulns = append(vulns, types.Vulnerability{
					ID:          "TLS11_ENABLED",
					Name:        "TLS 1.1 Enabled",
					Severity:    types.SeverityMedium,
					Description: "TLS 1.1 is deprecated. While more secure than TLS 1.0, it lacks modern cipher suites.",
					Remediation: "Turn TLS 1.1 off and keep TLS 1.2 and TLS 1.3 on. " + protocolFixLines +
						" On other servers, set the minimum TLS version to 1.2.",
					References: []string{"https://datatracker.ietf.org/doc/rfc8996/"},
					Verify:     target.connect + " -tls1_1 -cipher 'DEFAULT@SECLEVEL=0' </dev/null",
					VerifyExpected: handshakeExpected("TLS 1.1 is off") +
						" LibreSSL, the openssl that macOS ships, refuses the -cipher value, so leave that option off there.",
				})
			case "SSL 3.0":
				vulns = append(vulns, types.Vulnerability{
					ID:          "SSL3_ENABLED",
					Name:        "SSL 3.0 Enabled",
					Severity:    types.SeverityCritical,
					Description: "SSL 3.0 is severely deprecated and vulnerable to POODLE attack.",
					CVE:         "CVE-2014-3566",
					Remediation: "Turn SSL 3.0 off and keep TLS 1.2 and TLS 1.3 on. " + protocolFixLines +
						" On other servers, set the minimum TLS version to 1.2.",
					References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2014-3566"},
					Verify:     target.connect + " -ssl3 </dev/null",
					VerifyExpected: handshakeExpected("SSL 3.0 is off") +
						` Most openssl builds today have no SSL 3.0 support and print "Unknown option: -ssl3"; ` +
						"nmap's ssl-enum-ciphers script checks it instead.",
				})
			}
		}
	}

	// Check TLS 1.3 support
	tls13Supported := false
	for _, proto := range result.Protocols {
		if proto.Version == "TLS 1.3" && proto.Supported {
			tls13Supported = true
			break
		}
	}
	if !tls13Supported {
		vulns = append(vulns, types.Vulnerability{
			ID:          "NO_TLS13",
			Name:        "TLS 1.3 Not Supported",
			Severity:    types.SeverityMedium,
			Description: "TLS 1.3 provides improved security and performance. Not supporting it limits modern security features.",
			Remediation: "Turn TLS 1.3 on alongside TLS 1.2. " + protocolFixLines +
				" Both need OpenSSL 1.1.1 or later. On other servers, enable TLS 1.3 in the TLS settings, " +
				"which can need a newer TLS library.",
			References:     []string{"https://datatracker.ietf.org/doc/rfc8446/"},
			Verify:         target.connect + " -tls1_3 </dev/null",
			VerifyExpected: `Prints "Cipher is (NONE)" now, and "New, TLSv1.3, Cipher is" and a suite name once TLS 1.3 is on.`,
		})
	}

	// Check cipher suites.
	//
	// Each check below is ONE finding however many suites it matches, listing
	// them in Affected. They were one finding per suite, and the vulnerability
	// penalty counts findings, so a single cipher list setting was charged once
	// for every suite it admitted: example.com's five TLS_RSA_WITH_* suites cost
	// 25 points for one line of configuration, while the Cipher Strength
	// dimension, reading the same suites, already counted the cause once.
	var deprecated, withoutPFS, weak []types.CipherSuite
	seen := make(map[string]bool, len(result.CipherSuites))
	for _, cs := range result.CipherSuites {
		if seen[cs.Name] {
			continue
		}
		seen[cs.Name] = true

		if cs.Deprecated {
			deprecated = append(deprecated, cs)
		}
		// Non-forward-secret key exchange
		if !cs.ForwardSecrecy && cs.KeyExchange == "RSA" {
			withoutPFS = append(withoutPFS, cs)
		}
		// Weak key sizes
		if cs.Bits > 0 && cs.Bits < 128 {
			weak = append(weak, cs)
		}
	}

	if len(deprecated) > 0 {
		families := cipherFamilies(deprecated)
		vulns = append(vulns, types.Vulnerability{
			ID:       "DEPRECATED_CIPHER",
			Name:     "Deprecated Cipher Suites",
			Severity: types.SeverityHigh,
			Description: fmt.Sprintf("The server accepts %s, and a client can be steered into using one. %s",
				countSuites(len(deprecated), "deprecated cipher suite", "deprecated cipher suites"),
				deprecationReasons(deprecated)),
			Affected: suiteNames(deprecated),
			Remediation: "Remove these suites from the cipher list. " +
				cipherFixLines(cipherFixBase+exclusions(families)) +
				" On other servers, turn off each affected suite by name.",
			Verify:         target.connect + " -no_tls1_3 -cipher " + shellWord(strings.Join(families, ":")) + " </dev/null",
			VerifyExpected: handshakeExpected("these suites are removed") + legacyCipherNote,
		})
	}

	if len(withoutPFS) > 0 {
		vulns = append(vulns, types.Vulnerability{
			ID:       "NO_PFS",
			Name:     "No Forward Secrecy",
			Severity: types.SeverityMedium,
			Description: fmt.Sprintf("The server accepts %s RSA key exchange, which has no forward secrecy. "+
				"If the server's private key is ever exposed, every recorded session that used RSA key "+
				"exchange can be decrypted.",
				countSuites(len(withoutPFS), "cipher suite that uses", "cipher suites that use")),
			Affected: suiteNames(withoutPFS),
			Remediation: "Remove RSA key exchange from the cipher list by adding !kRSA to it. " +
				cipherFixLines(cipherFixBase+":!kRSA") +
				" On other servers, turn off every suite whose name starts with TLS_RSA_WITH_.",
			Verify:         target.connect + " -no_tls1_3 -cipher kRSA </dev/null",
			VerifyExpected: handshakeExpected("RSA key exchange is removed"),
		})
	}

	if len(weak) > 0 {
		vulns = append(vulns, types.Vulnerability{
			ID:       "WEAK_CIPHER",
			Name:     "Weak Cipher Strength",
			Severity: types.SeverityHigh,
			Description: fmt.Sprintf("The server accepts %s less than 128-bit encryption, which is considered weak.",
				countSuites(len(weak), "cipher suite that uses", "cipher suites that use")),
			Affected: suiteNames(weak),
			Remediation: "Keep only suites of 128 bits and above, which is what OpenSSL's HIGH list holds. " +
				cipherFixLines(cipherFixBase) +
				" On other servers, turn off each affected suite by name.",
			Verify:         target.connect + " -no_tls1_3 -cipher " + shellWord(strings.Join(cipherFamilies(weak), ":")) + " </dev/null",
			VerifyExpected: handshakeExpected("these suites are removed") + legacyCipherNote,
		})
	}

	// Check certificate
	if result.Certificate != nil {
		cert := result.Certificate

		// Every certificate verify starts by fetching the certificate the
		// server presents and handing it to openssl x509.
		fetchCert := target.connect + " </dev/null 2>/dev/null | openssl x509 -noout"

		// Expired certificate
		if cert.Expired {
			vulns = append(vulns, types.Vulnerability{
				ID:          "CERT_EXPIRED",
				Name:        "Certificate Expired",
				Severity:    types.SeverityCritical,
				Description: "The server certificate has expired. Browsers will show security warnings.",
				Remediation: "Renew the certificate immediately.",
				Verify:      fetchCert + " -enddate",
				VerifyExpected: "Prints a notAfter date in the past now, and a date in the future once the " +
					"renewed certificate is installed.",
			})
		}

		// Not yet valid. The chain check declines to run for a certificate
		// outside its validity window on the grounds that the window is reported
		// on its own, so this end of the window has to be reported here or the
		// certificate is scored as though nothing were wrong with it.
		if cert.NotYetValid {
			vulns = append(vulns, types.Vulnerability{
				ID:       "CERT_NOT_YET_VALID",
				Name:     "Certificate Not Yet Valid",
				Severity: types.SeverityCritical,
				Description: "The server certificate's validity period has not started, so " +
					"clients will refuse it exactly as they refuse an expired one.",
				Remediation: "Check the certificate's notBefore date and the clock on this " +
					"machine, then deploy a certificate that is valid now.",
				Verify: fetchCert + " -startdate",
				VerifyExpected: "Prints a notBefore date in the future now, and a date in the past once a " +
					"certificate valid today is installed. Compare it with today's date, since a wrong " +
					"clock on this machine produces the same finding.",
			})
		}

		// Expiring soon. The guard exists so an EXPIRED certificate is not also
		// reported as expiring soon, and a not-yet-valid one has a positive count
		// and walked straight through it, so a short future window produced two
		// findings for one condition, a double penalty, and a "plan renewal"
		// instruction pointing the wrong way.
		//
		// The guard now asks whether the certificate is expired, which is the
		// question the previous DaysUntilExpiry > 0 was standing in for. That
		// stand-in was wrong for the last day of a certificate's life:
		// DaysUntilExpiry truncates, so a certificate with eleven hours left counts
		// 0, cleared neither the > 0 test nor the expiry test, and produced no
		// finding at all in the window where renewal is most urgent.
		if !cert.NotYetValid && !cert.Expired && cert.DaysUntilExpiry < 30 {
			vulns = append(vulns, types.Vulnerability{
				ID:          "CERT_EXPIRING",
				Name:        "Certificate Expiring Soon",
				Severity:    types.SeverityMedium,
				Description: "The certificate will expire in less than 30 days.",
				Remediation: "Plan certificate renewal before expiration.",
				Verify:      fetchCert + " -checkend 2592000",
				VerifyExpected: `Prints "Certificate will expire" now, since that happens within 30 days, ` +
					`and "Certificate will not expire" once the renewed certificate is installed.`,
			})
		}

		// Certificate presented for a different name
		if cert.NameMatch == types.CheckFailed {
			vulns = append(vulns, types.Vulnerability{
				ID:       "CERT_NAME_MISMATCH",
				Name:     "Certificate Name Mismatch",
				Severity: types.SeverityHigh,
				Description: fmt.Sprintf(
					"The certificate served for %s is not valid for that name (%s). A client "+
						"that verifies the connection refuses it, so this name cannot be reached "+
						"over TLS by a normal browser or API client.",
					cert.RequestedName, cert.NameMismatchReason),
				Remediation: fmt.Sprintf(
					"Install a certificate whose subject alternative names include %s, or point "+
						"clients at a name the presented certificate already covers.",
					cert.RequestedName),
				Verify: target.connect + target.nameCheck + " </dev/null",
				VerifyExpected: `Prints "Verify return code: 62 (hostname mismatch)" now, and ` +
					`"Verify return code: 0 (ok)" once the certificate covers this name. A different ` +
					"non-zero code means the chain has a problem of its own.",
			})
		}

		// A chain that does not build to a trusted root produces exactly one
		// finding, and the same one whatever shape the certificate has.
		//
		// These used to be two independent conditions whose exclusions composed:
		// the untrusted-chain finding stepped aside for a self-signed certificate
		// on the grounds that the self-signed finding was the more specific
		// diagnosis, and the self-signed finding stepped aside for a CA. A
		// self-signed CA leaf satisfies both, so neither fired, and `openssl req
		// -x509` emits CA:TRUE by default, which makes that the common shape
		// rather than an exotic one. Measured on the production path against a
		// local listener: self-signed CA:TRUE scored C 66 with no findings,
		// self-signed CA:FALSE scored C 61 with one, and an untrusted CA-issued
		// certificate scored D 51. The server chose its own row and the worst
		// posture scored best.
		//
		// The severity no longer depends on IsSelfSigned, which matters because
		// IsSelfSigned is a subject-equals-issuer STRING comparison and the server
		// picks both names. It selects the wording of the diagnosis and nothing
		// else, so a certificate cannot lower its own penalty by choosing how it
		// describes itself. What decides the finding is the verification result,
		// which is the one thing in this decision the server does not control.
		//
		// A client that verifies refuses all three of these the same way, so they
		// carry the same severity. The self-signed case is not a milder condition
		// than an untrusted chain; it is the same condition with a shorter chain.
		switch {
		case cert.ChainTrust == types.CheckFailed && cert.IsSelfSigned:
			vulns = append(vulns, types.Vulnerability{
				ID:       "CERT_SELF_SIGNED",
				Name:     "Self-Signed Certificate",
				Severity: types.SeverityHigh,
				Description: fmt.Sprintf(
					"The certificate signed itself, so the chain does not build to a root in "+
						"this host's trust store (%s). Browsers and API clients refuse it by "+
						"default, exactly as they refuse a chain from an untrusted CA.",
					cert.ChainTrustReason),
				Remediation: "Use a certificate from a Certificate Authority the intended " +
					"clients trust. If this host is deliberately served by an internal CA, " +
					"issue the certificate from that CA rather than self-signing it, and " +
					"install the CA in the trust store of every machine that has to reach it.",
				Verify:         fetchCert + " -subject -issuer",
				VerifyExpected: selfSignedExpected,
			})

		case cert.ChainTrust == types.CheckFailed:
			vulns = append(vulns, types.Vulnerability{
				ID:       "CERT_CHAIN_UNTRUSTED",
				Name:     "Certificate Chain Not Trusted",
				Severity: types.SeverityHigh,
				Description: fmt.Sprintf(
					"The presented certificate chain does not build to a root in this host's "+
						"trust store (%s). A client that verifies the connection refuses it.",
					cert.ChainTrustReason),
				Remediation: "Serve the full chain including every intermediate, and use a " +
					"certificate from a CA the intended clients trust. If this host is served " +
					"by an internal CA, that CA has to be installed in the trust store of the " +
					"machine running the scan for this check to pass.",
				Verify: target.connect + " </dev/null",
				VerifyExpected: `Prints a non-zero "Verify return code", such as 20 (unable to get local ` +
					`issuer certificate), now, and "Verify return code: 0 (ok)" once the full chain from ` +
					"a trusted CA is served. openssl reads its own trust store, which can differ from " +
					"the one this scan used.",
			})

		case cert.ChainTrust == types.CheckPassed && cert.IsSelfSigned:
			// The chain verified and the certificate still signed itself, which
			// means this machine's trust store carries it. That is a real
			// configuration and not a failure here, but it does not travel: a
			// client anywhere else refuses the same certificate. Reported at a
			// lower severity because nothing was measured to be broken from where
			// the scan ran.
			vulns = append(vulns, types.Vulnerability{
				ID:       "CERT_SELF_SIGNED",
				Name:     "Self-Signed Certificate",
				Severity: types.SeverityMedium,
				Description: "The certificate signed itself and verified only because this " +
					"machine's trust store already carries it. Any client that does not have " +
					"it installed refuses the connection.",
				Remediation: "Use a certificate from a Certificate Authority the intended " +
					"clients trust, rather than relying on the certificate being installed " +
					"on each machine.",
				Verify:         fetchCert + " -subject -issuer",
				VerifyExpected: selfSignedExpected,
			})

		case cert.IsSelfSigned:
			// The chain check did not run, which this scanner does when the
			// certificate is outside its own validity window. So this finding must
			// not describe a verification result: there isn't one.
			//
			// The first version of this switch had no case for CheckNotPerformed
			// and fell into the one above, which told the reader the certificate
			// "verified only because this machine's trust store already carries
			// it" about a certificate that was never verified and is in nobody's
			// trust store. A false measurement claim, in a release whose subject
			// is refusing to describe what was not measured.
			//
			// The SECOND version said "see the line above for why", which is a
			// claim about the report's own layout, and it was false on four of the
			// five renderers: SARIF and HTML carry no chain-trust line at all, and
			// in the text report the line above is another finding's remediation.
			// A finding must carry its own reason, the way the failed-chain arm
			// does, so the reason is interpolated here and no positional reference
			// is made. Two rounds of review on one paragraph is the argument for
			// saying less, not more.
			//
			// Reachable and not exotic: an expired self-signed certificate on the
			// pure-Go verifier, which is what every Linux host runs.
			reason := cert.ChainTrustReason
			if reason == "" {
				reason = "the chain check did not run"
			}
			vulns = append(vulns, types.Vulnerability{
				ID:       "CERT_SELF_SIGNED",
				Name:     "Self-Signed Certificate",
				Severity: types.SeverityMedium,
				Description: fmt.Sprintf(
					"The certificate signed itself. Whether its chain builds to a trusted "+
						"root was not established (%s), so this scan says nothing either way "+
						"about it. A self-signed certificate is refused by default by any "+
						"client that does not already have it installed.", reason),
				Remediation: "Resolve the condition that stopped the chain from being " +
					"checked, then use a certificate from a Certificate Authority the " +
					"intended clients trust.",
				Verify:         fetchCert + " -subject -issuer",
				VerifyExpected: selfSignedExpected,
			})
		}

		// Weak signature algorithm
		if containsAny(cert.SignatureAlgorithm, "SHA1", "MD5", "MD2") {
			vulns = append(vulns, types.Vulnerability{
				ID:          "CERT_WEAK_SIG",
				Name:        "Weak Certificate Signature",
				Severity:    types.SeverityHigh,
				Description: "Certificate uses a weak signature algorithm: " + cert.SignatureAlgorithm,
				Remediation: "Reissue the certificate with SHA-256 or stronger signature.",
				References:  []string{"https://shattered.io/"},
				Verify:      fetchCert + " -text | grep 'Signature Algorithm'",
				VerifyExpected: "Prints the weak algorithm, such as sha1WithRSAEncryption, now, and " +
					"sha256WithRSAEncryption or stronger once the certificate is reissued.",
			})
		}

		// Weak RSA key
		if cert.PublicKeyAlgorithm == "RSA" && cert.PublicKeyBits < 2048 {
			vulns = append(vulns, types.Vulnerability{
				ID:          "CERT_WEAK_KEY",
				Name:        "Weak RSA Key Size",
				Severity:    types.SeverityHigh,
				Description: "RSA key is less than 2048 bits, which is considered weak.",
				Remediation: "Reissue the certificate with at least 2048-bit RSA key (4096-bit recommended).",
				Verify:      fetchCert + " -text | grep 'Public-Key'",
				VerifyExpected: fmt.Sprintf(`Prints "Public-Key: (%d bit)" now, and 2048 bit or more once `+
					"the certificate is reissued.", cert.PublicKeyBits),
			})
		}
	}

	return vulns
}

// selfSignedExpected is what the subject and issuer of a self-signed
// certificate look like, and what changes when a CA issues it instead.
const selfSignedExpected = "Prints the same name on the subject and issuer lines now, and a " +
	"Certificate Authority as the issuer once the certificate is replaced."

// legacyCipherNote is added to the verify line of the cipher findings whose
// suites current OpenSSL builds no longer carry, so "no cipher match" is not
// read as the server having fixed it.
const legacyCipherNote = ` If it prints "no cipher match", this openssl build cannot offer ` +
	"these suites at all, which is usual for OpenSSL 3; an older build or LibreSSL, the " +
	"openssl that macOS ships, may still offer them, and nmap's ssl-enum-ciphers script " +
	"lists them either way."

// opensslVerifyTarget is the start of every verify command: an openssl
// s_client connection to the scanned host and port, asking for the server
// name the scan asked for.
type opensslVerifyTarget struct {
	// connect is "openssl s_client -connect host:port", plus -servername when
	// the scan sent one.
	connect string
	// nameCheck asks openssl to check the certificate against the requested
	// name, which is -verify_ip for an address and -verify_hostname otherwise.
	nameCheck string
}

// opensslTarget builds the verify target for a result.
//
// The server name is the one the scan sent, which is --sni when it was given.
// An IP literal is not sent as SNI by this scanner, so the command does not
// send one either and checks the address with -verify_ip instead.
func (s *Scanner) opensslTarget(result *types.ScanResult) opensslVerifyTarget {
	connect := "openssl s_client -connect " +
		shellWord(net.JoinHostPort(result.Host, strconv.Itoa(result.Port)))

	name := s.getSNI(result.Host)
	if name == "" {
		return opensslVerifyTarget{connect: connect}
	}
	if net.ParseIP(name) != nil {
		return opensslVerifyTarget{connect: connect, nameCheck: " -verify_ip " + shellWord(name)}
	}
	return opensslVerifyTarget{
		connect:   connect + " -servername " + shellWord(name),
		nameCheck: " -verify_hostname " + shellWord(name),
	}
}

// shellSafeWord matches a value every common shell reads as one literal word.
// Brackets are left out on purpose: zsh treats [::1] as a glob.
var shellSafeWord = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

// shellWord quotes s for a POSIX shell unless it is already one literal word.
//
// The host and the server name reach a command the reader is invited to paste,
// and --sni and a --targets file are both free text, so a name carrying shell
// syntax must arrive at openssl as an argument and never run as a command.
func shellWord(s string) string {
	if shellSafeWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// cipherFixLines is the cipher list setting for nginx and Apache httpd.
func cipherFixLines(list string) string {
	return fmt.Sprintf(`nginx: "ssl_ciphers %s;". Apache httpd: "SSLCipherSuite %s".`, list, list)
}

// cipherFamilies returns the OpenSSL cipher string keywords that select the
// given suites, in first-seen order: 3DES, RC4, MD5 or DES by what each suite
// uses, and LOW for a suite below 128 bits that none of those names.
func cipherFamilies(suites []types.CipherSuite) []string {
	var families []string
	add := func(f string) {
		for _, have := range families {
			if have == f {
				return
			}
		}
		families = append(families, f)
	}
	for _, cs := range suites {
		switch {
		case cs.Encryption == "3DES":
			add("3DES")
		case cs.Encryption == "RC4":
			add("RC4")
		case cs.Encryption == "DES":
			add("DES")
		case cs.MAC == "MD5":
			add("MD5")
		default:
			add("LOW")
		}
	}
	return families
}

// exclusions turns cipher keywords into the ":!KEYWORD" suffix that removes
// them from a cipher list, skipping what cipherFixBase already excludes.
func exclusions(families []string) string {
	var b strings.Builder
	for _, f := range families {
		if f == "MD5" || f == "LOW" {
			// cipherFixBase already carries !MD5, and HIGH holds nothing LOW.
			continue
		}
		b.WriteString(":!" + f)
	}
	return b.String()
}

// countSuites writes a count of suites with the noun phrase that agrees with it.
func countSuites(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// suiteNames lists the names of the given suites.
func suiteNames(suites []types.CipherSuite) []string {
	names := make([]string, 0, len(suites))
	for _, cs := range suites {
		names = append(names, cs.Name)
	}
	return names
}

// deprecationReasons keeps each deprecated suite's own reason, grouping the
// suites that share one so the same sentence is not repeated per suite.
func deprecationReasons(suites []types.CipherSuite) string {
	var (
		order   []string
		byCause = map[string][]string{}
	)
	for _, cs := range suites {
		reason := cs.DeprecatedReason
		if reason == "" {
			reason = "deprecated"
		}
		if _, ok := byCause[reason]; !ok {
			order = append(order, reason)
		}
		byCause[reason] = append(byCause[reason], cs.Name)
	}

	parts := make([]string, 0, len(order))
	for _, reason := range order {
		parts = append(parts, strings.Join(byCause[reason], ", ")+": "+reason+".")
	}
	return strings.Join(parts, " ")
}

func containsAny(s string, substrs ...string) bool {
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
