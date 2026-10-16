package scanner

import (
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// These tests read findings through their JSON form rather than through struct
// fields, so they compile against a build that has no affected or verify field
// and fail at runtime on what is missing, which is what makes them red-first.

// findingJSON decodes one finding into a generic map, the shape a consumer of
// the JSON report sees.
func findingJSON(t *testing.T, v types.Vulnerability) map[string]any {
	t.Helper()

	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshalling finding %s: %v", v.ID, err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshalling finding %s: %v", v.ID, err)
	}
	return out
}

// jsonString reads a string key from a decoded finding, empty when absent.
func jsonString(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// jsonStrings reads a string list key from a decoded finding, nil when absent.
func jsonStrings(m map[string]any, key string) []string {
	list, _ := m[key].([]any)
	var out []string
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// findingsWithPrefix returns every finding whose id is prefix or begins with
// prefix followed by an underscore, so it counts the old per-suite ids
// (NO_PFS_TLS_RSA_...) and the new single id (NO_PFS) the same way.
func findingsWithPrefix(vulns []types.Vulnerability, prefix string) []types.Vulnerability {
	var out []types.Vulnerability
	for _, v := range vulns {
		if v.ID == prefix || strings.HasPrefix(v.ID, prefix+"_") {
			out = append(out, v)
		}
	}
	return out
}

// rsaKeyExchangeSuites are the five TLS_RSA_WITH_* suites the new-user test
// found accepted by example.com, which one configuration line removes.
var rsaKeyExchangeSuites = []string{
	"TLS_RSA_WITH_AES_128_CBC_SHA",
	"TLS_RSA_WITH_AES_128_GCM_SHA256",
	"TLS_RSA_WITH_AES_256_CBC_SHA",
	"TLS_RSA_WITH_AES_256_GCM_SHA384",
	"TLS_RSA_WITH_AES_128_CBC_SHA256",
}

// parsedSuite builds a cipher suite the way the scanner does, from its name.
func parsedSuite(name string) types.CipherSuite {
	cs := types.CipherSuite{Name: name}
	parseCSComponents(&cs, name)
	return cs
}

func TestFiveRSAKeyExchangeSuitesAreOneNoForwardSecrecyFinding(t *testing.T) {
	s := New(nil)
	result := &types.ScanResult{
		Host:      "rsa.example",
		Port:      443,
		Protocols: []types.Protocol{{Version: "TLS 1.3", Supported: true}},
		CipherSuites: []types.CipherSuite{
			parsedSuite("TLS_AES_256_GCM_SHA384"),
			parsedSuite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
		},
	}
	for _, name := range rsaKeyExchangeSuites {
		result.CipherSuites = append(result.CipherSuites, parsedSuite(name))
	}

	vulns := s.checkVulnerabilities(result)

	noPFS := findingsWithPrefix(vulns, "NO_PFS")
	if len(noPFS) != 1 {
		t.Fatalf("five suites with RSA key exchange produced %d NO_PFS findings, want exactly 1: "+
			"one configuration line causes all five, so it is one finding", len(noPFS))
	}
	if noPFS[0].ID != "NO_PFS" {
		t.Errorf("finding id is %q, want NO_PFS with no suite name in it", noPFS[0].ID)
	}
	if noPFS[0].Severity != types.SeverityMedium {
		t.Errorf("NO_PFS severity is %s, want MEDIUM, the severity the check has always had",
			noPFS[0].Severity)
	}

	affected := jsonStrings(findingJSON(t, noPFS[0]), "affected")
	got := append([]string(nil), affected...)
	want := append([]string(nil), rsaKeyExchangeSuites...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("NO_PFS affected list is %v, want every RSA key exchange suite %v", affected, want)
	}

	// The penalty arithmetic is unchanged; what changes is that the cause is
	// counted once, so it costs one MEDIUM and not five.
	_, total := vulnerabilityPenalties(noPFS)
	if total != 5 {
		t.Errorf("the forward secrecy cause carries a penalty of %d, want 5 (one MEDIUM), not 25", total)
	}
}

func TestTwoDeprecatedSuitesAreOneFindingThatKeepsBothReasons(t *testing.T) {
	s := New(nil)
	threeDES := parsedSuite("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA")
	rc4 := parsedSuite("TLS_ECDHE_RSA_WITH_RC4_128_SHA")
	if !threeDES.Deprecated || !rc4.Deprecated {
		t.Fatal("fixture suites are not marked deprecated by the parser, so this test measures nothing")
	}

	result := &types.ScanResult{
		Host:         "legacy.example",
		Port:         443,
		Protocols:    []types.Protocol{{Version: "TLS 1.2", Supported: true}},
		CipherSuites: []types.CipherSuite{threeDES, rc4},
	}

	deprecated := findingsWithPrefix(s.checkVulnerabilities(result), "DEPRECATED_CIPHER")
	if len(deprecated) != 1 {
		t.Fatalf("two deprecated suites produced %d DEPRECATED_CIPHER findings, want exactly 1",
			len(deprecated))
	}
	v := deprecated[0]
	if v.ID != "DEPRECATED_CIPHER" {
		t.Errorf("finding id is %q, want DEPRECATED_CIPHER", v.ID)
	}
	if v.Severity != types.SeverityHigh {
		t.Errorf("DEPRECATED_CIPHER severity is %s, want HIGH", v.Severity)
	}
	for _, reason := range []string{"Sweet32", "RC4 is broken"} {
		if !strings.Contains(v.Description, reason) {
			t.Errorf("the merged finding lost a suite's own reason %q: %s", reason, v.Description)
		}
	}
	affected := jsonStrings(findingJSON(t, v), "affected")
	for _, name := range []string{threeDES.Name, rc4.Name} {
		if !containsString(affected, name) {
			t.Errorf("DEPRECATED_CIPHER affected list %v is missing %s", affected, name)
		}
	}
}

func TestTwoWeakSuitesAreOneWeakCipherFinding(t *testing.T) {
	s := New(nil)
	result := &types.ScanResult{
		Host:      "weak.example",
		Port:      443,
		Protocols: []types.Protocol{{Version: "TLS 1.3", Supported: true}},
		CipherSuites: []types.CipherSuite{
			{Name: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", KeyExchange: "ECDHE", ForwardSecrecy: true, Encryption: "DES", Bits: 40},
			{Name: "TLS_RSA_WITH_DES_CBC_SHA", KeyExchange: "ECDHE", ForwardSecrecy: true, Encryption: "DES", Bits: 56},
		},
	}

	weak := findingsWithPrefix(s.checkVulnerabilities(result), "WEAK_CIPHER")
	if len(weak) != 1 {
		t.Fatalf("two suites below 128 bits produced %d WEAK_CIPHER findings, want exactly 1", len(weak))
	}
	if weak[0].ID != "WEAK_CIPHER" || weak[0].Severity != types.SeverityHigh {
		t.Errorf("got %s %s, want WEAK_CIPHER HIGH", weak[0].ID, weak[0].Severity)
	}
	if got := jsonStrings(findingJSON(t, weak[0]), "affected"); len(got) != 2 {
		t.Errorf("WEAK_CIPHER affected list is %v, want both suites", got)
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// verifyHost and verifyPort are deliberately not 443 and not example.com, so a
// Verify command that hard-codes either cannot pass.
const (
	verifyHost = "verify-target.example"
	verifyPort = 8443
)

// everyFindingResults returns one result per arm of checkVulnerabilities, keyed
// by a label, each triggering the finding named in the key's prefix.
func everyFindingResults() map[string]*types.ScanResult {
	base := func() *types.ScanResult {
		return &types.ScanResult{
			Host:      verifyHost,
			Port:      verifyPort,
			Protocols: []types.Protocol{{Version: "TLS 1.3", Supported: true}},
		}
	}
	withProtocol := func(version string) *types.ScanResult {
		r := base()
		r.Protocols = append(r.Protocols, types.Protocol{Version: version, Supported: true})
		return r
	}
	withSuites := func(suites ...types.CipherSuite) *types.ScanResult {
		r := base()
		r.CipherSuites = suites
		return r
	}
	withCert := func(cert types.Certificate) *types.ScanResult {
		r := base()
		if cert.PublicKeyAlgorithm == "" {
			cert.PublicKeyAlgorithm = "ECDSA"
		}
		if cert.SignatureAlgorithm == "" {
			cert.SignatureAlgorithm = "SHA256WithECDSA"
		}
		r.Certificate = &cert
		return r
	}

	noTLS13 := base()
	noTLS13.Protocols = []types.Protocol{{Version: "TLS 1.2", Supported: true}}

	return map[string]*types.ScanResult{
		"TLS10_ENABLED":      withProtocol("TLS 1.0"),
		"TLS11_ENABLED":      withProtocol("TLS 1.1"),
		"SSL3_ENABLED":       withProtocol("SSL 3.0"),
		"NO_TLS13":           noTLS13,
		"NO_PFS":             withSuites(parsedSuite("TLS_RSA_WITH_AES_128_GCM_SHA256")),
		"DEPRECATED_CIPHER":  withSuites(parsedSuite("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA")),
		"WEAK_CIPHER":        withSuites(types.CipherSuite{Name: "TLS_RSA_WITH_DES_CBC_SHA", ForwardSecrecy: true, Encryption: "DES", Bits: 56}),
		"CERT_EXPIRED":       withCert(types.Certificate{Expired: true, DaysUntilExpiry: -3}),
		"CERT_NOT_YET_VALID": withCert(types.Certificate{NotYetValid: true, DaysUntilExpiry: 400}),
		"CERT_EXPIRING":      withCert(types.Certificate{DaysUntilExpiry: 10}),
		"CERT_NAME_MISMATCH": withCert(types.Certificate{
			DaysUntilExpiry: 300, NameMatch: types.CheckFailed,
			RequestedName: verifyHost, NameMismatchReason: "certificate is valid for other.example",
		}),
		"CERT_SELF_SIGNED/untrusted": withCert(types.Certificate{
			DaysUntilExpiry: 300, IsSelfSigned: true, ChainTrust: types.CheckFailed,
			ChainTrustReason: "x509: certificate signed by unknown authority",
		}),
		"CERT_SELF_SIGNED/trusted-here": withCert(types.Certificate{
			DaysUntilExpiry: 300, IsSelfSigned: true, ChainTrust: types.CheckPassed,
		}),
		"CERT_SELF_SIGNED/not-checked": withCert(types.Certificate{
			Expired: true, IsSelfSigned: true, ChainTrust: types.CheckNotPerformed,
		}),
		"CERT_CHAIN_UNTRUSTED": withCert(types.Certificate{
			DaysUntilExpiry: 300, ChainTrust: types.CheckFailed,
			ChainTrustReason: "x509: certificate signed by unknown authority",
		}),
		"CERT_WEAK_SIG": withCert(types.Certificate{DaysUntilExpiry: 300, SignatureAlgorithm: "SHA1WithRSA"}),
		"CERT_WEAK_KEY": withCert(types.Certificate{
			DaysUntilExpiry: 300, PublicKeyAlgorithm: "RSA", PublicKeyBits: 1024,
			SignatureAlgorithm: "SHA256WithRSA",
		}),
	}
}

// protocolAndCipherIDs are the findings whose Fix is one configuration line,
// so it has to name that line for nginx and Apache httpd.
var protocolAndCipherIDs = map[string][2]string{
	"TLS10_ENABLED":     {"ssl_protocols", "SSLProtocol"},
	"TLS11_ENABLED":     {"ssl_protocols", "SSLProtocol"},
	"SSL3_ENABLED":      {"ssl_protocols", "SSLProtocol"},
	"NO_TLS13":          {"ssl_protocols", "SSLProtocol"},
	"NO_PFS":            {"ssl_ciphers", "SSLCipherSuite"},
	"DEPRECATED_CIPHER": {"ssl_ciphers", "SSLCipherSuite"},
	"WEAK_CIPHER":       {"ssl_ciphers", "SSLCipherSuite"},
}

// lettersOnly lowercases s and drops everything but letters and digits, so a
// restatement with different punctuation still compares equal.
func lettersOnly(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestEveryFindingCarriesWhatVerifyAndFix(t *testing.T) {
	s := New(nil)
	wantPrefix := "openssl s_client -connect " + verifyHost + ":8443"

	for label, result := range everyFindingResults() {
		id := strings.SplitN(label, "/", 2)[0]
		t.Run(label, func(t *testing.T) {
			var finding *types.Vulnerability
			for _, v := range s.checkVulnerabilities(result) {
				if v.ID == id {
					v := v
					finding = &v
					break
				}
			}
			if finding == nil {
				t.Fatalf("the fixture for %s did not produce that finding, so this row measures nothing", id)
			}

			decoded := findingJSON(t, *finding)
			verify := jsonString(decoded, "verify")
			expected := jsonString(decoded, "verifyExpected")
			fix := finding.Remediation

			if finding.Description == "" {
				t.Error("the finding has no description (WHAT)")
			}
			if verify == "" {
				t.Fatal("the finding has no verify command")
			}
			if !strings.HasPrefix(verify, wantPrefix+" ") {
				t.Errorf("verify does not start with %q, the target's own host and port:\n  %s",
					wantPrefix, verify)
			}
			if !strings.Contains(verify, "-servername "+verifyHost) {
				t.Errorf("verify does not send the target's own name as SNI:\n  %s", verify)
			}
			if expected == "" {
				t.Error("the finding has no plain line saying what the verify command shows")
			}
			if fix == "" {
				t.Fatal("the finding has no fix")
			}

			name := lettersOnly(finding.Name)
			for field, text := range map[string]string{"verify": verify, "fix": fix} {
				got := lettersOnly(text)
				if got == name || strings.Contains(name, got) {
					t.Errorf("%s restates the finding name %q instead of saying what to do: %q",
						field, finding.Name, text)
				}
			}

			if directives, ok := protocolAndCipherIDs[id]; ok {
				for _, want := range []string{"nginx", directives[0], "Apache httpd", directives[1]} {
					if !strings.Contains(fix, want) {
						t.Errorf("the fix for %s does not name %q: %s", id, want, fix)
					}
				}
			}
		})
	}
}

// TestTheVerifyTableCoversEveryFindingID reads the finding ids out of the
// source, so a check added later without a row above fails here instead of
// shipping without a verify command.
func TestTheVerifyTableCoversEveryFindingID(t *testing.T) {
	source, err := os.ReadFile("vulnerabilities.go")
	if err != nil {
		t.Fatalf("reading vulnerabilities.go: %v", err)
	}
	ids := regexp.MustCompile(`ID:\s+"([A-Z0-9_]+)"`).FindAllStringSubmatch(string(source), -1)
	if len(ids) < 10 {
		t.Fatalf("found only %d finding ids in vulnerabilities.go, so the pattern no longer matches the source", len(ids))
	}

	covered := map[string]bool{}
	for label := range everyFindingResults() {
		covered[strings.SplitN(label, "/", 2)[0]] = true
	}
	for _, m := range ids {
		if !covered[m[1]] {
			t.Errorf("finding id %s has no row in everyFindingResults, so nothing checks its verify and fix", m[1])
		}
	}
}

func TestVerifyUsesTheRequestedNameAndQuotesWhatTheShellWouldRead(t *testing.T) {
	result := func(host string) *types.ScanResult {
		return &types.ScanResult{
			Host:      host,
			Port:      443,
			Protocols: []types.Protocol{{Version: "TLS 1.3", Supported: true}, {Version: "TLS 1.0", Supported: true}},
		}
	}
	verifyOf := func(s *Scanner, r *types.ScanResult) string {
		for _, v := range s.checkVulnerabilities(r) {
			if v.ID == "TLS10_ENABLED" {
				return jsonString(findingJSON(t, v), "verify")
			}
		}
		t.Fatal("no TLS10_ENABLED finding")
		return ""
	}

	// --sni names the certificate the server is asked for, so the command the
	// reader runs has to ask for the same one.
	sni := New(&Config{SNI: "virtual.example", CheckVulns: true})
	if got := verifyOf(sni, result("origin.example")); !strings.Contains(got,
		"-connect origin.example:443 -servername virtual.example") {
		t.Errorf("verify with --sni does not connect to the target and ask for the SNI name:\n  %s", got)
	}

	// An IP literal is not sent as SNI by this scanner, so the command must not
	// send one either.
	if got := verifyOf(New(nil), result("192.0.2.10")); strings.Contains(got, "-servername") ||
		!strings.HasPrefix(got, "openssl s_client -connect 192.0.2.10:443 ") {
		t.Errorf("verify for an IP target should connect to it and send no SNI:\n  %s", got)
	}
	if got := verifyOf(New(nil), result("2001:db8::1")); !strings.HasPrefix(got,
		"openssl s_client -connect '[2001:db8::1]:443' ") {
		t.Errorf("verify for an IPv6 target should bracket and quote the address:\n  %s", got)
	}

	// A name the shell would interpret is quoted, so pasting the command runs
	// openssl and nothing else.
	hostile := New(&Config{SNI: "a.example;touch pwned", CheckVulns: true})
	if got := verifyOf(hostile, result("origin.example")); !strings.Contains(got,
		"-servername 'a.example;touch pwned'") {
		t.Errorf("an SNI value with shell syntax in it is not quoted:\n  %s", got)
	}
}
