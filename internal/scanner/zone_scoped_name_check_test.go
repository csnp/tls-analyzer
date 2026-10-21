package scanner

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// The tests in this file are the reproduction of "a zone-scoped IPv6 target
// fails the certificate name check even with a matching IP SAN". A target such
// as [fe80::1%lo0]:8443 reached the name check with its zone, and
// VerifyHostname does not remove one: it does not read fe80::1%lo0 as an IP
// address, so it compares the text with the DNS names without consulting the
// IP SANs. For a certificate whose only SAN is fe80::1, the check reported
// failed, with "x509: certificate is not valid for any names, but wanted to
// match fe80::1%lo0".
//
// Mutation that kills both tests: in verifyCertificateName, drop the
// withoutZone call, so the name reaches VerifyHostname and RequestedName as it
// arrives. The subtest for a name that is not an IPv6 address is the control,
// and passes either way.

// TestTheNameCheckRemovesAnIPv6Zone runs the name check itself, so it needs no
// network interface.
func TestTheNameCheckRemovesAnIPv6Zone(t *testing.T) {
	notBefore, notAfter := validFrom()

	cases := []struct {
		name          string
		dnsNames      []string
		ips           []net.IP
		requested     string
		wantMatched   bool
		wantRequested string
		wantInReason  string
		why           string
	}{
		{
			name:          "zoned address that the IP SAN covers",
			ips:           []net.IP{net.ParseIP("fe80::1")},
			requested:     "fe80::1%lo0",
			wantMatched:   true,
			wantRequested: "fe80::1",
			why:           "the zone names an interface of the scanning host, not part of the address",
		},
		{
			name:          "zoned address in the brackets --sni may carry",
			ips:           []net.IP{net.ParseIP("fe80::1")},
			requested:     "[fe80::1%lo0]",
			wantMatched:   true,
			wantRequested: "[fe80::1]",
			why:           "VerifyHostname accepts an address in brackets, so only the zone is removed",
		},
		{
			name:          "zoned address that the IP SAN does not cover",
			ips:           []net.IP{net.ParseIP("fe80::2")},
			requested:     "fe80::1%lo0",
			wantRequested: "fe80::1",
			wantInReason:  "fe80::2",
			why:           "the reason lists the IP SANs only when the name is read as an address",
		},
		{
			name:          "a name that is not an IPv6 address keeps its %",
			dnsNames:      []string{"example.com"},
			requested:     "example.com%lo0",
			wantRequested: "example.com%lo0",
			why:           "only an IPv6 address has a zone",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			iss := issueLeaf(t, tc.dnsNames, tc.ips, notBefore, notAfter)
			parsed := &types.Certificate{}
			verifyCertificateName(iss.leaf, parsed, tc.requested)

			want := types.CheckFailed
			if tc.wantMatched {
				want = types.CheckPassed
			}
			if parsed.NameMatch != want {
				t.Fatalf("presented %v/%v requested %q: NameMatch = %q (%s), want %q (%s)",
					tc.dnsNames, tc.ips, tc.requested, parsed.NameMatch,
					parsed.NameMismatchReason, want, tc.why)
			}
			if parsed.RequestedName != tc.wantRequested {
				t.Fatalf("requested %q: RequestedName = %q, want %q (%s)",
					tc.requested, parsed.RequestedName, tc.wantRequested, tc.why)
			}
			if !strings.Contains(parsed.NameMismatchReason, tc.wantInReason) {
				t.Fatalf("requested %q: NameMismatchReason = %q, want it to contain %q (%s)",
					tc.requested, parsed.NameMismatchReason, tc.wantInReason, tc.why)
			}
		})
	}
}

// TestAZoneScopedTargetMatchesTheIPSANOfItsAddress scans a server whose
// certificate's only SAN is ::1 through the target [::1%<loopback>], with the
// certificate's CA as the trust roots, so the name check is the one verdict
// that can fail. The listener is on ::1, and the zone is the name of the
// loopback interface, such as lo0.
func TestAZoneScopedTargetMatchesTheIPSANOfItsAddress(t *testing.T) {
	zone := loopbackZone(t)
	notBefore, notAfter := validFrom()
	iss := issueLeaf(t, nil, []net.IP{net.IPv6loopback}, notBefore, notAfter)
	port := serveOn(t, net.IPv6loopback, &tls.Config{Certificates: []tls.Certificate{iss.serving}})

	cfg := localScanConfig()
	cfg.TrustRoots = iss.roots
	host := "::1%" + zone
	result := scanLocal(t, cfg, host, port)

	if result.Host != host {
		t.Errorf("the report names host %q; want %q, with its zone", result.Host, host)
	}
	cert := result.Certificate
	if cert.NameMatch != types.CheckPassed {
		t.Fatalf("NameMatch = %q (%s), want %q for target [%s]:%d and a certificate whose "+
			"only SAN is ::1", cert.NameMatch, cert.NameMismatchReason, types.CheckPassed, host, port)
	}
	if cert.RequestedName != "::1" {
		t.Errorf("RequestedName = %q, want %q: the name check is about the address, which "+
			"carries no zone", cert.RequestedName, "::1")
	}
	if v := findVulnerability(result, "CERT_NAME_MISMATCH"); v != nil {
		t.Errorf("CERT_NAME_MISMATCH raised for a certificate valid for the scanned address: %s",
			v.Description)
	}
	if f := certificateFactor(t, result); f.Score == 0 {
		t.Errorf("Certificate factor = %d/%d (%q), want more than 0 for a current certificate "+
			"that is valid for the address and chains to the configured root",
			f.Score, f.MaxScore, f.Details)
	}
}

// loopbackZone returns the name of an up loopback interface that the target
// check keeps as a zone, such as lo0. The test is skipped where there is none.
func loopbackZone(t *testing.T) string {
	t.Helper()

	interfaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("cannot list network interfaces: %v", err)
	}
	for _, ifc := range interfaces {
		if ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagLoopback != 0 && isZone(ifc.Name) {
			return ifc.Name
		}
	}
	t.Skip("no loopback interface here has a name the target check keeps as a zone")
	return ""
}
