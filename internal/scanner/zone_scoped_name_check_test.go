package scanner

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// The tests in this file are the reproduction of "a zone-scoped IPv6 target
// fails the certificate name check even with a matching IP SAN". A zone, such
// as %lo0 in fe80::1%lo0, names an interface of the scanning host. A
// link-local address cannot be reached without one, but the zone is not part
// of the address and no certificate can carry it. VerifyHostname does not
// remove it: given fe80::1%lo0 it reads a DNS name, so the certificate's IP
// SANs are never consulted.
//
// Removing the withoutZone call from verifyCertificateName, so VerifyHostname
// is handed the name with its zone as it was before these tests, kills both.
// Comparing the --sni value with the host as given, zones included, in the
// condition for the warning about an --sni split kills the two --sni cases of
// the second.

// TestTheNameCheckReadsAZoneScopedAddressAsItsAddress states the verdicts
// directly, as TestVerifyCertificateNameMatchingRules does, for a certificate
// whose only SAN is the IP address fe80::1.
func TestTheNameCheckReadsAZoneScopedAddressAsItsAddress(t *testing.T) {
	notBefore, notAfter := validFrom()
	iss := issueLeaf(t, nil, []net.IP{net.ParseIP("fe80::1")}, notBefore, notAfter)

	cases := []struct {
		name        string
		requested   string
		wantName    string
		wantMatched bool
		wantReason  string
	}{
		{
			name:        "the certificate's address with a zone",
			requested:   "fe80::1%lo0",
			wantName:    "fe80::1",
			wantMatched: true,
		},
		{
			// Only --sni can give brackets, which VerifyHostname accepts around
			// an address; a target loses them in CheckTarget.
			name:        "the certificate's address with a zone, in brackets",
			requested:   "[fe80::1%en0]",
			wantName:    "[fe80::1]",
			wantMatched: true,
		},
		{
			name:       "another address with a zone",
			requested:  "fe80::2%lo0",
			wantName:   "fe80::2",
			wantReason: "fe80::1",
		},
		{
			name:        "the certificate's address without a zone",
			requested:   "fe80::1",
			wantName:    "fe80::1",
			wantMatched: true,
		},
		{
			name:      "a name that is not an address keeps its % text",
			requested: "localhost%lo0",
			wantName:  "localhost%lo0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed := &types.Certificate{}
			verifyCertificateName(iss.leaf, parsed, tc.requested)

			want := types.CheckFailed
			if tc.wantMatched {
				want = types.CheckPassed
			}
			if parsed.NameMatch != want {
				t.Errorf("requested %q: NameMatch = %q (%s), want %q",
					tc.requested, parsed.NameMatch, parsed.NameMismatchReason, want)
			}
			if parsed.RequestedName != tc.wantName {
				t.Errorf("requested %q: RequestedName = %q, want %q. The verdict, the finding "+
					"and its remediation all name RequestedName, and no certificate can carry a zone",
					tc.requested, parsed.RequestedName, tc.wantName)
			}
			if tc.wantReason != "" && !strings.Contains(parsed.NameMismatchReason, tc.wantReason) {
				t.Errorf("requested %q: NameMismatchReason = %q, want it to name the IP SAN %s, "+
					"which shows the IP SANs were consulted",
					tc.requested, parsed.NameMismatchReason, tc.wantReason)
			}
		})
	}
}

// TestAZoneScopedTargetIsCheckedAgainstTheIPSANOfItsAddress scans a server
// whose certificate's only SAN is the IP address it listens on, ::1, and asks
// for that address with a zone: in the target, in --sni, and in the target
// with --sni naming the address without one.
//
// The server listens on ::1 rather than on a link-local address, so the test
// opens nothing beyond the loopback address, and the zone is the name of the
// loopback interface. CheckTarget keeps a zone on ::1 as it does on fe80::1,
// and the scan hands the zoned address to the dial and to the name check the
// same way. macOS connects to ::1 with the zone lo0; where a machine refuses
// the zone on that address, the cases that dial it are skipped, since they
// then reach no server.
func TestAZoneScopedTargetIsCheckedAgainstTheIPSANOfItsAddress(t *testing.T) {
	zone := loopbackInterfaceName(t)

	notBefore, notAfter := validFrom()
	iss := issueLeaf(t, nil, []net.IP{net.IPv6loopback}, notBefore, notAfter)

	ln, err := tls.Listen("tcp", "[::1]:0", &tls.Config{Certificates: []tls.Certificate{iss.serving}})
	if err != nil {
		t.Skipf("cannot listen on ::1: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.HandshakeContext(context.Background())
				}
			}(conn)
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split listener address: %v", err)
	}
	zoned := "::1%" + zone

	cases := []struct {
		name       string
		host       string
		sni        string
		zoneOnDial bool
	}{
		{name: "the zone in the target", host: zoned, zoneOnDial: true},
		{name: "the zone in --sni", host: "::1", sni: zoned},
		{name: "the zone in the target and --sni without it", host: zoned, sni: "::1", zoneOnDial: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := net.JoinHostPort(tc.host, port)
			if tc.zoneOnDial {
				conn, err := net.DialTimeout("tcp", target, 5*time.Second)
				if err != nil {
					t.Skipf("this machine does not connect to %s: %v", target, err)
				}
				_ = conn.Close()
			}

			cfg := localScanConfig()
			cfg.TrustRoots = iss.roots
			cfg.SNI = tc.sni

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			result, err := New(cfg).Scan(ctx, target)
			if err != nil {
				t.Fatalf("scan %s: %v", target, err)
			}
			if result.Host != tc.host {
				t.Errorf("the report names host %q; want %q", result.Host, tc.host)
			}

			// The name checked is the target's address either way, so there is
			// no split between the target and the name the checks answer for.
			for _, w := range result.ScanWarnings {
				if contains(w, "--sni requested the certificate for") {
					t.Errorf("warned of an --sni split for one address with and without a zone: %q", w)
				}
			}

			cert := result.Certificate
			if cert == nil {
				t.Fatal("scan returned no certificate, so the name check cannot be asserted")
			}
			if cert.NameMatch != types.CheckPassed {
				t.Errorf("NameMatch = %q (%s), want %q: the certificate's only SAN is ::1, "+
					"the address asked for", cert.NameMatch, cert.NameMismatchReason, types.CheckPassed)
			}
			if cert.RequestedName != "::1" {
				t.Errorf("RequestedName = %q, want %q", cert.RequestedName, "::1")
			}
			if v := findVulnerability(result, "CERT_NAME_MISMATCH"); v != nil {
				t.Errorf("CERT_NAME_MISMATCH raised for a certificate valid for the address: %s",
					v.Description)
			}
			if f := certificateFactor(t, result); f.Score == 0 {
				t.Errorf("Certificate factor = %d/%d (%q), want above 0: the certificate is "+
					"current, valid for the address and chains to the supplied root",
					f.Score, f.MaxScore, f.Details)
			}
		})
	}
}

// loopbackInterfaceName returns the name of an up loopback interface that
// CheckTarget keeps as a zone, such as lo0.
func loopbackInterfaceName(t *testing.T) string {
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
	t.Skip("no loopback interface here has a name CheckTarget keeps as a zone")
	return ""
}
