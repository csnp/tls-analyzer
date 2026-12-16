package analyze_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/csnp/qramm-tls-analyzer/pkg/analyze"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// A pinned scan on macOS or Windows does not verify the certificate chain, and
// the grade counted the check that did not run as passed: a chain no trust
// store holds graded A (86/100) pinned and D (46/100) unpinned. A scan that
// could not look must never grade above one that did.
//
// The server here presents a leaf and the root that issued it, and no trust
// store holds that root. The same server is scanned twice, once pinned to its
// address and once without, and the pinned grade must not exceed the unpinned
// one. On Linux both scans verify the chain and fail it; on macOS and Windows
// the pinned scan does not verify it, which is the case this test exists for.
//
// The mutant it is written to catch: scoreCertificate zeroing the dimension
// only on CheckFailed, so a not-performed chain check scores 25 of 25. With
// that restored, the pinned scan on darwin graded A 91 against D 51.
func TestAPinnedScanNeverGradesAboveAnUnpinnedOne(t *testing.T) {
	now := time.Now()
	root, rootKey := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "untrusted test root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, nil)
	leaf, leafKey := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   now.Add(-time.Hour), NotAfter: now.Add(200 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, root, rootKey)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{leaf.Raw, root.Raw}, PrivateKey: leafKey, Leaf: leaf,
	}}})
	if err != nil {
		t.Fatalf("listen: %v", err)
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
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	scan := func(opts analyze.Options) *types.ScanResult {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		result, err := analyze.ScanTarget(ctx, target, opts)
		if err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		if result.Certificate == nil {
			t.Fatal("no certificate in the result")
		}
		return result
	}

	unpinned := scan(analyze.Options{})
	pinned := scan(analyze.Options{Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})

	// The unpinned scan verifies the chain on every system and must fail it,
	// or the comparison below proves nothing.
	if got := unpinned.Certificate.ChainTrust; got != types.CheckFailed {
		t.Fatalf("unpinned chainTrust is %q (%s), want %q: the root is in no trust store",
			got, unpinned.Certificate.ChainTrustReason, types.CheckFailed)
	}

	platform := runtime.GOOS == "darwin" || runtime.GOOS == "ios" || runtime.GOOS == "windows"
	if platform {
		if got := pinned.Certificate.ChainTrust; got != types.CheckNotPerformed {
			t.Fatalf("pinned chainTrust is %q, want %q on %s", got, types.CheckNotPerformed, runtime.GOOS)
		}
		if !slices.Contains(pinned.Grade.UnverifiedChecks, "certificate chain trust") {
			t.Errorf("the pinned grade does not name the chain check as not run: %v",
				pinned.Grade.UnverifiedChecks)
		}
	} else if got := pinned.Certificate.ChainTrust; got != types.CheckFailed {
		t.Fatalf("pinned chainTrust is %q, want %q on %s", got, types.CheckFailed, runtime.GOOS)
	}

	t.Logf("%s: unpinned %s (%d/100), pinned %s (%d/100)", runtime.GOOS,
		unpinned.Grade.Letter, unpinned.Grade.Score, pinned.Grade.Letter, pinned.Grade.Score)
	if pinned.Grade.Score > unpinned.Grade.Score {
		t.Errorf("the pinned scan graded %s (%d/100) and the unpinned scan %s (%d/100): a scan "+
			"that did not verify the chain graded above one that verified it and found it untrusted",
			pinned.Grade.Letter, pinned.Grade.Score, unpinned.Grade.Letter, unpinned.Grade.Score)
	}
	for _, f := range pinned.Grade.Factors {
		if f.Category == "Certificate" && f.Score > 0 {
			t.Errorf("the pinned certificate dimension scored %d/%d for a chain nothing verified",
				f.Score, f.MaxScore)
		}
	}
}
