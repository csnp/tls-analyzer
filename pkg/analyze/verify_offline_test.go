package analyze_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/csnp/qramm-tls-analyzer/pkg/analyze"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// A scan given Dial or Addresses must make no network request of its own, and
// verifying the certificate chain is the one step that could. With no root
// pool, x509 hands verification to the operating system's verifier on macOS
// and Windows, and those verifiers can fetch a missing intermediate from the
// leaf's Authority Information Access URL, or check revocation at its OCSP or
// CRL URL, over the network and outside Dial. A server chooses those URLs, so
// a scan pinned to a checked address could still be sent to an internal one.
//
// The server here presents a leaf whose issuer it does not send, with every
// URL in the leaf pointing at a local HTTP server that counts requests. The
// test fails if that server is asked for anything.
//
// The mutant it is written to catch: chain verification with nil Roots, or
// with x509.SystemCertPool, on a pinned scan. On darwin that was observed to
// fetch a URL from the certificate before the fix. On Linux, Go's own verifier
// fetches nothing, so there the test guards against a verifier that would.

// issue signs a certificate from template with parent and parentKey, or self
// signs it when parent is nil.
func issue(t *testing.T, template, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	if parent == nil {
		parent, parentKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return cert, key
}

func TestAPinnedScanFetchesNoURLFromTheCertificate(t *testing.T) {
	var fetched atomic.Int64
	urls := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(urls.Close)

	now := time.Now()
	root, rootKey := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "offline test root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, nil)
	intermediate, intermediateKey := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "offline test intermediate"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		IssuingCertificateURL: []string{urls.URL + "/root.cer"},
	}, root, rootKey)
	leaf, leafKey := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "offline.test"},
		DNSNames:  []string{"offline.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: []string{urls.URL + "/intermediate.cer"},
		OCSPServer:            []string{urls.URL + "/ocsp"},
		CRLDistributionPoints: []string{urls.URL + "/leaf.crl"},
	}, intermediate, intermediateKey)
	rootPool := x509.NewCertPool()
	rootPool.AddCert(root)
	platform := runtime.GOOS == "darwin" || runtime.GOOS == "ios" || runtime.GOOS == "windows"

	cases := []struct {
		name  string
		chain [][]byte
		roots *x509.CertPool
		want  types.CheckResult
	}{
		{
			// The issuer is not sent and the system store does not hold the
			// root. Where the system verifier could fetch, the chain is not
			// verified at all.
			name:  "leaf alone, system roots",
			chain: [][]byte{leaf.Raw},
			want: map[bool]types.CheckResult{
				true: types.CheckNotPerformed, false: types.CheckFailed,
			}[platform],
		},
		{
			name:  "leaf alone, given roots",
			chain: [][]byte{leaf.Raw},
			roots: rootPool,
			want:  types.CheckFailed,
		},
		{
			name:  "leaf and intermediate, given roots",
			chain: [][]byte{leaf.Raw, intermediate.Raw},
			roots: rootPool,
			want:  types.CheckPassed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := fetched.Load()
			result := scanPinned(t, tls.Certificate{Certificate: tc.chain, PrivateKey: leafKey, Leaf: leaf}, tc.roots)

			// A verifier that fetches in the background may still be on its way.
			time.Sleep(200 * time.Millisecond)
			if n := fetched.Load() - before; n > 0 {
				t.Errorf("verifying the chain of a pinned scan made %d requests to URLs in the "+
					"certificate, outside the dial function", n)
			}
			if result.Certificate == nil {
				t.Fatal("no certificate in the result")
			}
			if got := result.Certificate.ChainTrust; got != tc.want {
				t.Errorf("chainTrust is %q (%s), want %q", got, result.Certificate.ChainTrustReason, tc.want)
			}
		})
	}
}

// scanPinned serves cert on 127.0.0.1 and scans it as offline.test through a
// dial function pinned to that address.
func scanPinned(t *testing.T, cert tls.Certificate, roots *x509.CertPool) *types.ScanResult {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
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
	allowed := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := analyze.Scan(ctx, "offline.test", port, analyze.Options{
		Addresses:  []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		TrustRoots: roots,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != allowed {
				t.Errorf("dial asked for %s", address)
				return nil, net.ErrClosed
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	return result
}
