package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
)

// TestNoScanOutputHoldsAMark runs whole scans of two servers on this machine, in
// every format. The marks of sanitize.LogText stand in the names of the first
// certificate, in the error about the second, in the name of the policy, in the
// value of --sni, and in the names of the policy file, the targets file and the
// report.
//
// It fails when main.go prints policyFile, targetsFile, outputFile, sni or the
// error of a target to stderr as it is.
func TestNoScanOutputHoldsAMark(t *testing.T) {
	const given = "::a ##vso[a]b"
	const blank, escaped = "## vso[a]b", `\u0023\u0023vso[a]b`

	server := serveNamed(t, given)
	// No client can read the URI in this certificate, so its target is reported as
	// not scanned, with an error that quotes the URI.
	unreadable := serveNamed(t, given, &url.URL{Opaque: given})
	failed := executeCLI(t, unreadable)
	if !strings.Contains(failed.stderr, blank) {
		t.Fatalf("the error does not quote the URI of the certificate:\n%s", failed.stderr)
	}
	if out := failed.stdout + failed.stderr; sanitize.LogText(out) != out {
		t.Errorf("what is printed about one target that was not scanned holds a mark:\n%s", out)
	}
	policy := writeTestFile(t, "##vso[a]b.yaml", "name: '"+given+"'\nrules:\n  quantum:\n    minQuantumScore: 100\n")
	targets := writeTestFile(t, "##vso[a]b.txt", server+"\n"+unreadable+"\n")

	for _, format := range supportedFormats {
		shown := escaped
		if format == "text" || format == "html" {
			shown = blank
		}
		t.Run(format, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "##vso[a]b")
			one := executeCLI(t, "--sni", given, "--format", format, "--policy-file", policy, server)
			two := executeCLI(t, "--sni", given, "--format", format, "--policy-file", policy, "--targets", targets, "--output", path)
			written, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for name, report := range map[string]string{"one target": one.stdout, "two targets, in a file": string(written)} {
				if sanitize.LogText(report) != report {
					t.Errorf("%s: the report holds a mark:\n%s", name, report)
				}
				if !strings.Contains(report, shown) {
					t.Errorf("%s: the report does not show %q, so none of the names reached it", name, shown)
				}
			}
			if out := one.stderr + two.stdout + two.stderr; sanitize.LogText(out) != out {
				t.Errorf("what is printed beside the reports holds a mark:\n%s", out)
			}
		})
	}
}

// serveNamed serves TLS on this machine until the test ends, with a certificate
// whose subject holds name and which lists uris, and returns the address.
func serveNamed(t *testing.T, name string, uris ...*url.URL) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name, Organization: []string{name}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.(*tls.Conn).HandshakeContext(t.Context())
			}()
		}
	}()
	return listener.Addr().String()
}
