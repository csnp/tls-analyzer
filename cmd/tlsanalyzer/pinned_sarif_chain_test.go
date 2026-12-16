package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// A pinned scan must not hide an untrusted chain from SARIF.
//
// On macOS and Windows a scan given --connect-to does not verify the chain
// (the system verifier can fetch certificates outside the pinned connection),
// and the grade counts that check as failed. SARIF reported nothing for it:
// pinned, a chain from a root no trust store holds produced 0 results, and
// unpinned the same server produced CERT_CHAIN_UNTRUSTED at error level. On
// Linux the pinned scan verifies the chain, so either outcome is accepted, but
// never a run that reports neither.

// startUntrustedRootServer starts a TLS server on 127.0.0.1 whose leaf, valid
// for example.com and 127.0.0.1, is issued by a root made here and held by no
// trust store. The keys stay in memory.
func startUntrustedRootServer(t *testing.T) int {
	t.Helper()
	return startUntrustedRootServerWith(t, nil)
}

// startUntrustedRootServerWith is startUntrustedRootServer with configure
// applied to the server's TLS configuration before it starts.
func startUntrustedRootServerWith(t *testing.T, configure func(*tls.Config)) int {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Untrusted Test Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "example.com"},
		DNSNames: []string{"example.com"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{leafDER, rootDER}, PrivateKey: leafKey,
	}}}
	if configure != nil {
		configure(server.TLS)
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().(*net.TCPAddr).Port
}

func chainResultLevels(t *testing.T, args ...string) (map[string]string, string) {
	t.Helper()
	sarif := executeCLI(t, append(args, "--format", "sarif")...)
	if sarif.err != nil {
		t.Fatalf("SARIF scan %v failed: %v", args, sarif.err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarif.stdout), &log); err != nil || len(log.Runs) != 1 {
		t.Fatalf("SARIF of %v is not one run: %v", args, err)
	}
	levels := map[string]string{}
	for _, r := range log.Runs[0].Results {
		levels[r.RuleID] = r.Level
	}

	js := executeCLI(t, append(args, "--format", "json")...)
	if js.err != nil {
		t.Fatalf("JSON scan %v failed: %v", args, js.err)
	}
	var report struct {
		Certificate struct {
			ChainTrust string `json:"chainTrust"`
		} `json:"certificate"`
	}
	if err := json.Unmarshal([]byte(js.stdout), &report); err != nil {
		t.Fatal(err)
	}
	return levels, report.Certificate.ChainTrust
}

func TestPinnedSARIFReportsTheChainCheckEitherWay(t *testing.T) {
	port := startUntrustedRootServer(t)

	// Unpinned: the address is the target, and the leaf is valid for
	// 127.0.0.1, so only the chain is in question.
	unpinned, trust := chainResultLevels(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if trust != "failed" || unpinned["CERT_CHAIN_UNTRUSTED"] != "error" {
		t.Fatalf("unpinned control: chain trust %q, SARIF %v; want failed and CERT_CHAIN_UNTRUSTED at error",
			trust, unpinned)
	}

	// Pinned to the same server under the name the leaf is valid for.
	pinned, trust := chainResultLevels(t, net.JoinHostPort("example.com", strconv.Itoa(port)),
		"--connect-to", "127.0.0.1")
	switch trust {
	case "notPerformed":
		if pinned["CERT_CHAIN_NOT_VERIFIED"] != "error" {
			t.Errorf("pinned scan did not verify the chain and SARIF does not report it at error: %v", pinned)
		}
		if _, ok := pinned["CERT_CHAIN_UNTRUSTED"]; ok {
			t.Errorf("pinned scan reports a chain it did not verify as untrusted: %v", pinned)
		}
	case "failed":
		if pinned["CERT_CHAIN_UNTRUSTED"] != "error" {
			t.Errorf("pinned scan failed the chain and SARIF does not report it: %v", pinned)
		}
	default:
		t.Errorf("pinned scan reports chain trust %q for a root no trust store holds", trust)
	}
}
