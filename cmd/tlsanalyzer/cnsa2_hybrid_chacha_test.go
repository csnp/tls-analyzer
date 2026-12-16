package main

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
)

// A server negotiating X25519MLKEM768 and accepting ChaCha20-Poly1305 is
// post-quantum ready and not CNSA 2.0 compliant. Until 0.5.0 the CNSA 2.0
// section listed both as approved and the New NSS Systems milestone as met:
// the symmetric check approved any cipher of 256 bits or more, and the key
// exchange list approved ML-KEM-768 and the hybrid groups built on it.
func TestAHybridChaChaServerIsNotCNSA2Approved(t *testing.T) {
	port := startUntrustedRootServerWith(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
		// TLS 1.2 suites are probed one at a time, so this is the ChaCha20
		// suite the server accepts. Go chooses the TLS 1.3 suite itself.
		c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}
	})
	run := executeCLI(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), "--format", "json")
	if run.err != nil {
		t.Fatalf("scan failed: %v", run.err)
	}
	var report struct {
		KeyExchanges []struct {
			Name       string `json:"name"`
			Negotiated bool   `json:"negotiated"`
		} `json:"keyExchanges"`
		Grade struct {
			QuantumGrade string `json:"quantumGrade"`
		} `json:"grade"`
		CNSA2Timeline struct {
			Milestones []struct {
				Name   string `json:"name"`
				Status string `json:"status"`
			} `json:"milestones"`
			Findings []struct {
				Category  string `json:"category"`
				Algorithm string `json:"algorithm"`
				Status    string `json:"status"`
			} `json:"findings"`
		} `json:"cnsa2Timeline"`
	}
	if err := json.Unmarshal([]byte(run.stdout), &report); err != nil {
		t.Fatal(err)
	}

	// The fixture has to negotiate the hybrid group and accept ChaCha20, or the
	// assertions below hold for the wrong reason.
	sawHybrid, sawChaCha := false, false
	for _, ke := range report.KeyExchanges {
		if ke.Name == "X25519MLKEM768" && ke.Negotiated {
			sawHybrid = true
		}
	}
	for _, f := range report.CNSA2Timeline.Findings {
		if strings.Contains(f.Algorithm, "ChaCha20") {
			sawChaCha = true
		}
		if (strings.Contains(f.Algorithm, "ChaCha20") || strings.Contains(f.Algorithm, "MLKEM")) &&
			f.Status == "approved" {
			t.Errorf("CNSA 2.0 section reports %s %s as approved", f.Category, f.Algorithm)
		}
	}
	if !sawHybrid || !sawChaCha {
		t.Fatalf("fixture: negotiated X25519MLKEM768 %v, ChaCha20 finding %v", sawHybrid, sawChaCha)
	}
	for _, m := range report.CNSA2Timeline.Milestones {
		if m.Name == "New NSS Systems" && m.Status == "compliant" {
			t.Error("the New NSS Systems milestone is met by X25519MLKEM768 and ChaCha20")
		}
	}
	// Post-quantum ready is a separate verdict and stays.
	if report.Grade.QuantumGrade != "Q" {
		t.Errorf("quantum grade %q, want Q for a hybrid ML-KEM group", report.Grade.QuantumGrade)
	}
}
