package main

import (
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The command scans through pkg/analyze, the package other Go programs
// import, and --connect-to pins the address its connections go to. These tests
// hold the JSON report to the shape the command printed for the same local
// server before it moved onto pkg/analyze, and --connect-to to its two
// promises: no lookup of the host name, and the host name still sent as the
// SNI and named in the report.

// startLocalTLSServer starts a TLS server on 127.0.0.1 and returns its port.
func startLocalTLSServer(t *testing.T) int {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().(*net.TCPAddr).Port
}

// keysOf returns the keys of the JSON object at key in m, or of m when key is
// empty, sorted.
func keysOf(t *testing.T, m map[string]any, key string) []string {
	t.Helper()
	if key != "" {
		inner, ok := m[key].(map[string]any)
		if !ok {
			t.Fatalf("the report has no object %q", key)
		}
		m = inner
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// reportShape lists the keys the build before pkg/analyze (f6d6238) printed
// with --format json for a local httptest TLS server: the top level, and the
// objects a caller reading the quantum fields depends on.
var reportShape = map[string][]string{
	"": {"target", "host", "port", "ip", "timestamp", "duration", "protocols", "cipherSuites",
		"keyExchanges", "certificate", "vulnerabilities", "quantumRisk", "grade", "recommendations",
		"cnsa2Timeline", "scanWarnings", "scannerVersion"},
	"grade": {"letter", "score", "quantumGrade", "factors", "dimensionScore", "dimensionPoints",
		"dimensionMaxPoints", "vulnerabilityPenalty", "penalties", "vulnerabilitiesAssessed"},
	"quantumRisk": {"assessed", "score", "level", "keyExchangeRisk", "certificateRisk",
		"hybridPqcReady", "fullPqcReady", "hndlRisk", "timeToAction", "details"},
	"certificate": {"subject", "issuer", "serialNumber", "notBefore", "notAfter",
		"signatureAlgorithm", "publicKeyAlgorithm", "publicKeyBits", "keyUsage", "extKeyUsage",
		"subjectAltNames", "isCA", "isSelfSigned", "quantumSafe", "daysUntilExpiry", "expired",
		"fingerprints", "requestedName", "nameMatch", "chainTrust", "chainTrustReason"},
	"cnsa2Timeline": {"assessmentDate", "scope", "milestones", "timelineScore", "currentPhase",
		"daysToNextDeadline", "nextAction", "findings"},
}

func TestTheJSONReportOfALocalServerKeepsItsShape(t *testing.T) {
	port := startLocalTLSServer(t)
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	run := executeCLI(t, target, "--format", "json")
	if run.err != nil {
		t.Fatalf("scan of a local TLS server failed: %v", run.err)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(run.stdout), &report); err != nil {
		t.Fatalf("the report is not one JSON object: %v", err)
	}

	for key, want := range reportShape {
		want = slices.Clone(want)
		sort.Strings(want)
		if got := keysOf(t, report, key); !slices.Equal(got, want) {
			t.Errorf("keys of %q changed:\n got  %v\n want %v", key, got, want)
		}
	}
	if report["target"] != target || report["ip"] != "127.0.0.1" {
		t.Errorf("report names target %v at %v, want %s at 127.0.0.1", report["target"], report["ip"], target)
	}
}

func TestConnectToScansTheAddressAndKeepsTheHostName(t *testing.T) {
	recorder := installLookupRecorder(t, nil)
	port := startLocalTLSServer(t)
	const name = "connect-to-test.invalid"
	target := net.JoinHostPort(name, strconv.Itoa(port))

	run := executeCLI(t, target, "--connect-to", "127.0.0.1", "--format", "json")
	if run.err != nil {
		t.Fatalf("scan with --connect-to failed: %v", run.err)
	}
	if names := recorder.calls(); len(names) > 0 {
		t.Errorf("--connect-to still looked up %d names", len(names))
	}

	var report struct {
		Target      string `json:"target"`
		Host        string `json:"host"`
		IP          string `json:"ip"`
		Certificate struct {
			RequestedName string `json:"requestedName"`
		} `json:"certificate"`
		Grade struct {
			QuantumGrade string `json:"quantumGrade"`
		} `json:"grade"`
		QuantumRisk struct {
			Assessed bool `json:"assessed"`
		} `json:"quantumRisk"`
	}
	if err := json.Unmarshal([]byte(run.stdout), &report); err != nil {
		t.Fatalf("the report is not one JSON object: %v", err)
	}
	if report.Target != target || report.Host != name {
		t.Errorf("report names target %q host %q, want %q and %q", report.Target, report.Host, target, name)
	}
	if report.IP != "127.0.0.1" {
		t.Errorf("report ip is %q, want the --connect-to address", report.IP)
	}
	if report.Certificate.RequestedName != name {
		t.Errorf("the name sent was %q, want the host name %q", report.Certificate.RequestedName, name)
	}
	if report.Grade.QuantumGrade == "" || !report.QuantumRisk.Assessed {
		t.Error("the report has no quantum grade or assessment")
	}
}

func TestConnectToWithSNISendsTheSNI(t *testing.T) {
	installLookupRecorder(t, nil)
	port := startLocalTLSServer(t)
	target := net.JoinHostPort("connect-to-test.invalid", strconv.Itoa(port))

	run := executeCLI(t, target, "--connect-to", "127.0.0.1", "--sni", "example.com", "--format", "json")
	if run.err != nil {
		t.Fatalf("scan with --connect-to and --sni failed: %v", run.err)
	}
	var report struct {
		Certificate struct {
			RequestedName string `json:"requestedName"`
		} `json:"certificate"`
	}
	if err := json.Unmarshal([]byte(run.stdout), &report); err != nil {
		t.Fatalf("the report is not one JSON object: %v", err)
	}
	if report.Certificate.RequestedName != "example.com" {
		t.Errorf("the name sent was %q, want the --sni value", report.Certificate.RequestedName)
	}
}

func TestConnectToRefusesWhatIsNotOneAddress(t *testing.T) {
	recorder := installLookupRecorder(t, nil)

	for _, value := range []string{"not-an-address", "[127.0.0.1]", "127.0.0.1:443", "[::1]", "::1%bad zone"} {
		run := executeCLI(t, "connect-to-test.invalid", "--connect-to", value)
		if run.err == nil || !strings.Contains(run.err.Error(), "--connect-to: not an IP address") {
			t.Errorf("--connect-to %q was not refused as not an address: %v", value, run.err)
		}
		if run.err != nil && strings.Contains(run.err.Error(), value) {
			t.Errorf("the refusal of --connect-to %q quotes the value", value)
		}
	}

	targets := writeTargetsFile(t, []string{"a.example", "b.example"})
	run := executeCLI(t, "--targets", targets, "--connect-to", "127.0.0.1")
	if run.err == nil || !strings.Contains(run.err.Error(), "takes one target") {
		t.Errorf("--connect-to with two targets was not refused: %v", run.err)
	}

	if names := recorder.calls(); len(names) > 0 {
		t.Errorf("a refused --connect-to still looked up %d names", len(names))
	}
}

// "--connect-to """, often an unset shell variable, fell back to a name
// lookup without a word. An empty value given on purpose is refused, and
// nothing is looked up. Observed to fail with the Changed check removed: the
// scan looked up connect-to-test.invalid.
func TestConnectToRefusesAnEmptyValue(t *testing.T) {
	recorder := installLookupRecorder(t, nil)

	for _, args := range [][]string{
		{"connect-to-test.invalid", "--connect-to", ""},
		{"connect-to-test.invalid", "--connect-to="},
	} {
		run := executeCLI(t, args...)
		if run.err == nil || !strings.Contains(run.err.Error(), "--connect-to: the value is empty") {
			t.Errorf("%q was not refused as empty: %v", args, run.err)
		}
	}
	if names := recorder.calls(); len(names) > 0 {
		t.Errorf("an empty --connect-to still looked up %d names: %v", len(names), names)
	}
}
