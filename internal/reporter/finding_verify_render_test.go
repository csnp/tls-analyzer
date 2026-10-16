package reporter

import (
	"bytes"
	"encoding/json"
	"html"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// The result here is decoded from a JSON document rather than built from struct
// fields, so the test compiles against a build without the affected and verify
// fields and fails at runtime on what each format leaves out. Decoding it also
// makes the JSON test below a real round trip: document in, report out.

const (
	findingVerify = "openssl s_client -connect example.com:443 -servername example.com " +
		"-no_tls1_3 -cipher kRSA </dev/null"
	findingVerifyExpected = `Prints "Cipher is" and a suite name now, and "Cipher is (NONE)" ` +
		"once RSA key exchange is removed."
	findingFix = `nginx: "ssl_ciphers HIGH:!aNULL:!MD5:!kRSA;". Apache httpd: ` +
		`"SSLCipherSuite HIGH:!aNULL:!MD5:!kRSA".`
)

var findingAffected = []string{"TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_GCM_SHA384"}

func resultWithVerifiableFinding(t *testing.T) *types.ScanResult {
	t.Helper()

	doc := map[string]any{
		"target":    "example.com",
		"host":      "example.com",
		"port":      443,
		"timestamp": "2026-10-16T12:00:00Z",
		"duration":  "1s",
		"protocols": []any{map[string]any{"version": "TLS 1.3", "supported": true}},
		"vulnerabilities": []any{map[string]any{
			"id":             "NO_PFS",
			"name":           "No Forward Secrecy",
			"severity":       "MEDIUM",
			"description":    "2 accepted cipher suites use RSA key exchange.",
			"affected":       findingAffected,
			"remediation":    findingFix,
			"verify":         findingVerify,
			"verifyExpected": findingVerifyExpected,
		}},
		"grade": map[string]any{
			"letter": "B", "score": 75,
			"vulnerabilityPenalty": 5, "vulnerabilitiesAssessed": true,
			"penalties": []any{map[string]any{
				"severity": "MEDIUM", "count": 1, "pointsEach": 5, "pointsTotal": 5,
			}},
		},
		"quantumRisk": map[string]any{"assessed": false},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("building the fixture: %v", err)
	}
	var result types.ScanResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("decoding the fixture: %v", err)
	}
	return &result
}

func renderFormat(t *testing.T, r Reporter, result *types.ScanResult) string {
	t.Helper()
	var buf bytes.Buffer
	if err := r.Report(&buf, result); err != nil {
		t.Fatalf("%s report failed: %v", r.Format(), err)
	}
	return buf.String()
}

func TestTextPrintsVerifyAffectedAndPenaltyBesideFix(t *testing.T) {
	out := renderFormat(t, &TextReporter{NoColor: true}, resultWithVerifiableFinding(t))

	for _, want := range []string{
		"Verify: " + findingVerify,
		findingVerifyExpected,
		"Fix: " + findingFix,
		"Affected: " + findingAffected[0],
		findingAffected[1],
		"Penalty: -5",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the text report does not print %q in the findings block", want)
		}
	}

	// Verify sits beside Fix, in the same finding, not somewhere else in the report.
	block := out[strings.Index(out, "VULNERABILITIES"):]
	if v, f := strings.Index(block, "Verify: "), strings.Index(block, "Fix: "); v < 0 || f < 0 || f < v {
		t.Errorf("Verify should print just before Fix inside the finding; Verify at %d, Fix at %d", v, f)
	}
}

func TestSARIFRuleHelpCarriesVerifyAndFix(t *testing.T) {
	out := renderFormat(t, &SARIFReporter{}, resultWithVerifiableFinding(t))

	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID   string `json:"id"`
						Help struct {
							Text string `json:"text"`
						} `json:"help"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("SARIF output is not JSON: %v", err)
	}
	if len(doc.Runs) == 0 {
		t.Fatal("SARIF output has no runs")
	}
	var help string
	for _, rule := range doc.Runs[0].Tool.Driver.Rules {
		if rule.ID == "NO_PFS" {
			help = rule.Help.Text
		}
	}
	for _, want := range []string{findingVerify, findingVerifyExpected, findingFix} {
		if !strings.Contains(help, want) {
			t.Errorf("the NO_PFS rule help does not carry %q; help is:\n%s", want, help)
		}
	}
}

func TestHTMLShowsVerifyAndFixForEachFinding(t *testing.T) {
	out := renderFormat(t, &HTMLReporter{}, resultWithVerifiableFinding(t))

	for _, want := range []string{
		findingVerify, findingVerifyExpected, findingFix, findingAffected[0], findingAffected[1],
	} {
		if !strings.Contains(out, html.EscapeString(want)) && !strings.Contains(out, htmlTemplateEscape(want)) {
			t.Errorf("the HTML findings list does not show %q", want)
		}
	}
	if !strings.Contains(out, "Verify:") {
		t.Error("the HTML findings list has no Verify label")
	}
}

// htmlTemplateEscape mirrors html/template, which also escapes + as &#43;
// where html.EscapeString leaves it alone; checking both forms keeps the test
// about content rather than escaping style.
func htmlTemplateEscape(s string) string {
	return strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;", "+", "&#43;",
	).Replace(s)
}

func TestJSONRoundTripsVerifyAndAffected(t *testing.T) {
	out := renderFormat(t, &JSONReporter{}, resultWithVerifiableFinding(t))

	var doc struct {
		Vulnerabilities []map[string]any `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("JSON output does not decode: %v", err)
	}
	if len(doc.Vulnerabilities) != 1 {
		t.Fatalf("JSON output carries %d findings, want 1", len(doc.Vulnerabilities))
	}
	v := doc.Vulnerabilities[0]
	if got, _ := v["verify"].(string); got != findingVerify {
		t.Errorf("verify did not round-trip: got %q", got)
	}
	if got, _ := v["verifyExpected"].(string); got != findingVerifyExpected {
		t.Errorf("verifyExpected did not round-trip: got %q", got)
	}
	affected, _ := v["affected"].([]any)
	if len(affected) != len(findingAffected) {
		t.Fatalf("affected did not round-trip: got %v", v["affected"])
	}
	for i, want := range findingAffected {
		if affected[i] != want {
			t.Errorf("affected[%d] = %v, want %s", i, affected[i], want)
		}
	}
}
