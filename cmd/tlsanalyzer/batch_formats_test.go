package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/internal/analyzer"
	"github.com/csnp/qramm-tls-analyzer/pkg/analyze"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// A --targets run with --format sarif, cbom or html wrote one complete
// document per target into one stream: back-to-back JSON documents that no
// strict parser accepts, and several HTML documents in one file. Each format
// now writes the batch as one document. These tests scan two local TLS servers
// and one target that fails, and parse the output as one document.
//
// Mutant they are written to catch: scanBatchTargets writing each result with
// Report in a loop, as it did before. Observed: all three tests fail.

// batchFormatRun scans two local servers and one unreachable target in the
// given format, and returns the output and the targets in input order.
func batchFormatRun(t *testing.T, format string) ([]byte, []string) {
	t.Helper()
	targets := []string{
		net.JoinHostPort("127.0.0.1", strconv.Itoa(startLocalTLSServer(t))),
		net.JoinHostPort("127.0.0.1", strconv.Itoa(startLocalTLSServer(t))),
		"unreached.invalid",
	}
	scan := func(ctx context.Context, target string) (*types.ScanResult, error) {
		if target == "unreached.invalid" {
			return nil, errors.New("cannot resolve unreached.invalid")
		}
		return analyze.ScanTarget(ctx, target, analyze.Options{SkipCNSA2: true})
	}

	previousFormat, previousConcurrency := outputFormat, concurrency
	outputFormat, concurrency = format, 2
	defer func() { outputFormat, concurrency = previousFormat, previousConcurrency }()

	var buf bytes.Buffer
	err := scanBatchTargets(context.Background(), scan, analyzer.NewPolicyEvaluator(), targets, nil, &buf)
	if err == nil || !strings.Contains(err.Error(), "1 of 3 targets could not be scanned") {
		t.Errorf("the batch outcome does not name the failed target: %v", err)
	}
	return buf.Bytes(), targets
}

// oneJSONDocument decodes out into v and fails if anything follows it.
func oneJSONDocument(t *testing.T, out []byte, v any) {
	t.Helper()
	if !json.Valid(out) {
		t.Fatalf("batch output is not one valid JSON document (%d bytes)", len(out))
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	if err := dec.Decode(v); err != nil {
		t.Fatalf("decoding the batch output: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		t.Fatal("a second JSON document follows the first")
	}
}

func TestBatchSARIFIsOneLogWithARunPerTarget(t *testing.T) {
	out, targets := batchFormatRun(t, "sarif")
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Invocations []struct {
				ExecutionSuccessful bool `json:"executionSuccessful"`
			} `json:"invocations"`
			Results    []json.RawMessage `json:"results"`
			Properties struct {
				Target string `json:"target"`
			} `json:"properties"`
		} `json:"runs"`
	}
	oneJSONDocument(t, out, &log)
	if log.Version != "2.1.0" {
		t.Errorf("version is %q, want 2.1.0", log.Version)
	}
	if len(log.Runs) != len(targets) {
		t.Fatalf("the log has %d runs, want one per target (%d)", len(log.Runs), len(targets))
	}
	for i, run := range log.Runs {
		if run.Properties.Target != targets[i] {
			t.Errorf("run %d names target %q, want %q", i, run.Properties.Target, targets[i])
		}
		if run.Results == nil {
			t.Errorf("run %d has no results array", i)
		}
		wantSuccess := targets[i] != "unreached.invalid"
		if len(run.Invocations) != 1 || run.Invocations[0].ExecutionSuccessful != wantSuccess {
			t.Errorf("run %d (%s): invocations %+v, want executionSuccessful %v",
				i, targets[i], run.Invocations, wantSuccess)
		}
	}
}

// cycloneDXEnums reads the CycloneDX 1.6 closed enums vendored from the
// published schema for the reporter's own schema test.
func cycloneDXEnums(t *testing.T) map[string][]string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "internal", "reporter", "testdata", "cyclonedx", "closed-enums.json"))
	if err != nil {
		t.Fatalf("reading the vendored CycloneDX enums: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("parsing the vendored CycloneDX enums: %v", err)
	}
	enums := map[string][]string{}
	for _, key := range []string{"primitive", "mode", "assetType", "relatedCryptoMaterialType"} {
		var values []string
		if err := json.Unmarshal(raw[key], &values); err != nil {
			t.Fatalf("parsing the vendored enum %q: %v", key, err)
		}
		enums[key] = values
	}
	for _, key := range []string{"primitive", "mode", "assetType", "relatedCryptoMaterialType"} {
		if len(enums[key]) == 0 {
			t.Fatalf("the vendored enum %q is empty, so membership would pass vacuously", key)
		}
	}
	return enums
}

func TestBatchCBOMIsOneValidBOM(t *testing.T) {
	out, targets := batchFormatRun(t, "cbom")
	enums := cycloneDXEnums(t)

	type property struct{ Name, Value string }
	var bom struct {
		BOMFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Metadata     struct {
			Properties []property `json:"properties"`
		} `json:"metadata"`
		Components []struct {
			BOMRef           string `json:"bom-ref"`
			Type             string `json:"type"`
			CryptoProperties struct {
				AssetType           string `json:"assetType"`
				AlgorithmProperties *struct {
					Primitive string `json:"primitive"`
					Mode      string `json:"mode"`
				} `json:"algorithmProperties"`
				RelatedCryptoMaterialProperties *struct {
					Type string `json:"type"`
				} `json:"relatedCryptoMaterialProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
		Services []struct {
			BOMRef     string     `json:"bom-ref"`
			Name       string     `json:"name"`
			Endpoints  []string   `json:"endpoints"`
			Properties []property `json:"properties"`
		} `json:"services"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	oneJSONDocument(t, out, &bom)

	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" {
		t.Errorf("bomFormat %q specVersion %q", bom.BOMFormat, bom.SpecVersion)
	}
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(bom.SerialNumber) {
		t.Errorf("serialNumber %q is not a urn:uuid", bom.SerialNumber)
	}

	refs := map[string]bool{}
	addRef := func(ref string) {
		if ref == "" {
			t.Error("an empty bom-ref")
		}
		if refs[ref] {
			t.Errorf("bom-ref %q appears twice, which CycloneDX forbids", ref)
		}
		refs[ref] = true
	}
	for _, c := range bom.Components {
		addRef(c.BOMRef)
		if c.Type != "cryptographic-asset" {
			t.Errorf("component %s has type %q", c.BOMRef, c.Type)
		}
		if !slices.Contains(enums["assetType"], c.CryptoProperties.AssetType) {
			t.Errorf("component %s: assetType %q is not in the CycloneDX enum", c.BOMRef, c.CryptoProperties.AssetType)
		}
		if a := c.CryptoProperties.AlgorithmProperties; a != nil {
			if !slices.Contains(enums["primitive"], a.Primitive) {
				t.Errorf("component %s: primitive %q is not in the CycloneDX enum", c.BOMRef, a.Primitive)
			}
			if a.Mode != "" && !slices.Contains(enums["mode"], a.Mode) {
				t.Errorf("component %s: mode %q is not in the CycloneDX enum", c.BOMRef, a.Mode)
			}
		}
		if m := c.CryptoProperties.RelatedCryptoMaterialProperties; m != nil &&
			!slices.Contains(enums["relatedCryptoMaterialType"], m.Type) {
			t.Errorf("component %s: type %q is not in the CycloneDX enum", c.BOMRef, m.Type)
		}
	}

	if len(bom.Services) != len(targets) {
		t.Fatalf("%d services, want one per target (%d)", len(bom.Services), len(targets))
	}
	for i, s := range bom.Services {
		addRef(s.BOMRef)
		if s.Name != targets[i] || s.BOMRef != "service-"+targets[i] {
			t.Errorf("service %d is %q (%s), want %q", i, s.Name, s.BOMRef, targets[i])
		}
		reached := targets[i] != "unreached.invalid"
		if !slices.Contains(s.Properties, property{"qramm:targetReached", strconv.FormatBool(reached)}) {
			t.Errorf("service %s does not record targetReached %v: %+v", s.Name, reached, s.Properties)
		}
		if reached != (len(s.Endpoints) == 1) {
			t.Errorf("service %s has endpoints %v", s.Name, s.Endpoints)
		}
	}

	// Each reached target's service depends on its own components, and only on
	// components that exist.
	depended := map[string]bool{}
	for _, d := range bom.Dependencies {
		if !refs[d.Ref] {
			t.Errorf("dependency ref %q names nothing in the BOM", d.Ref)
		}
		target := strings.TrimPrefix(d.Ref, "service-")
		if len(d.DependsOn) == 0 {
			t.Errorf("service %s depends on no component", target)
		}
		for _, on := range d.DependsOn {
			if !refs[on] {
				t.Errorf("%s depends on %q, which is not in the BOM", d.Ref, on)
			}
			if !strings.Contains(on, target) {
				t.Errorf("%s depends on %q, a component of another target", d.Ref, on)
			}
			depended[on] = true
		}
	}
	for _, c := range bom.Components {
		if !depended[c.BOMRef] {
			t.Errorf("component %s belongs to no target's service", c.BOMRef)
		}
	}
	if !slices.Contains(bom.Metadata.Properties, property{"qramm:inventoryComplete", "false"}) {
		t.Errorf("a batch with an unreached target does not record the inventory as incomplete: %+v",
			bom.Metadata.Properties)
	}
}

func TestBatchHTMLIsOneDocument(t *testing.T) {
	out, targets := batchFormatRun(t, "html")
	page := string(out)

	for _, tag := range []string{"<!DOCTYPE html>", "<html", "</html>", "<head>", "</head>", "<body>", "</body>", "<title>"} {
		if n := strings.Count(page, tag); n != 1 {
			t.Errorf("%s appears %d times, want once in one document", tag, n)
		}
	}
	if n := strings.Count(page, "<article"); n != len(targets) {
		t.Errorf("%d target sections, want %d", n, len(targets))
	}
	if strings.Count(page, "<article") != strings.Count(page, "</article>") {
		t.Error("the target sections are not closed")
	}
	if !strings.Contains(page, `class="target-report not-scanned"`) {
		t.Error("the unreached target is not marked as not scanned")
	}

	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`\sid="([^"]*)"`).FindAllStringSubmatch(page, -1) {
		if seen[m[1]] {
			t.Errorf("id %q appears twice", m[1])
		}
		seen[m[1]] = true
	}
	for i, target := range targets {
		if !strings.Contains(page, `href="#target-`+strconv.Itoa(i+1)+`">`+target+`</a>`) {
			t.Errorf("the index has no link to %s", target)
		}
	}
	// The document ends where it says it ends.
	if !strings.HasSuffix(strings.TrimSpace(page), "</html>") {
		t.Error("something follows </html>")
	}
}
