package main

import (
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// TestCNSA2CategoryFlagIsValidated pins that the NSA product category of the
// target can be stated, and that a value the timeline does not know is refused
// rather than silently treated as "not stated".
func TestCNSA2CategoryFlagIsValidated(t *testing.T) {
	previous := cnsa2Category
	defer func() { cnsa2Category = previous }()

	flag := rootCmd.Flags().Lookup("cnsa2-category")
	if flag == nil {
		t.Fatal("there is no --cnsa2-category flag")
	}
	for _, want := range []string{"web", "network"} {
		if !strings.Contains(flag.Usage, want) {
			t.Errorf("the --cnsa2-category help does not name %q: %q", want, flag.Usage)
		}
	}

	for _, tt := range []struct {
		value       string
		wantRefused bool
	}{
		{"", false},
		{"web", false},
		{"network", false},
		{"vpn", true},
		{"WEB", true},
	} {
		t.Run(tt.value, func(t *testing.T) {
			cnsa2Category = tt.value

			// runScan validates flags before it looks for targets, so an empty
			// target list separates a refused value from an accepted one.
			err := runScan(rootCmd, nil)
			if err == nil {
				t.Fatal("runScan returned no error at all")
			}
			refused := strings.Contains(err.Error(), "--cnsa2-category")

			if tt.wantRefused && !refused {
				t.Errorf("--cnsa2-category %q was accepted: %v", tt.value, err)
			}
			if !tt.wantRefused && refused {
				t.Errorf("--cnsa2-category %q was refused: %v", tt.value, err)
			}
		})
	}
}

// TestCNSA2CategoryReachesTheTimeline guards the flag being parsed and then
// dropped before the analyzer sees it.
func TestCNSA2CategoryReachesTheTimeline(t *testing.T) {
	previous := cnsa2Category
	defer func() { cnsa2Category = previous }()

	for value, want := range map[string]string{"": "unknown", "web": "web", "network": "network"} {
		cnsa2Category = value
		timeline := newCNSA2Analyzer().Analyze(&types.ScanResult{Target: "a.example"})
		if timeline.TargetCategory != want {
			t.Errorf("--cnsa2-category %q produced a timeline for %q, want %q",
				value, timeline.TargetCategory, want)
		}
	}
}
