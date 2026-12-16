package analyzer

import (
	"reflect"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// TestTLS13MilestoneListsOnlyWhatItChecks is the reproduction of "the TLS 1.3
// Required (2030) milestone is marked met on a classical-only server while its
// requirement list says hybrid post-quantum key exchange is required". The
// check measures TLS 1.3 support and the absence of TLS 1.0 to 1.2, so its
// requirement list names exactly those two, and a TLS 1.3-only server with a
// classical X25519 key exchange meets it without the report claiming more.
func TestTLS13MilestoneListsOnlyWhatItChecks(t *testing.T) {
	result := &types.ScanResult{
		Protocols: []types.Protocol{
			{Version: "TLS 1.0", Supported: false},
			{Version: "TLS 1.1", Supported: false},
			{Version: "TLS 1.2", Supported: false},
			{Version: "TLS 1.3", Supported: true},
		},
		KeyExchanges: []types.KeyExchange{{Name: "X25519", Type: "classical"}},
	}
	timeline := NewCNSA2Analyzer().Analyze(result)

	var found bool
	for _, m := range timeline.Milestones {
		if m.Name != "TLS 1.3 Required" {
			continue
		}
		found = true
		if m.Status != "compliant" {
			t.Errorf("TLS 1.3-only server: status %q, want compliant", m.Status)
		}
		want := []string{"TLS 1.3 supported", "TLS 1.0 to 1.2 disabled"}
		if !reflect.DeepEqual(m.Required, want) {
			t.Errorf("requirements %q, want exactly %q", m.Required, want)
		}
	}
	if !found {
		t.Fatal("no TLS 1.3 Required milestone in the timeline")
	}
}
