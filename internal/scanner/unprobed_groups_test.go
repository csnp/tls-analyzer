package scanner

import (
	"strings"
	"testing"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// TestUnprobedGroupsAreRecordedForTheAnalyzers guards the one input the CNSA 2.0
// checks need to tell "the server refused ML-KEM-1024" from "this build never
// asked". Builds made with Go 1.25 cannot offer SecP384r1MLKEM1024, and the only
// record of that was a free-text warning no analyzer could read.
func TestUnprobedGroupsAreRecordedForTheAnalyzers(t *testing.T) {
	result := &types.ScanResult{}
	recordUnprobedGroups(result, []string{"SecP384r1MLKEM1024", "SecP256r1MLKEM768"})

	if len(result.UnprobedKeyExchanges) != 2 {
		t.Fatalf("recorded %d unprobed groups, want 2: %+v",
			len(result.UnprobedKeyExchanges), result.UnprobedKeyExchanges)
	}
	got := result.UnprobedKeyExchanges[0]
	if got.Name != "SecP384r1MLKEM1024" || got.PQCAlgorithm != "ML-KEM-1024" || got.HybridClassical != "P-384" {
		t.Errorf("unprobed group recorded as %+v, want SecP384r1MLKEM1024 with its ML-KEM-1024 component", got)
	}
	if got.Negotiated {
		t.Error("an unprobed group is marked as negotiated")
	}

	if len(result.ScanWarnings) != 1 || !strings.Contains(result.ScanWarnings[0],
		"not probed because this build of the scanner cannot offer them: SecP384r1MLKEM1024, SecP256r1MLKEM768") {
		t.Errorf("the coverage warning is missing or changed: %v", result.ScanWarnings)
	}

	empty := &types.ScanResult{}
	recordUnprobedGroups(empty, nil)
	if empty.UnprobedKeyExchanges != nil || empty.ScanWarnings != nil {
		t.Errorf("a build that probed every group recorded %+v and %v",
			empty.UnprobedKeyExchanges, empty.ScanWarnings)
	}
}
