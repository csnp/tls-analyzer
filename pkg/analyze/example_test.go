package analyze_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/csnp/qramm-tls-analyzer/pkg/analyze"
)

// A caller that has resolved example.com and checked the address itself scans
// that address only. The scan looks nothing up and still sends example.com as
// the SNI.
func ExampleScan() {
	checked := netip.MustParseAddr("192.0.2.10")
	dialer := &net.Dialer{Timeout: 10 * time.Second}

	result, err := analyze.Scan(context.Background(), "example.com", 443, analyze.Options{
		Addresses: []netip.Addr{checked},
		Dial:      dialer.DialContext,
	})
	if err != nil {
		fmt.Println("not measured:", err)
		return
	}
	fmt.Println(result.Grade.QuantumGrade, result.QuantumRisk.Level)
}
