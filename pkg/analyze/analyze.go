// Package analyze runs the TLS and quantum readiness analysis that the
// tlsanalyzer command runs, for use from other Go programs. The command is
// built on this package, so a result from Scan has the shape the command's
// JSON output has.
//
// A caller that must decide where connections go, for example one that resolves
// a name itself and refuses private or metadata addresses, sets Options.Dial,
// Options.Addresses or both. The analysis then performs no name lookup, and
// every connection it makes goes through Dial, or to Addresses when Dial is not
// set. Verifying the certificate chain makes no network request either; see
// Options.TrustRoots for what that means on macOS and Windows.
//
// The result's ip field is the remote address of the connections the scan
// completed, as net.Conn.RemoteAddr reports it. When Dial connects through a
// proxy or a tunnel, that is the proxy's address, not the server's.
package analyze

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/csnp/qramm-tls-analyzer/internal/analyzer"
	"github.com/csnp/qramm-tls-analyzer/internal/scanner"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// Version is the analyzer version recorded in each result's scannerVersion.
const Version = scanner.Version

// DefaultConnectTimeout is the time each connection and its TLS handshake may
// take when Options.ConnectTimeout is not set.
const DefaultConnectTimeout = 10 * time.Second

// DialFunc opens a network connection. Its signature is that of
// net.Dialer.DialContext. The analysis calls it with network "tcp".
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Options configures one analysis. The zero value analyzes the way the
// tlsanalyzer command does with no flags: the host name is looked up, and
// connections are made with a net.Dialer.
type Options struct {
	// SNI is the server name sent in the TLS ClientHello. Empty means the host.
	SNI string

	// Dial, when set, opens every connection of the analysis, and the analysis
	// performs no name lookup. It is called with an address of the form
	// host:port, where host is one of Addresses when they are set and the host
	// passed to Scan otherwise. A Dial that returns an error refuses that
	// connection. ConnectTimeout bounds each call through its context.
	Dial DialFunc

	// Addresses, when set, are the addresses connections are made to, tried in
	// order, in place of a lookup of the host name. The host name is still
	// sent as the SNI, unless SNI is set, and is still the host the result
	// names.
	Addresses []netip.Addr

	// ConnectTimeout bounds each connection attempt together with its TLS
	// handshake. When Addresses holds more than one address, each attempt has
	// its own ConnectTimeout, within ctx. Zero or negative means
	// DefaultConnectTimeout.
	ConnectTimeout time.Duration

	// TrustRoots is the pool the presented certificate chain is verified
	// against. nil means the system trust store, with one exception: when Dial
	// or Addresses is set on macOS, iOS or Windows, where x509 verifies against
	// the system store with the operating system's verifier, and that verifier
	// can fetch certificates over the network outside Dial, the chain is not
	// verified and certificate.chainTrust is "notPerformed". Set TrustRoots
	// there to verify it offline, with a pool built from certificate data, not
	// from x509.SystemCertPool. On Linux and other systems verification never
	// uses the network, and nil verifies against the system store.
	TrustRoots *x509.CertPool

	// SkipVulns, SkipQuantum and SkipCNSA2 leave out the vulnerability checks,
	// the quantum risk assessment and the CNSA 2.0 timeline, as the command's
	// --skip-vulns, --skip-quantum and --skip-cnsa2 flags do.
	SkipVulns   bool
	SkipQuantum bool
	SkipCNSA2   bool
}

// Scan analyzes the TLS service at host and port. host is a host name or an IP
// address, with or without brackets for IPv6. The result's target is host:port.
//
// An error means nothing was measured: the target was refused, the name did not
// resolve, or no TLS handshake completed.
func Scan(ctx context.Context, host string, port int, opts Options) (*types.ScanResult, error) {
	if err := scanner.ValidatePort(port); err != nil {
		return nil, err
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return nil, errors.New("the host is empty")
	}
	return ScanTarget(ctx, net.JoinHostPort(host, strconv.Itoa(port)), opts)
}

// ScanTarget analyzes target, written the way the command line takes it: a host
// name, an IP address or host:port, with port 443 when none is written. The
// result's target is target as given.
func ScanTarget(ctx context.Context, target string, opts Options) (*types.ScanResult, error) {
	cfg := scanner.DefaultConfig()
	cfg.SNI = opts.SNI
	cfg.CheckVulns = !opts.SkipVulns
	cfg.CheckQuantum = !opts.SkipQuantum
	cfg.ConnectTimeout = DefaultConnectTimeout
	if opts.ConnectTimeout > 0 {
		cfg.ConnectTimeout = opts.ConnectTimeout
	}
	if opts.Dial != nil {
		cfg.Dial = opts.Dial
	}
	if len(opts.Addresses) > 0 {
		cfg.Addresses = append([]netip.Addr(nil), opts.Addresses...)
	}
	cfg.TrustRoots = opts.TrustRoots

	result, err := scanner.New(cfg).Scan(ctx, target)
	if err != nil {
		return nil, err
	}
	if !opts.SkipCNSA2 {
		result.CNSA2Timeline = analyzer.NewCNSA2Analyzer().Analyze(result)
	}
	return result, nil
}
