package analyze_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/csnp/qramm-tls-analyzer/internal/scanner"
	"github.com/csnp/qramm-tls-analyzer/pkg/analyze"
)

// A caller that resolves a name itself and refuses private or metadata
// addresses can only rely on that check if the analysis connects nowhere else.
// Before Options.Dial existed, the scan looked the name up and then every probe
// dialled the host name again, so a name answering differently between lookups
// could send a probe to an address the caller never checked.
//
// These tests count two things the analysis cannot forge: the connections the
// local server accepted, and the names the scanner's resolver was asked for.
// A probe that dials by any other route is accepted by the server, because the
// test host name is localhost, without passing through the test's dial
// function, so the two counts differ.
//
// Mutants these tests are written to catch, and the assertion each one fails:
//   - any probe, or the extra connection made when no handshake completes,
//     dialling with its own net.Dialer or tls.Dialer: the server accepts more
//     connections than the dial function made;
//   - the scan looking the name up while Dial or Addresses is set: the
//     resolver records a lookup;
//   - connections going to the host name instead of Addresses: the dial
//     function is handed an address it was not allowed, and refuses it.

// countingListener counts the connections a server accepts.
type countingListener struct {
	net.Listener
	accepted atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

// newServer starts a TLS server on 127.0.0.1 and returns it with its listener
// and port.
func newServer(t *testing.T) (*countingListener, int) {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	listener := &countingListener{Listener: inner}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Listener = listener
	// Every probe the server refuses is logged otherwise.
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return listener, inner.Addr().(*net.TCPAddr).Port
}

// dialRecorder is a dial function that connects only to allowed, and records
// every address it is asked for.
type dialRecorder struct {
	allowed string

	mu      sync.Mutex
	asked   []string
	refused []string
	made    int
}

func (d *dialRecorder) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.asked = append(d.asked, network+" "+address)
	if network != "tcp" || address != d.allowed {
		d.refused = append(d.refused, network+" "+address)
		d.mu.Unlock()
		return nil, errors.New("refused by the test dial function")
	}
	d.mu.Unlock()

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err == nil {
		d.mu.Lock()
		d.made++
		d.mu.Unlock()
	}
	return conn, err
}

func (d *dialRecorder) counts() (asked, made int, refused []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.asked), d.made, append([]string(nil), d.refused...)
}

// installNoLookup replaces the scanner's resolver with one that records each
// name and answers none.
func installNoLookup(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var names []string
	previous := scanner.LookupIP
	scanner.LookupIP = func(host string) ([]net.IP, error) {
		mu.Lock()
		names = append(names, host)
		mu.Unlock()
		return nil, errors.New("the test resolver answers no lookups")
	}
	t.Cleanup(func() { scanner.LookupIP = previous })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), names...)
	}
}

// waitForAccepted waits until the server has accepted at least want
// connections, or a short time has passed. A connection the client completed
// can still be in the listen queue when the scan returns.
func waitForAccepted(l *countingListener, want int64) int64 {
	deadline := time.Now().Add(2 * time.Second)
	for l.accepted.Load() < want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	// Any connection made by another route is accepted by now too.
	time.Sleep(50 * time.Millisecond)
	return l.accepted.Load()
}

func TestEveryConnectionGoesThroughTheDialFunction(t *testing.T) {
	cases := []struct {
		name      string
		addresses []netip.Addr
		allowed   func(port int) string
	}{
		{
			name:      "dial function and a pinned address",
			addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
			allowed:   func(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) },
		},
		{
			name:    "dial function alone, which is handed the host name",
			allowed: func(port int) string { return net.JoinHostPort("localhost", strconv.Itoa(port)) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lookups := installNoLookup(t)
			listener, port := newServer(t)
			recorder := &dialRecorder{allowed: tc.allowed(port)}

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			result, err := analyze.Scan(ctx, "localhost", port, analyze.Options{
				Dial:      recorder.dial,
				Addresses: tc.addresses,
			})
			if err != nil {
				t.Fatalf("scan through the dial function failed: %v", err)
			}

			asked, made, refused := recorder.counts()
			if len(refused) > 0 {
				t.Errorf("the dial function was asked for %d addresses it does not allow, such as %q",
					len(refused), refused[0])
			}
			if made == 0 {
				t.Fatal("the dial function made no connection, so the scan measured the server another way")
			}
			if accepted := waitForAccepted(listener, int64(made)); accepted != int64(made) {
				t.Errorf("the server accepted %d connections and the dial function made %d, "+
					"so %d connections bypassed it", accepted, made, accepted-int64(made))
			}
			if names := lookups(); len(names) > 0 {
				t.Errorf("the scan looked up %d names with a dial function set, the first %q",
					len(names), names[0])
			}

			if result.Host != "localhost" || result.Port != port {
				t.Errorf("result names %s port %d, want localhost port %d", result.Host, result.Port, port)
			}
			if result.IP != "127.0.0.1" {
				t.Errorf("result ip is %q, want the address connected to, 127.0.0.1", result.IP)
			}
			if result.Certificate == nil || result.Certificate.RequestedName != "localhost" {
				t.Error("the host name was not sent as the server name")
			}
			if result.Grade.QuantumGrade == "" || !result.QuantumRisk.Assessed {
				t.Error("the result has no quantum grade or assessment")
			}
			if result.CNSA2Timeline == nil {
				t.Error("the result has no CNSA 2.0 timeline")
			}
			t.Logf("%d dial calls, %d connections made", asked, made)
		})
	}
}

// TestAFailedScanDialsOnlyThroughTheDialFunction covers the extra connection a
// scan makes, only when no handshake completed, to say why. A server that is
// not TLS fails every probe and takes that path.
func TestAFailedScanDialsOnlyThroughTheDialFunction(t *testing.T) {
	lookups := installNoLookup(t)

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	listener := &countingListener{Listener: inner}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
			_ = conn.Close()
		}
	}()
	port := inner.Addr().(*net.TCPAddr).Port
	recorder := &dialRecorder{allowed: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = analyze.Scan(ctx, "localhost", port, analyze.Options{
		Dial:      recorder.dial,
		Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	})
	if err == nil {
		t.Fatal("a server that does not speak TLS produced a result")
	}

	_, made, refused := recorder.counts()
	if len(refused) > 0 {
		t.Errorf("the dial function was asked for %d addresses it does not allow", len(refused))
	}
	if accepted := waitForAccepted(listener, int64(made)); accepted != int64(made) {
		t.Errorf("the server accepted %d connections and the dial function made %d", accepted, made)
	}
	if names := lookups(); len(names) > 0 {
		t.Errorf("the scan looked up %d names with a dial function set", len(names))
	}
}

// TestARefusingDialFunctionMeasuresNothing checks that a dial function that
// refuses every address stops the scan, with an error and no result, rather
// than the scan finding its own way to the server.
func TestARefusingDialFunctionMeasuresNothing(t *testing.T) {
	lookups := installNoLookup(t)
	listener, port := newServer(t)
	recorder := &dialRecorder{allowed: "nothing is allowed"}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := analyze.Scan(ctx, "localhost", port, analyze.Options{Dial: recorder.dial})
	if err == nil || result != nil {
		t.Fatalf("a scan whose every connection was refused returned a result (error %v)", err)
	}
	if asked, _, _ := recorder.counts(); asked == 0 {
		t.Error("the dial function was never called")
	}
	if accepted := waitForAccepted(listener, 0); accepted != 0 {
		t.Errorf("the server accepted %d connections the dial function refused to make", accepted)
	}
	if names := lookups(); len(names) > 0 {
		t.Errorf("the scan looked up %d names with a dial function set", len(names))
	}
}

// TestAPinnedAddressNeedsNoLookup scans a name that cannot resolve at an
// address given in Options.Addresses, with no dial function, which is what
// tlsanalyzer --connect-to does.
func TestAPinnedAddressNeedsNoLookup(t *testing.T) {
	lookups := installNoLookup(t)
	systemLookups := watchSystemResolver(t)

	// How many connections one scan of this server makes, counted at a dial
	// function, so a probe that skips Addresses shows as a connection missing
	// at the server below.
	probe, probePort := newServer(t)
	recorder := &dialRecorder{allowed: net.JoinHostPort("127.0.0.1", strconv.Itoa(probePort))}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := analyze.Scan(ctx, "localhost", probePort, analyze.Options{
		Dial: recorder.dial, Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}); err != nil {
		t.Fatalf("counting scan failed: %v", err)
	}
	_, expected, _ := recorder.counts()
	if accepted := waitForAccepted(probe, int64(expected)); accepted != int64(expected) {
		t.Fatalf("the counting scan's server accepted %d connections, the dial function made %d",
			accepted, expected)
	}

	listener, port := newServer(t)
	const name = "pinned-address.invalid"
	result, err := analyze.Scan(ctx, name, port, analyze.Options{
		Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	})
	if err != nil {
		t.Fatalf("scan at a pinned address failed: %v", err)
	}
	if names := lookups(); len(names) > 0 {
		t.Errorf("the scan looked up %d names with an address given", len(names))
	}
	if n := systemLookups(); n > 0 {
		t.Errorf("a connection looked %s up through the system resolver %d times, so it "+
			"did not go to the address given", name, n)
	}
	if accepted := waitForAccepted(listener, int64(expected)); accepted != int64(expected) {
		t.Errorf("the server at the pinned address accepted %d connections, where a scan "+
			"makes %d, so %d went somewhere else", accepted, expected, int64(expected)-accepted)
	}
	if want := net.JoinHostPort(name, strconv.Itoa(port)); result.Target != want {
		t.Errorf("target is %q, want %q", result.Target, want)
	}
	if result.Host != name || result.IP != "127.0.0.1" {
		t.Errorf("result names host %q at %q, want %q at 127.0.0.1", result.Host, result.IP, name)
	}
	if result.Certificate == nil || result.Certificate.RequestedName != name {
		t.Error("the host name was not sent as the server name")
	}
}

// watchSystemResolver replaces net.DefaultResolver, which a net.Dialer uses to
// look up a host name, with Go's resolver sending its queries to a function
// that counts them and answers none. It returns the count.
func watchSystemResolver(t *testing.T) func() int64 {
	t.Helper()
	var queries atomic.Int64
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			queries.Add(1)
			return nil, errors.New("the test resolver answers no queries")
		},
	}
	t.Cleanup(func() { net.DefaultResolver = previous })
	return queries.Load
}

// TestASilentFirstAddressDoesNotStopTheSecond gives two addresses, the first of
// which never answers. Each address has its own ConnectTimeout, so the second
// is tried and measured. With one deadline over both, the first used it up and
// the scan measured nothing.
func TestASilentFirstAddressDoesNotStopTheSecond(t *testing.T) {
	installNoLookup(t)
	listener, port := newServer(t)
	silent := net.JoinHostPort("192.0.2.1", strconv.Itoa(port))
	working := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	var silentAttempts atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := analyze.Scan(ctx, "localhost", port, analyze.Options{
		Addresses: []netip.Addr{
			netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("127.0.0.1"),
		},
		ConnectTimeout: 300 * time.Millisecond,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			switch address {
			case silent:
				// An address that drops traffic: the attempt ends only when its
				// context does.
				silentAttempts.Add(1)
				<-ctx.Done()
				return nil, ctx.Err()
			case working:
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			t.Errorf("dial asked for %s", address)
			return nil, errors.New("refused")
		},
	})
	if err != nil {
		t.Fatalf("a scan whose first address is silent and second answers failed: %v", err)
	}
	if silentAttempts.Load() == 0 {
		t.Error("the silent first address was never tried")
	}
	if listener.accepted.Load() == 0 || result.IP != "127.0.0.1" {
		t.Errorf("the second address was not measured: ip %q", result.IP)
	}
}

// TestACancelledScanReturnsNoResult stops a scan while some probes still wait
// on a server that stalls them. A probe cut short reads as a refusal, so a
// result built from the probes that finished would grade the server on part
// of a scan. The scan returns an error and no result.
func TestACancelledScanReturnsNoResult(t *testing.T) {
	installNoLookup(t)

	release := make(chan struct{})
	var stalled atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	base := server.TLS.Clone()
	// The ClientHello of a cipher suite probe offers one TLS 1.2 suite. Those
	// handshakes stall until the test ends; the others complete, so the scan
	// has something to report when it is stopped.
	server.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.CipherSuites) <= 2 && !slices.Contains(hello.SupportedVersions, tls.VersionTLS13) {
			stalled.Add(1)
			<-release
			return nil, errors.New("released")
		}
		return base, nil
	}
	t.Cleanup(func() { close(release); server.Close() })
	port := server.Listener.Addr().(*net.TCPAddr).Port

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := analyze.Scan(ctx, "localhost", port, analyze.Options{
		Addresses:      []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		ConnectTimeout: 10 * time.Second,
	})
	if stalled.Load() == 0 {
		t.Fatal("no probe stalled, so the test did not stop a scan part way")
	}
	if err == nil || result != nil {
		t.Fatalf("a scan stopped part way returned a result (error %v)", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the error does not say the scan's time ran out: %v", err)
	}
}

// TestSNIOptionIsTheNameSent checks that Options.SNI, not the host, is the
// server name the connections ask for.
func TestSNIOptionIsTheNameSent(t *testing.T) {
	installNoLookup(t)
	_, port := newServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := analyze.Scan(ctx, "127.0.0.1", port, analyze.Options{
		SNI:       "example.com",
		Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if result.Certificate == nil || result.Certificate.RequestedName != "example.com" {
		t.Error("the SNI option was not the name sent")
	}
}

// TestScanRefusesBadInput checks the arguments are refused before any
// connection or lookup.
func TestScanRefusesBadInput(t *testing.T) {
	lookups := installNoLookup(t)
	recorder := &dialRecorder{allowed: "nothing is allowed"}
	opts := analyze.Options{Dial: recorder.dial}
	// A zero address must be refused before any connection: without the check
	// it reaches the dial function as "invalid IP:443".
	zero := analyze.Options{Dial: recorder.dial, Addresses: []netip.Addr{{}}}

	cases := []struct {
		name string
		host string
		port int
		opts analyze.Options
	}{
		{"port 0", "localhost", 0, opts},
		{"port above 65535", "localhost", 65536, opts},
		{"empty host", "", 443, opts},
		{"URL as host", "https://localhost", 443, opts},
		{"zero address", "localhost", 443, zero},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := analyze.Scan(context.Background(), tc.host, tc.port, tc.opts); err == nil {
				t.Error("accepted")
			}
		})
	}
	if asked, _, _ := recorder.counts(); asked != 0 {
		t.Errorf("the dial function was called %d times for refused input", asked)
	}
	if names := lookups(); len(names) > 0 {
		t.Errorf("refused input was looked up %d times", len(names))
	}
}
