package scanner

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// A target that never completed a handshake is reported with one message, and
// that message is the only thing the user gets. It said "host unreachable, port
// closed, or not speaking TLS" for every way a target can fail, so a server
// that answered and refused the handshake read exactly like a closed port: a
// DSA-only server, an ML-KEM-1024-only server and a 3DES-only server were all
// "unreachable", while openssl negotiated each of them. These tests hold the
// classes apart, and each one needs the verify command to be printed whole.

// verifyCommandFor is the command each failure message must end with for a
// loopback target scanned without --sni. No -servername, because the SNI would
// be an IP address, which this scanner does not send and openssl does not
// send without being told to.
func verifyCommandFor(addr string) string {
	return "openssl s_client -connect " + addr + " </dev/null"
}

// scanForFailure scans a loopback target that is expected not to produce a
// result, and returns the error and how long the scan took.
func scanForFailure(t *testing.T, ctx context.Context, cfg *Config, addr string) (error, time.Duration) {
	t.Helper()

	start := time.Now()
	result, err := New(cfg).Scan(ctx, addr)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("scanning %s produced a result rather than an error: %+v", addr, result)
	}
	if result != nil {
		t.Errorf("a failed scan also returned a result: %+v", result)
	}
	return err, elapsed
}

// closedPort returns a loopback address that was listened on and then closed,
// so a connection to it is refused.
func closedPort(t *testing.T) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return addr
}

// startScriptedListener accepts every connection on a loopback port and hands
// it to serve. Connections are closed when the test ends, so a handler may hold
// one open by doing nothing.
func startScriptedListener(t *testing.T, serve func(net.Conn)) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	var mu sync.Mutex
	var open []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range open {
			_ = c.Close()
		}
	})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			open = append(open, conn)
			mu.Unlock()
			go serve(conn)
		}
	}()

	return ln.Addr().String()
}

// handshakeFailureAlert is a TLS 1.2 record carrying one fatal alert,
// handshake_failure (40): what a server sends when it shares no cipher suite,
// group or signature algorithm with the client.
var handshakeFailureAlert = []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}

// refuseEveryHandshake reads the ClientHello record and answers it with the
// handshake_failure alert, then waits for the client to hang up. Reading the
// whole record first keeps the close from turning into a reset that would
// discard the alert before the client reads it.
func refuseEveryHandshake(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return
	}
	if _, err := conn.Write(handshakeFailureAlert); err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, conn)
}

// neverAnswer accepts the connection and sends nothing at all.
func neverAnswer(net.Conn) {}

func TestAClosedPortIsReportedAsCouldNotConnect(t *testing.T) {
	addr := closedPort(t)

	cfg := DefaultConfig()
	cfg.ConnectTimeout = 5 * time.Second
	err, _ := scanForFailure(t, context.Background(), cfg, addr)
	msg := err.Error()

	if !strings.Contains(msg, "could not connect to "+addr+": connection refused") {
		t.Errorf("a refused connection is not reported as one: %q", msg)
	}
	if strings.Contains(msg, "unreachable") {
		t.Errorf("the message still lists every possible cause rather than the one "+
			"that happened: %q", msg)
	}
	if !strings.HasSuffix(msg, verifyCommandFor(addr)) {
		t.Errorf("the message does not end with the command that checks it, %q: %q",
			verifyCommandFor(addr), msg)
	}
}

func TestAServerThatRefusesTheHandshakeIsNotReportedAsUnreachable(t *testing.T) {
	addr := startScriptedListener(t, refuseEveryHandshake)

	cfg := DefaultConfig()
	cfg.ConnectTimeout = 5 * time.Second
	err, _ := scanForFailure(t, context.Background(), cfg, addr)
	msg := err.Error()

	if !strings.Contains(msg, "connected to "+addr+", but the TLS handshake failed") {
		t.Errorf("a server that answered and refused the handshake is not reported as "+
			"reached: %q", msg)
	}
	if !strings.Contains(msg, `"handshake failure"`) {
		t.Errorf("the message does not name the alert the server sent: %q", msg)
	}
	if !strings.Contains(msg, "may accept only algorithms this scanner cannot offer") {
		t.Errorf("the message does not say the scanner may be the side that cannot "+
			"negotiate: %q", msg)
	}
	for _, wrong := range []string{"unreachable", "could not connect", "port closed"} {
		if strings.Contains(msg, wrong) {
			t.Errorf("a server that answered is described with %q: %q", wrong, msg)
		}
	}
	if !strings.HasSuffix(msg, verifyCommandFor(addr)) {
		t.Errorf("the message does not end with %q: %q", verifyCommandFor(addr), msg)
	}
}

func TestASilentServerEndsAtTheConnectionTimeout(t *testing.T) {
	addr := startScriptedListener(t, neverAnswer)

	cfg := DefaultConfig()
	cfg.ConnectTimeout = time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err, elapsed := scanForFailure(t, ctx, cfg, addr)
	msg := err.Error()

	if elapsed > 2*time.Second {
		t.Errorf("a 1s connection timeout took %v against a server that never answers", elapsed)
	}
	if !strings.Contains(msg, "connected to "+addr+", but no TLS answer arrived within 1s") {
		t.Errorf("a server that accepted and never answered is not reported as such: %q", msg)
	}
	if !strings.HasSuffix(msg, verifyCommandFor(addr)) {
		t.Errorf("the message does not end with %q: %q", verifyCommandFor(addr), msg)
	}
}

func TestCancellingTheScanStopsEveryProbe(t *testing.T) {
	addr := startScriptedListener(t, neverAnswer)

	// A connection timeout far longer than the test allows, so only the
	// cancellation can end the scan in time.
	cfg := DefaultConfig()
	cfg.ConnectTimeout = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(200*time.Millisecond, cancel)

	err, elapsed := scanForFailure(t, ctx, cfg, addr)
	msg := err.Error()

	if elapsed > time.Second {
		t.Errorf("the scan ran for %v after being cancelled at 200ms, so at least one "+
			"probe ignores the context", elapsed)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled scan does not say it was cancelled: %q", msg)
	}
	// Probes cut short by the cancellation failed, and those failures are not
	// facts about the target.
	for _, wrong := range []string{"connected to", "could not connect", "unreachable"} {
		if strings.Contains(msg, wrong) {
			t.Errorf("a cancelled scan is reported as a fact about the target (%q): %q",
				wrong, msg)
		}
	}
}

// TestTheVerifyCommandRunsAsPrinted pins the command every failure message
// ends with. A name is passed as -servername and an IP address is not, because
// neither this scanner nor openssl sends one in SNI. Anything a shell would act
// on is quoted, including an IPv6 literal, whose brackets zsh reads as a
// pattern and refuses with "no matches found".
func TestTheVerifyCommandRunsAsPrinted(t *testing.T) {
	cases := []struct {
		host, sni string
		port      int
		want      string
	}{
		{"example.com", "", 443,
			"openssl s_client -connect example.com:443 -servername example.com </dev/null"},
		{"127.0.0.1", "localhost", 19444,
			"openssl s_client -connect 127.0.0.1:19444 -servername localhost </dev/null"},
		{"127.0.0.1", "", 8443, "openssl s_client -connect 127.0.0.1:8443 </dev/null"},
		{"::1", "", 443, "openssl s_client -connect '[::1]:443' </dev/null"},
		{"example.com", "a b;c", 443,
			"openssl s_client -connect example.com:443 -servername 'a b;c' </dev/null"},
		{"example.com", "it's", 443,
			`openssl s_client -connect example.com:443 -servername 'it'\''s' </dev/null`},
	}

	for _, tc := range cases {
		cfg := DefaultConfig()
		cfg.SNI = tc.sni
		if got := New(cfg).verifyCommand(tc.host, tc.port); got != tc.want {
			t.Errorf("verifyCommand(%q, %d) with --sni %q = %q, want %q",
				tc.host, tc.port, tc.sni, got, tc.want)
		}
	}
}

// selfSignedRSA issues an RSA certificate, which the RSA key exchange suites
// need and which the other helpers in this package do not produce.
func selfSignedRSA(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	notBefore, notAfter := validFrom()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestASuiteAcceptedOnlyWhenOfferedAloneIsNamed covers the 3DES-only server.
// Go dropped 3DES from its default suite list, so every probe that uses the
// default list is refused, and only the one-suite-at-a-time enumeration gets a
// handshake. The target is still not graded, but the message has to say what
// that enumeration saw rather than discard it.
func TestASuiteAcceptedOnlyWhenOfferedAloneIsNamed(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{selfSignedRSA(t)},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.(*tls.Conn).HandshakeContext(context.Background())
			}(conn)
		}
	}()
	addr := ln.Addr().String()

	cfg := DefaultConfig()
	cfg.ConnectTimeout = 5 * time.Second
	err, _ = scanForFailure(t, context.Background(), cfg, addr)
	msg := err.Error()

	if !strings.Contains(msg, "connected to "+addr+", but the TLS handshake failed") {
		t.Errorf("a server that answered is not reported as reached: %q", msg)
	}
	if !strings.Contains(msg, "When offered one cipher suite at a time, the server accepted "+
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA.") {
		t.Errorf("the message drops the one suite the server was seen to accept: %q", msg)
	}
	if !strings.HasSuffix(msg, verifyCommandFor(addr)) {
		t.Errorf("the message does not end with %q: %q", verifyCommandFor(addr), msg)
	}
}
