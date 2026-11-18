package scanner

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestAZoneScopedLinkLocalTargetIsScanned is the reproduction of
// "tlsanalyzer '[fe80::1%lo0]:8443' is refused as not being an IP address".
// 0.4.1 scanned such a target, and the target check then refused zones with
// the reason for text that is not a target at all. A link-local address
// cannot be reached without its zone, so refusing the zone refused the host.
//
// The listener is bound to a link-local address of an interface on the machine
// running the test, so the scan goes through the same lookup and dials a user's
// does. The target is written from the address and interface the listener was
// bound to, as a user writes it, and takes only its port from the listener.
// Since Go 1.24 a listener on Linux is a Multipath TCP socket where the kernel
// offers one, and the kernel reports such a socket's link-local address
// without its scope, so ln.Addr() carries no zone there and a target taken
// from it was dialed without one. The test is skipped where no interface has
// a link-local address.
//
// The test runs only with TLSANALYZER_LINK_LOCAL_LISTENER=1, which the
// repository's CI sets: a host may bar listeners outside 127.0.0.1 and ::1,
// and an application firewall can hold inbound connections to a link-local
// address. Before the scan, a plain TLS client must complete a handshake with
// the listener within 5s. When it cannot, the test fails with a message that
// names the host as the cause, and the scanner is not run.
func TestAZoneScopedLinkLocalTargetIsScanned(t *testing.T) {
	notBefore, notAfter := validFrom()
	cert := issueLeaf(t, []string{"localhost"}, nil, notBefore, notAfter)
	ln, host := listenOnALinkLocalAddress(t, &tls.Config{Certificates: []tls.Certificate{cert.serving}})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.HandshakeContext(context.Background())
				}
			}(conn)
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split listener address: %v", err)
	}
	target := net.JoinHostPort(host, port)

	// A scan of a listener the host holds inbound connections to times out the
	// way a scanner failure would. A plain handshake first tells the two apart.
	const bound = 5 * time.Second
	if err := handshakeControl(target, bound); err != nil {
		t.Fatalf("a plain TLS client could not complete a handshake with the test's own listener at %s within %v: %v; "+
			"this host holds inbound connections to this address (an application firewall does this), "+
			"and the scanner was not run", target, bound, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := New(localScanConfig()).Scan(ctx, target)
	if err != nil {
		t.Fatalf("the zone-scoped link-local target %s was not scanned: %v", target, err)
	}
	if result.Host != host {
		t.Errorf("the report names host %q; want %q, with its zone", result.Host, host)
	}
	if !anyProtocolSupported(result.Protocols) {
		t.Errorf("the scan of a zone-scoped target measured no protocol: %+v", result.Protocols)
	}
}

// listenOnALinkLocalAddress serves cfg on the first link-local IPv6 address
// that accepts a listener, on an interface whose name CheckTarget keeps as a
// zone. It returns the listener and the zone-scoped address it is bound to,
// such as fe80::1%lo0.
//
// It skips the calling test unless TLSANALYZER_LINK_LOCAL_LISTENER is 1, and
// does so before it lists an interface or listens. The repository's CI sets
// the variable. It is off by default because a host may bar listeners outside
// 127.0.0.1 and ::1, and an application firewall can hold inbound connections
// to a link-local address.
func listenOnALinkLocalAddress(t *testing.T, cfg *tls.Config) (net.Listener, string) {
	t.Helper()
	if os.Getenv("TLSANALYZER_LINK_LOCAL_LISTENER") != "1" {
		t.Skip("this test serves TLS on a link-local IPv6 address and runs only with " +
			"TLSANALYZER_LINK_LOCAL_LISTENER=1, which the repository's CI sets; it is off by default " +
			"because a host may bar listeners outside 127.0.0.1 and ::1, and an application firewall " +
			"can hold inbound connections to such an address, which would read as a scanner failure")
	}

	interfaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("cannot list network interfaces: %v", err)
	}
	for _, ifc := range interfaces {
		if ifc.Flags&net.FlagUp == 0 || !isZone(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP.To4() != nil || !ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			host := ipNet.IP.String() + "%" + ifc.Name
			ln, err := tls.Listen("tcp", net.JoinHostPort(host, "0"), cfg)
			if err != nil {
				continue
			}
			t.Cleanup(func() { _ = ln.Close() })
			return ln, host
		}
	}
	t.Skip("no interface here has a link-local IPv6 address that accepts a listener")
	return nil, ""
}

// handshakeControl completes a TLS handshake with the listener at target as a
// plain client that does not verify the certificate, and then closes the
// connection. The bound covers the connection and the handshake together, so a
// host that holds either one fails the control within bound, and a test can
// tell that host from a scanner failure before it scans.
func handshakeControl(target string, bound time.Duration) error {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: bound}, "tcp", target,
		&tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// TestHandshakeControlNamesAHeldListener checks the control that
// TestAZoneScopedLinkLocalTargetIsScanned runs before its scan, with listeners
// on 127.0.0.1 only. A listener that accepts the connection and never answers
// stands in for a host that holds inbound connections: the control fails once
// its bound has passed, well before a scan would time out. A listener that
// completes the handshake passes the control.
func TestHandshakeControlNamesAHeldListener(t *testing.T) {
	t.Run("held", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen on 127.0.0.1: %v", err)
		}
		held := make(chan net.Conn, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				close(held)
				return
			}
			held <- conn
		}()
		t.Cleanup(func() {
			_ = ln.Close()
			if conn, ok := <-held; ok {
				_ = conn.Close()
			}
		})

		const bound = 1 * time.Second
		start := time.Now()
		err = handshakeControl(ln.Addr().String(), bound)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("the control completed a handshake with %s, whose listener holds the connection without answering", ln.Addr())
		}
		if elapsed < bound || elapsed >= 3*time.Second {
			t.Errorf("the control returned %q after %v; want it once its %v bound has passed and under 3s", err, elapsed, bound)
		}
	})

	t.Run("served", func(t *testing.T) {
		notBefore, notAfter := validFrom()
		cert := issueLeaf(t, []string{"localhost"}, nil, notBefore, notAfter)
		host, port := startTLSServerWithConfig(t, &tls.Config{Certificates: []tls.Certificate{cert.serving}})
		addr := net.JoinHostPort(host, strconv.Itoa(port))

		if err := handshakeControl(addr, 5*time.Second); err != nil {
			t.Fatalf("the control failed against the listener at %s, which completes every handshake: %v", addr, err)
		}
	})
}
