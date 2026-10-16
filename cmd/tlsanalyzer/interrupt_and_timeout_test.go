package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/csnp/qramm-tls-analyzer/internal/analyzer"
	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
)

// TestTheTimeoutFlagBoundsEachConnectionAttempt guards the mapping from
// --timeout to the scanner. It was halved with integer division, so --timeout 7
// allowed 3 seconds, and --timeout 1 became 0, which the dialer reads as no
// timeout at all: a server that accepted TCP and never answered kept the scan
// alive for minutes.
func TestTheTimeoutFlagBoundsEachConnectionAttempt(t *testing.T) {
	previous := timeout
	defer func() { timeout = previous }()

	for _, seconds := range []int{1, 7, 30} {
		timeout = seconds
		cfg := scannerConfig()

		want := time.Duration(seconds) * time.Second
		if cfg.ConnectTimeout != want {
			t.Errorf("--timeout %d bounds each connection attempt at %v, want %v",
				seconds, cfg.ConnectTimeout, want)
		}
		// One target's scan is a name lookup and then the probes, each allowed
		// the full connection timeout. A whole-target bound below twice that
		// would cut a probe short, and a probe cut short reads as a feature the
		// server lacks.
		if cfg.Timeout < 2*cfg.ConnectTimeout {
			t.Errorf("--timeout %d bounds the whole target at %v, which is less than "+
				"the lookup and the probes may each take (%v)",
				seconds, cfg.Timeout, cfg.ConnectTimeout)
		}
	}
}

// TestEveryOutcomeMapsToItsDocumentedExitCode pins the exit codes --help and
// the README document, including the two a signal produces. 128 plus the
// signal number is the shell's own convention, so a script can tell Ctrl+C
// from a scan that failed.
func TestEveryOutcomeMapsToItsDocumentedExitCode(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"success", nil, 0},
		{"scan failure", errors.New("scan failed: could not connect"), exitScanFailed},
		{"policy gate", &policyGateError{"policy not satisfied by a.example"}, exitPolicyFailed},
		{"SIGINT", &interruptedError{signal: syscall.SIGINT}, 130},
		{"SIGTERM", &interruptedError{signal: syscall.SIGTERM}, 143},
		// The single-target path wraps scan errors, and the wrapper has to
		// keep the chain for the code to survive it.
		{"wrapped SIGINT", fmt.Errorf("scan failed: %w",
			sanitize.WrapError(&interruptedError{signal: syscall.SIGINT})), 130},
	}

	for _, tc := range cases {
		if got := exitCodeFor(tc.err); got != tc.want {
			t.Errorf("%s: exit code %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestAnInterruptedSingleScanReportsNothing covers Ctrl+C during a one-host
// scan. Every probe the interruption cut short fails, and the scan then
// reported those failures as the target being unreachable and exited 1, after
// printing that it was shutting down. A failure the user caused by stopping
// the scan is not a fact about the target.
func TestAnInterruptedSingleScanReportsNothing(t *testing.T) {
	previousFormat := outputFormat
	outputFormat = "text"
	defer func() { outputFormat = previousFormat }()

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	scan := func(ctx context.Context, target string) (*types.ScanResult, error) {
		cancel(&interruptedError{signal: syscall.SIGINT})
		return nil, fmt.Errorf("could not connect to %s:443: operation was canceled", target)
	}

	var buf bytes.Buffer
	err := scanSingleTarget(ctx, scan, analyzer.NewCNSA2Analyzer(),
		analyzer.NewPolicyEvaluator(), "a.example", nil, &buf)

	var stopped *interruptedError
	if !errors.As(err, &stopped) {
		t.Fatalf("an interrupted scan was reported as %v, not as stopped", err)
	}
	if code := exitCodeFor(err); code != 130 {
		t.Errorf("an interrupted scan exits %d, want 130", code)
	}
	for _, wrong := range []string{"scan failed", "could not connect", "a.example"} {
		if strings.Contains(err.Error(), wrong) {
			t.Errorf("the interruption is reported with %q: %q", wrong, err)
		}
	}
	if buf.Len() != 0 {
		t.Errorf("an interrupted scan wrote a report:\n%s", buf.String())
	}
}

// TestAnInterruptedBatchListsNoTargetAsFailed covers SIGTERM during a sweep.
// The targets that had not finished were listed as targets that could not be
// scanned, which tells an operator their hosts are down when nothing was
// wrong with them.
func TestAnInterruptedBatchListsNoTargetAsFailed(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			previousFormat, previousConcurrency, previousSkipCNSA2 :=
				outputFormat, concurrency, skipCNSA2
			outputFormat, concurrency, skipCNSA2 = format, 2, true
			defer func() {
				outputFormat, concurrency, skipCNSA2 =
					previousFormat, previousConcurrency, previousSkipCNSA2
			}()

			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)

			// The first target finishes. The second is in flight when the
			// signal arrives, and the rest have not started.
			var once sync.Once
			scan := func(ctx context.Context, target string) (*types.ScanResult, error) {
				if target == batchTargets[0] {
					return &types.ScanResult{Target: target}, nil
				}
				once.Do(func() { cancel(&interruptedError{signal: syscall.SIGTERM}) })
				<-ctx.Done()
				return nil, fmt.Errorf("could not connect to %s:443: %w", target, ctx.Err())
			}

			var buf bytes.Buffer
			err := scanBatchTargets(ctx, scan, analyzer.NewCNSA2Analyzer(),
				analyzer.NewPolicyEvaluator(), batchTargets, nil, &buf)

			var stopped *interruptedError
			if !errors.As(err, &stopped) {
				t.Fatalf("an interrupted sweep was reported as %v, not as stopped", err)
			}
			if code := exitCodeFor(err); code != 143 {
				t.Errorf("a sweep stopped by SIGTERM exits %d, want 143", code)
			}
			for _, target := range batchTargets {
				if strings.Contains(err.Error(), target) {
					t.Errorf("the interruption names %s as if it could not be scanned: %q",
						target, err)
				}
				if strings.Contains(buf.String(), target) {
					t.Errorf("an interrupted sweep reported %s:\n%s", target, buf.String())
				}
			}
		})
	}
}
