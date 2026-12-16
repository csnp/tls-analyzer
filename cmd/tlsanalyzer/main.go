// Package main provides the CLI entry point for qramm-tls-analyzer.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/csnp/qramm-tls-analyzer/internal/analyzer"
	"github.com/csnp/qramm-tls-analyzer/internal/reporter"
	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
	"github.com/csnp/qramm-tls-analyzer/internal/scanner"
	"github.com/csnp/qramm-tls-analyzer/pkg/analyze"
	"github.com/csnp/qramm-tls-analyzer/pkg/types"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"
)

var (
	version = "0.5.0"
	commit  = "dev"
	date    = "unknown"
)

// CLI flags
var (
	outputFormat string
	outputFile   string
	timeout      int
	noColor      bool
	jsonCompact  bool
	port         int
	sni          string
	connectTo    string
	skipVulns    bool
	skipQuantum  bool
	skipCNSA2    bool
	policyName   string
	policyFile   string
	targetsFile  string
	concurrency  int

	allowSingleLabel bool
)

// Exit codes. A compliance check that cannot fail a build is not a gate, and
// policy non-compliance exited 0, so --policy could report 35 HIGH violations
// and still let a pipeline through. The codes are separate so a job can tell a
// failed policy from a scan that could not run at all, and they are documented
// in --help and the README rather than only here.
const (
	exitScanFailed   = 1
	exitPolicyFailed = 2
)

// policyGateError reports that a policy was applied and the target either did
// not satisfy it or could not be fully evaluated against it. Both are failures
// of the gate: a verdict that skipped rules has not established compliance, and
// the policy score only rises when a rule is not evaluated.
type policyGateError struct{ message string }

func (e *policyGateError) Error() string { return e.message }

func main() {
	if err := rootCmd.Execute(); err != nil {
		var gate *policyGateError
		if errors.As(err, &gate) {
			os.Exit(exitPolicyFailed)
		}
		os.Exit(exitScanFailed)
	}
}

// policyOutcome turns policy results into the process outcome.
//
// Scan failures are the caller's to report first: a target that was never
// reached has no policy verdict, and reporting it as non-compliant would be a
// verdict about nothing.
func policyOutcome(results []*types.ScanResult) error {
	var failed, incomplete []string

	for _, result := range results {
		if result == nil || result.PolicyResult == nil {
			continue
		}
		// The target is untrusted text on its way to a terminal, exactly as it is
		// in batchOutcome below, which scrubs the same field with the same
		// reasoning. This function did not, and one variable printed raw at one of
		// two sites is this release's own defect shape. No exploit was
		// demonstrated, because a hostname carrying control bytes does not
		// resolve, so a target that reaches a policy verdict has already been
		// resolved; the asymmetry is closed on the argument that a print site's
		// safety should not rest on a property of the resolver.
		target := sanitize.ForReport(result.Target, sanitize.MaxReportDetail)
		if !result.PolicyResult.Compliant {
			failed = append(failed, target)
		} else if !result.PolicyResult.Complete {
			// A compliant verdict that skipped rules has not established
			// compliance with the policy, only with the part of it that ran.
			incomplete = append(incomplete, target)
		}
	}

	switch {
	case len(failed) > 0 && len(incomplete) > 0:
		return &policyGateError{fmt.Sprintf(
			"policy not satisfied by %s; and not fully evaluated against %s",
			strings.Join(failed, ", "), strings.Join(incomplete, ", "))}
	case len(failed) > 0:
		return &policyGateError{fmt.Sprintf(
			"policy not satisfied by %s", strings.Join(failed, ", "))}
	case len(incomplete) > 0:
		return &policyGateError{fmt.Sprintf(
			"policy could not be fully evaluated against %s, so compliance is not "+
				"established. See the rules listed as not evaluated",
			strings.Join(incomplete, ", "))}
	}

	return nil
}

var rootCmd = &cobra.Command{
	Use:   "tlsanalyzer [target]",
	Short: "QRAMM TLS Analyzer - Quantum-ready TLS security assessment",
	Long:  longDescription(),
	Args:  atMostOneTarget,
	RunE:  runScan,

	// A runtime failure is not a usage mistake. Every error, including an
	// unreachable host, printed the error and then the whole ~30 line usage
	// block after it, which buried the one line that mattered. Cobra still
	// prints "Error: ..." itself; --help remains the way to see usage.
	SilenceUsage: true,
}

// longDescription builds the --help body, with every number in it RENDERED from
// the code that produces it rather than restated beside it.
//
// The help used to carry its own copy of what each grade requires and said "Q+
// ready: hybrid or full PQC key exchange in place", which the grader does not
// do: hybrid key exchange with a classical certificate scores 64 and grades Q,
// and Q+ was never observed on a hybrid host. The tests written for that pinned
// the grader from both sides and read no help text at all, so they guarded the
// one direction that had not gone wrong, and they passed unchanged against the
// tree before the fix. A restatement can be false; a rendering cannot.
func longDescription() string {
	hybridWithClassicalCert := scanner.QuantumScoreFor(
		scanner.QuantumHybridKeyExchangeScore, scanner.QuantumClassicalCertificateScore)

	return fmt.Sprintf(`QRAMM TLS Analyzer performs comprehensive TLS security analysis
with a focus on post-quantum cryptography readiness.

It analyzes:
  • TLS protocol versions supported
  • Cipher suites and key exchanges
  • Certificate validity and strength
  • Quantum vulnerability assessment
  • CNSA 2.0 compliance timeline
  • Security vulnerabilities and misconfigurations

Quantum Ready grades, from the quantum readiness score:
  %s

  The score weights the key exchange at %d and the certificate at %d, so a
  server offering hybrid key exchange with a classical certificate scores %d
  and grades %s, not %s. %s needs either a full post-quantum key exchange, which
  is yours to deploy, or hybrid key exchange plus a post-quantum certificate,
  which is not: no publicly trusted CA issues one yet. So a host running hybrid
  key exchange is at the best posture most operators can reach today. The
  QUANTUM RISK ASSESSMENT section of the report says that in full, and the
  recommendations say to track CA readiness rather than asking for work that
  cannot be done.

TLS Security grades:
  %s

Exit codes:`,
		scanner.DescribeBands(scanner.QuantumGradeBands()),
		scanner.QuantumKeyExchangeWeight,
		scanner.QuantumCertificateWeight,
		hybridWithClassicalCert,
		scanner.QuantumGradeFor(hybridWithClassicalCert),
		scanner.QuantumGradeBands()[0].Letter,
		scanner.QuantumGradeBands()[0].Letter,
		scanner.DescribeBands(scanner.TLSGradeBands()),
	) + `
  0  scanned, and any policy applied was fully evaluated and satisfied
  1  the scan could not be completed
  2  a policy was applied and the target did not satisfy it, or the policy
     could not be fully evaluated, which does not establish compliance

Examples:
  tlsanalyzer example.com
  tlsanalyzer example.com:8443
  tlsanalyzer example.com --format json
  tlsanalyzer example.com --format html -o report.html
  tlsanalyzer example.com --format cbom -o inventory.json
  tlsanalyzer example.com --policy cnsa-2.0-2027
  tlsanalyzer --targets hosts.txt --format json`
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Args:  noArguments(""),
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Print(versionText())
	},
}

// versionText is what `tlsanalyzer version` and `tlsanalyzer --version` print.
func versionText() string {
	return fmt.Sprintf("qramm-tls-analyzer %s\n  commit: %s\n  built:  %s\n\n"+
		"Part of the QRAMM Toolkit by CSNP (https://csnp.org)\n", version, commit, date)
}

var policiesCmd = &cobra.Command{
	Use:   "policies",
	Short: "List available security policies",
	Args: noArguments("To print one policy, give its name to print-policy, " +
		"for example: tlsanalyzer print-policy strict"),
	Run: func(cmd *cobra.Command, args []string) {
		evaluator := analyzer.NewPolicyEvaluator()
		policies := evaluator.ListPolicies()

		fmt.Println("\nAvailable Security Policies:")
		fmt.Println("─────────────────────────────────────────────────────────")
		for _, name := range policies {
			policy, _ := evaluator.GetPolicy(name)
			fmt.Printf("\n  %s\n", colorBold(name))
			fmt.Printf("    %s\n", policy.Description)
			if policy.Rules.Quantum.CNSA2TargetYear > 0 {
				fmt.Printf("    CNSA 2.0 Target: %d\n", policy.Rules.Quantum.CNSA2TargetYear)
			}
		}
		fmt.Println()
	},
}

// printPolicyCmd emits a built-in policy in the exact shape --policy-file
// accepts.
//
// The policy schema was documented nowhere, and unknown keys were silently
// ignored, so a hand-written policy could be accepted, applied to nothing and
// reported as compliant. Unknown keys are refused now, which makes having a
// correct starting point part of the fix rather than a convenience.
var printPolicyCmd = &cobra.Command{
	Use:   "print-policy [name]",
	Short: "Print a built-in policy as YAML, to copy as a starting point",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		evaluator := analyzer.NewPolicyEvaluator()
		policy, ok := evaluator.GetPolicy(args[0])
		if !ok {
			names := evaluator.ListPolicies()
			sort.Strings(names)
			return fmt.Errorf("unknown policy: %s. Available: %s",
				sanitize.ForReport(args[0], sanitize.MaxReportDetail), strings.Join(names, ", "))
		}

		out, err := yaml.Marshal(policy)
		if err != nil {
			return fmt.Errorf("failed to render policy as YAML: %w", err)
		}

		fmt.Printf("# Built-in policy %q, in the shape --policy-file accepts.\n", policy.Name)
		fmt.Print(printPolicyHeader())
		fmt.Print(string(out))
		return nil
	},
}

// printPolicyHeader describes the schema shown by print-policy.
//
// It is a function so a test can hold it to what the loader actually accepts.
// It read "Every key below is part of the schema. Any other key is refused.",
// which was false: `extends` is accepted and is not printed here, because a
// built-in policy inherits from nothing. This is the only surface that shows a
// user the schema, so the header left `extends` undiscoverable while the
// policy-refusal messages tell the reader to reach for it.
func printPolicyHeader() string {
	return "# Every key below is part of the schema. The one key not shown here is\n" +
		"# 'extends: <built-in policy name>', which inherits that policy's rules and\n" +
		"# lets this file override individual ones. Any other key is refused.\n"
}

func init() {
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(policiesCmd)
	rootCmd.AddCommand(printPolicyCmd)

	// --version answered "unknown flag". With Version set, cobra answers the
	// flag before it checks arguments or runs a scan, and prints the version
	// template, which here is the version command's own text. The text reaches
	// the template through a function instead of being parsed as one, because
	// cobra panics on a template that does not parse.
	rootCmd.Version = version
	cobra.AddTemplateFunc("versionText", versionText)
	rootCmd.SetVersionTemplate("{{versionText}}")

	// Suppressing the usage block leaves a flag mistake with no next step, so
	// point at --help explicitly rather than printing every flag.
	//
	// pflag quotes the offending argument back ("unknown flag: --x", `invalid
	// argument "y" for "-t, --timeout"`), and the invocation is one of the three
	// enumerated sources of untrusted text, so this message is the same forgery
	// surface as the report. The wrapper keeps the error chain intact so cobra
	// still classifies it as a usage error.
	rootCmd.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		if refused := flagValueError(err); refused != nil {
			return refused
		}
		return fmt.Errorf("%w\nRun 'tlsanalyzer --help' to see the available flags",
			sanitize.WrapError(err))
	})

	// Output options
	rootCmd.Flags().StringVarP(&outputFormat, "format", "f", "text",
		"Output format: text, json, sarif, cbom, html")
	rootCmd.Flags().StringVarP(&outputFile, "output", "o", "",
		"Output file (default: stdout)")
	// Persistent, so the policies listing, which is bold on a terminal, takes
	// it too. Defined on the scan alone, `policies --no-color` was refused as an
	// unknown flag.
	rootCmd.PersistentFlags().BoolVar(&noColor, "no-color", false,
		"Disable colored output")
	rootCmd.Flags().BoolVar(&jsonCompact, "compact", false,
		"Compact JSON output (no indentation)")

	// Connection options
	rootCmd.Flags().IntVarP(&timeout, "timeout", "t", 30,
		"Connection timeout in seconds")
	rootCmd.Flags().IntVarP(&port, "port", "p", 443,
		"Target port, 1-65535, overrides a port in the target")
	rootCmd.Flags().StringVar(&sni, "sni", "",
		"Server Name Indication (SNI) to use")
	rootCmd.Flags().StringVar(&connectTo, "connect-to", "",
		"Connect to this IP address instead of looking up the\n"+
			"target's host name. The host name is still sent as the\n"+
			"SNI, unless --sni is given, and named in the report")

	// Scan options
	rootCmd.Flags().BoolVar(&skipVulns, "skip-vulns", false,
		"Skip vulnerability checks")
	rootCmd.Flags().BoolVar(&skipQuantum, "skip-quantum", false,
		"Skip quantum risk assessment")
	rootCmd.Flags().BoolVar(&skipCNSA2, "skip-cnsa2", false,
		"Skip CNSA 2.0 compliance analysis")

	// Policy options
	rootCmd.Flags().StringVar(&policyName, "policy", "",
		"Apply a security policy (use 'policies' command to list)")
	rootCmd.Flags().StringVar(&policyFile, "policy-file", "",
		"Path to custom policy YAML file")

	// Batch scanning options
	rootCmd.Flags().StringVar(&targetsFile, "targets", "",
		"File with one host name, IP address or host:port per\n"+
			"line. Lines starting with # are skipped. Every line is\n"+
			"checked before anything is looked up, and a file with\n"+
			"any other line is refused")
	rootCmd.Flags().BoolVar(&allowSingleLabel, "allow-single-label", false,
		"Accept a one-word host name, such as intranet, in the\n"+
			"targets file. Without it such a line is refused, since\n"+
			"a token on a line by itself looks the same. localhost\n"+
			"is accepted either way")
	rootCmd.Flags().IntVarP(&concurrency, "concurrency", "c", 10,
		"Number of concurrent scans for batch mode")
}

func runScan(cmd *cobra.Command, args []string) (runErr error) {
	// Collect and check every target. Nothing is looked up until all of them
	// have passed.
	listed, err := collectTargets(args)
	if err != nil {
		return err
	}

	// Validate the flag values before anything else, so that an unusable value is
	// reported as such whether or not a target was supplied. Checking targets
	// first meant "tlsanalyzer --concurrency 0" answered "no targets specified"
	// and said nothing about the concurrency.
	if err := validateFlags(cmd); err != nil {
		return err
	}

	if len(listed) == 0 {
		return fmt.Errorf("no targets specified. Use 'tlsanalyzer example.com' or '--targets file.txt'")
	}

	// Apply --port only when the user actually passed it, so that targets
	// written as host:port keep working and the default never silently
	// rewrites them. A port written into the target itself is checked by the
	// scanner when it parses the target, which is the one place both routes meet.
	if cmd.Flags().Changed("port") {
		for i := range listed {
			listed[i].target = applyPortOverride(listed[i].target, port)
		}
	}

	// Batch mode, and with --format json an array, follows how many targets
	// were listed, not how many remain once repeats are dropped. A targets file
	// naming one host on two lines printed an array in 0.4.1, and printed a
	// single object once repeats were scanned once, so a script reading the
	// array of a --targets run was handed an object.
	batch := len(listed) > 1

	// After the override, so two lines that differ only in the port --port
	// replaced are one target.
	targets, notes := dedupeTargets(listed)
	for _, note := range notes {
		fmt.Fprintln(os.Stderr, note)
	}

	// Handle signals for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Fprintln(os.Stderr, "\nInterrupted, shutting down...")
		cancel()
	}()

	// Configure the analysis. The command scans through pkg/analyze, the
	// package other Go programs import, so both take one code path.
	opts := analyze.Options{
		SNI:            sni,
		ConnectTimeout: connectTimeout(timeout),
		SkipVulns:      skipVulns,
		SkipQuantum:    skipQuantum,
		SkipCNSA2:      skipCNSA2,
	}
	// An empty value given on purpose is refused rather than read as the flag
	// being absent. "--connect-to """, often an unset shell variable, used to
	// fall back to a name lookup without a word, which is the one thing the
	// flag exists to prevent.
	if cmd.Flags().Changed("connect-to") && connectTo == "" {
		return errors.New("--connect-to: the value is empty. Give one IPv4 or IPv6 address, " +
			"for example: --connect-to 192.0.2.10, or leave the flag out to look the name up")
	}
	if connectTo != "" {
		// One address is one host, so it cannot stand in for every line of a
		// targets file.
		if batch {
			return errors.New("--connect-to names one address, so it takes one target, " +
				"and was given " + strconv.Itoa(len(listed)))
		}
		addr, err := connectToAddress(connectTo)
		if err != nil {
			return err
		}
		opts.Addresses = []netip.Addr{addr}
	}

	// Setup output
	output := os.Stdout
	if outputFile != "" {
		f, err := os.Create(outputFile)
		if err != nil {
			// The os error quotes the path back, and the path came from the
			// invocation, which this tool treats as untrusted text.
			return fmt.Errorf("failed to create output file: %w", sanitize.WrapError(err))
		}
		// An error closing the report file fails the run, unless the run had
		// already failed. The error used to be dropped.
		defer func() {
			if err := f.Close(); err != nil && runErr == nil {
				runErr = fmt.Errorf("failed to write output file: %w", sanitize.WrapError(err))
			}
		}()
		output = f
	}

	// Load policy if specified
	var policy *types.Policy
	if policyName != "" || policyFile != "" {
		evaluator := analyzer.NewPolicyEvaluator()
		if policyFile != "" {
			policy, err = evaluator.LoadPolicy(policyFile)
			if err != nil {
				return fmt.Errorf("failed to load policy: %w", err)
			}
		} else {
			var ok bool
			policy, ok = evaluator.GetPolicy(policyName)
			if !ok {
				return fmt.Errorf("unknown policy: %s (use 'policies' command to list available policies)",
					sanitize.ForReport(policyName, sanitize.MaxReportDetail))
			}
		}
	}

	scan := func(ctx context.Context, target string) (*types.ScanResult, error) {
		return analyze.ScanTarget(ctx, target, opts)
	}
	policyEvaluator := analyzer.NewPolicyEvaluator()
	policyEvaluator.ServerName = sni

	// Determine if batch mode
	if !batch {
		// Single target mode
		return scanSingleTarget(ctx, scan, policyEvaluator, targets[0], policy, output)
	}

	// Batch mode
	return scanBatchTargets(ctx, scan, policyEvaluator, targets, policy, output)
}

// connectToAddress reads the --connect-to value: an IPv4 or IPv6 address,
// without brackets or a port. An IPv6 zone is accepted when it is shaped like
// an interface name or number, as it is in a target. The refusal does not
// quote the value, which is invocation text.
func connectToAddress(value string) (netip.Addr, error) {
	refused := errors.New("--connect-to: not an IP address. Give one IPv4 or IPv6 address, " +
		"without brackets or a port, for example: --connect-to 192.0.2.10")
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, refused
	}
	if addr.Is6() {
		if _, _, err := scanner.CheckTarget("[" + value + "]"); err != nil {
			return netip.Addr{}, refused
		}
	}
	return addr, nil
}

// scanFunc performs one scan.
//
// The batch and single paths take the scan as a function rather than a
// *scanner.Scanner so that output ordering can be tested against a completion
// order that is deliberately the reverse of the input order. Nothing else can
// prove the ordering fix, because a real scan finishes in whatever order the
// network allows.
type scanFunc func(ctx context.Context, target string) (*types.ScanResult, error)

func scanSingleTarget(ctx context.Context, scan scanFunc, policyEval *analyzer.PolicyEvaluator, target string, policy *types.Policy, output io.Writer) error {
	result, err := scan(ctx, target)
	if err != nil {
		return fmt.Errorf("scan failed: %w", sanitize.WrapError(err))
	}

	// Evaluate policy if specified
	if policy != nil {
		result.PolicyResult = policyEval.Evaluate(result, policy)
	}

	// Stamp the released binary's version so generated reports carry real
	// provenance rather than the scanner package default.
	result.ScannerVersion = version

	// Create reporter and output. The report is written before any gate result
	// is returned, so a failing policy still prints the findings that explain it.
	rep := createReporter()
	if err := rep.Report(output, result); err != nil {
		return err
	}

	return policyOutcome([]*types.ScanResult{result})
}

func scanBatchTargets(ctx context.Context, scan scanFunc, policyEval *analyzer.PolicyEvaluator, targets []string, policy *types.Policy, output io.Writer) error {
	// Results are written to a fixed slot per target, so batch output follows the
	// order of the targets file. Appending as each scan finished produced an order
	// that varied between identical runs, and did so even at --concurrency 1,
	// because the semaphore does not hand out slots in the order goroutines
	// queued for them. That made a --targets sweep undiffable in CI.
	results := make([]*types.ScanResult, len(targets))
	var wg sync.WaitGroup

	// Semaphore for concurrency control
	sem := make(chan struct{}, concurrency)

	// Progress tracking
	total := len(targets)
	completed := 0
	var progressMu sync.Mutex

	for i, target := range targets {
		wg.Add(1)
		go func(slot int, t string) {
			defer wg.Done()

			sem <- struct{}{}        // Acquire
			defer func() { <-sem }() // Release

			result, err := scan(ctx, t)
			if err != nil {
				result = &types.ScanResult{
					Target:         t,
					Error:          err.Error(),
					Timestamp:      time.Now(),
					ScannerVersion: version,
				}
			} else {
				// Evaluate policy if specified
				if policy != nil {
					result.PolicyResult = policyEval.Evaluate(result, policy)
				}

				// Stamp the released binary's version so generated reports
				// carry real provenance. The scanner package default would
				// otherwise leave every SARIF, CBOM and HTML report claiming a
				// version the user never installed.
				result.ScannerVersion = version
			}

			results[slot] = result

			// Update progress
			progressMu.Lock()
			completed++
			if !noColor && outputFile != "" {
				fmt.Fprintf(os.Stderr, "\rScanning: %d/%d targets completed", completed, total)
			}
			progressMu.Unlock()
		}(i, target)
	}

	wg.Wait()

	if !noColor && outputFile != "" {
		fmt.Fprintln(os.Stderr) // New line after progress
	}

	// Output results.
	//
	// Machine-readable formats are emitted as one document covering the whole
	// batch. Concatenating one JSON object per target produced a stream that
	// only lenient parsers such as jq accept; json.load and every strict parser
	// reject it, which broke the documented
	// "tlsanalyzer --targets hosts.txt --format json" workflow.
	if outputFormat == "json" {
		// Through the same writer the single-target path uses, so the control
		// characters encoding/json leaves raw are escaped here too. A batch sweep
		// is the shape most likely to be saved and opened later, and this was the
		// fourth JSON encoder in the tool with its own opinion.
		indent := "  "
		if jsonCompact {
			indent = ""
		}
		if err := reporter.WriteJSON(output, results, indent); err != nil {
			return err
		}
		return batchOutcome(results)
	}

	rep := createReporter()
	// SARIF, CBOM and HTML write the whole batch as one document. One document
	// per target, back to back, was invalid JSON for SARIF and CBOM and five
	// HTML documents in one file for HTML.
	if batchRep, ok := rep.(reporter.BatchReporter); ok {
		if err := batchRep.ReportBatch(output, results); err != nil {
			return err
		}
		return batchOutcome(results)
	}
	for _, result := range results {
		if err := rep.Report(output, result); err != nil {
			return err
		}
		if outputFormat == "text" {
			// Separator between results
			if _, err := fmt.Fprintln(output); err != nil {
				return err
			}
		}
	}

	return batchOutcome(results)
}

// batchOutcome fails the run when any target could not be scanned.
//
// Batch mode exited 0 with nothing on stderr even when every target failed, so
// "tlsanalyzer --targets hosts.txt && deploy" proceeded on a sweep that measured
// nothing. The single-target path has always exited non-zero for the same
// failure; this makes the two agree.
func batchOutcome(results []*types.ScanResult) error {
	failed := make([]string, 0, len(results))
	for _, result := range results {
		if result != nil && result.Error != "" {
			failed = append(failed, result.Target)
		}
	}

	// These names came from the targets file, so they are untrusted text on their
	// way to a terminal. stderr is not the report, but it shares the terminal with
	// it, and a sweep prints this line after every report it produced.
	for i := range failed {
		failed[i] = sanitize.ForReport(failed[i], sanitize.MaxReportDetail)
	}

	switch len(failed) {
	case 0:
		// Nothing failed to scan, so any remaining failure is the policy gate's.
		return policyOutcome(results)
	case len(results):
		return fmt.Errorf("no targets could be scanned (%d of %d failed): %s",
			len(failed), len(results), strings.Join(failed, ", "))
	default:
		return fmt.Errorf("%d of %d targets could not be scanned: %s",
			len(failed), len(results), strings.Join(failed, ", "))
	}
}

// applyPortOverride attaches the --port value to a target.
//
// The flag was previously declared and documented but never read, so
// "tlsanalyzer host -p 8443" silently scanned port 443 and reported a confident
// grade for a port the user never asked about. Only an explicitly provided flag
// overrides, so a target written as host:port keeps working on its own.
func applyPortOverride(target string, portOverride int) string {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		// No port present. Strip any brackets so JoinHostPort can re-add them
		// for an IPv6 literal rather than double-bracketing it.
		host = strings.TrimSuffix(strings.TrimPrefix(target, "["), "]")
	}
	return net.JoinHostPort(host, strconv.Itoa(portOverride))
}

// listedTarget is one checked target and where it was given.
type listedTarget struct {
	target string
	line   int // line number in the targets file, 0 for the command line
}

// refusedLine is a line of the targets file that is not a target. It holds the
// line number and the reason, and never the line.
type refusedLine struct {
	line   int
	reason string
}

// maxRefusedLinesShown is how many refused lines a refusal lists by number.
const maxRefusedLinesShown = 5

// collectTargets reads every target and checks all of them before anything is
// looked up.
//
// Up to 0.4.1 every line that was not blank or a comment was a target: it was
// printed in the report and in the closing error, and looked up. Pointed at the
// wrong file, one holding passwords or tokens, the tool printed them and handed
// some of them to the name lookup. Now one line that is not a target stops the
// run before the first lookup, and the message gives line numbers and reasons,
// never the line.
func collectTargets(args []string) ([]listedTarget, error) {
	var targets []listedTarget

	// From command line
	if len(args) > 0 {
		if _, _, err := scanner.CheckTarget(args[0]); err != nil {
			return nil, fmt.Errorf("cannot scan the target on the command line: %w. "+
				"Give one host name, IP address or host:port, for example: tlsanalyzer example.com:443", err)
		}
		targets = append(targets, listedTarget{target: args[0]})
	}

	// From file
	if targetsFile != "" {
		file, err := os.Open(targetsFile)
		if err != nil {
			// Same reasoning as the output file: the os error carries the path.
			return nil, fmt.Errorf("failed to open targets file: %w", sanitize.WrapError(err))
		}
		defer func() { _ = file.Close() }()

		var refused []refusedLine
		fromFile := 0
		lines := bufio.NewScanner(file)
		for number := 1; lines.Scan(); number++ {
			text := lines.Text()
			if number == 1 {
				// Some Windows editors and PowerShell start a UTF-8 file with a
				// byte order mark. TrimSpace leaves U+FEFF in place, so the
				// first line was refused, and the refusal never shows the line,
				// so nothing on screen explained why.
				text = strings.TrimPrefix(text, "\xef\xbb\xbf")
			}
			line := strings.TrimSpace(text)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			host, _, err := scanner.CheckTarget(line)
			if err != nil {
				refused = append(refused, refusedLine{line: number, reason: err.Error()})
				continue
			}
			if !allowSingleLabel && isSingleLabel(host) {
				refused = append(refused, refusedLine{line: number, reason: reasonSingleLabel})
				continue
			}
			targets = append(targets, listedTarget{target: line, line: number})
			fromFile++
		}
		if err := lines.Err(); err != nil {
			// bufio quotes the path in its read errors as well.
			return nil, fmt.Errorf("failed to read targets file: %w", sanitize.WrapError(err))
		}

		if len(refused) > 0 {
			return nil, refusedLinesError(targetsFile, refused)
		}
		if fromFile == 0 {
			return nil, fmt.Errorf("the targets file has no targets: %s holds only comments and "+
				"blank lines. Put one host name, IP address or host:port on each line",
				sanitize.ForReport(targetsFile, sanitize.MaxReportDetail))
		}
	}

	return targets, nil
}

// reasonSingleLabel is why a targets file line whose host is one word is
// refused. Like the reasons scanner.CheckTarget gives, it names nothing from the
// line.
const reasonSingleLabel = "a single word, accepted as a host name only with --allow-single-label"

// isSingleLabel reports whether host, as scanner.CheckTarget returns it, is a
// host name of one label other than localhost.
//
// A word of letters, digits, '-' and '_' is a valid host name, as localhost
// is, so the target check passes a token that sits on a line by itself, and the
// line was looked up: the 0.5.0 changelog records such a line reaching the DNS
// server on Linux. A targets file line naming such a host is refused unless
// --allow-single-label is given. localhost is reserved for the machine itself
// (RFC 6761), so it is accepted without the flag, with or without a trailing
// dot and in any case. A target typed on the command line is not checked for
// this, since it was written as a target.
func isSingleLabel(host string) bool {
	name := strings.TrimSuffix(host, ".")
	if strings.ContainsAny(name, ".:") {
		// More than one label, or an IP address.
		return false
	}
	return !strings.EqualFold(name, "localhost")
}

// refusedLinesError names the targets file the way the open and read errors do,
// counts the refused lines and lists the first few by number and reason.
func refusedLinesError(path string, refused []refusedLine) error {
	var b strings.Builder
	what := "lines that are not targets"
	if len(refused) == 1 {
		what = "line that is not a target"
	}
	fmt.Fprintf(&b, "the targets file %s has %d %s, so nothing was looked up or scanned:",
		sanitize.ForReport(path, sanitize.MaxReportDetail), len(refused), what)
	for i, r := range refused {
		if i == maxRefusedLinesShown {
			fmt.Fprintf(&b, "\n  and %d more", len(refused)-maxRefusedLinesShown)
			break
		}
		fmt.Fprintf(&b, "\n  line %d: %s", r.line, r.reason)
	}
	b.WriteString("\nEach line holds one host name, IP address or host:port, and lines starting " +
		"with # are skipped. Correct or remove the lines listed, or put # in front of them.")
	return errors.New(b.String())
}

// dedupeTargets keeps the first of any target listed more than once, and
// returns a note for each one dropped.
//
// Two entries are the same target when their hosts match ignoring case and they
// name the same port, with 443 where none is written. A repeated host was
// scanned once per listing, so a sweep did the same work twice and reported it
// twice. The note may name the target, because it passed the check.
func dedupeTargets(listed []listedTarget) ([]string, []string) {
	var targets []string
	var places [][]int
	index := make(map[string]int)

	for _, l := range listed {
		key := l.target
		if host, port, err := scanner.CheckTarget(l.target); err == nil {
			key = net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
		}
		if i, ok := index[key]; ok {
			places[i] = append(places[i], l.line)
			continue
		}
		index[key] = len(targets)
		targets = append(targets, l.target)
		places = append(places, []int{l.line})
	}

	var notes []string
	for i, where := range places {
		if len(where) > 1 {
			notes = append(notes, fmt.Sprintf("Note: %s is listed %s. It is scanned once.",
				sanitize.ForReport(targets[i], sanitize.MaxReportDetail), describePlaces(where)))
		}
	}
	return targets, notes
}

// describePlaces says where a target was listed: "on lines 1 and 3 of the
// targets file", or "on the command line and on line 3 of the targets file".
func describePlaces(where []int) string {
	var parts, numbers []string
	for _, line := range where {
		if line == 0 {
			parts = append(parts, "on the command line")
			continue
		}
		numbers = append(numbers, strconv.Itoa(line))
	}
	switch len(numbers) {
	case 0:
	case 1:
		parts = append(parts, "on line "+numbers[0]+" of the targets file")
	default:
		parts = append(parts, "on lines "+strings.Join(numbers[:len(numbers)-1], ", ")+
			" and "+numbers[len(numbers)-1]+" of the targets file")
	}
	return strings.Join(parts, " and ")
}

// connectTimeout is the time each connection of a scan may take, half of
// --timeout. It was timeout/2 in whole seconds, which is 0 for --timeout 1, and
// a dial reads 0 as no timeout at all, the case validateFlags refuses for
// --timeout itself.
func connectTimeout(timeoutSeconds int) time.Duration {
	return time.Duration(timeoutSeconds) * time.Second / 2
}

// atMostOneTarget takes at most one target from the command line. cobra's own
// message, "accepts at most 1 arg(s), received 2", gave no way forward for the
// usual reason to pass two, which is wanting to scan both.
func atMostOneTarget(cmd *cobra.Command, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("tlsanalyzer takes one target on the command line, and was given %d. "+
			"To scan several, put one per line in a file and pass it with --targets, "+
			"for example: tlsanalyzer --targets hosts.txt", len(args))
	}
	return nil
}

// noArguments refuses arguments to a command that takes none, and adds next to
// the refusal when it is not empty. With no check, `policies extra` printed the
// listing and exited 0, and `version extra` printed the version, while
// `print-policy strict extra` refused its extra argument.
//
// The refusal counts the arguments and does not quote them, because they are
// invocation text, the third source in the sanitize package comment.
// cobra.NoArgs quotes the first one and calls it an unknown command.
func noArguments(next string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return nil
		}
		msg := fmt.Sprintf("%s takes no arguments, and was given %d", cmd.CommandPath(), len(args))
		if next != "" {
			msg += ". " + next
		}
		return errors.New(msg)
	}
}

// flagValueError answers a flag value pflag could not read in the shape
// validateFlags answers one it read but cannot use, so `--timeout abc` and
// `--timeout 0` open the same way. pflag's own message quoted the error of the
// Go function that failed:
//
//	invalid argument "abc" for "-t, --timeout" flag: strconv.ParseInt: parsing "abc": invalid syntax
//
// It returns nil for any other error, which keeps the generic message.
func flagValueError(err error) error {
	var invalid *pflag.InvalidValueError
	if !errors.As(err, &invalid) || invalid.GetFlag() == nil {
		return nil
	}
	flag := invalid.GetFlag()

	var want string
	switch flag.Value.Type() {
	case "int":
		want = "must be a whole number"
		if flag.Name == "timeout" {
			want += " of seconds"
		}
		// A whole number outside the range of a 64-bit integer is refused too,
		// and telling its writer to give a whole number would not say why.
		if errors.Is(err, strconv.ErrRange) {
			want = "out of range"
		}
	case "bool":
		want = "must be true or false"
	default:
		return nil
	}

	// The value is invocation text and is repeated, so it goes through %q,
	// which escapes its control characters, and Bound, which caps its length:
	// the pairing sanitize.Bound exists for.
	return &flagValueRefusal{
		message: fmt.Sprintf("--%s: invalid value %q: %s",
			flag.Name, sanitize.Bound(invalid.GetValue(), sanitize.MaxReportDetail), want),
		err: err,
	}
}

// flagValueRefusal carries flagValueError's message and keeps the error chain
// intact, as the generic flag error does.
type flagValueRefusal struct {
	message string
	err     error
}

func (e *flagValueRefusal) Error() string { return e.message }

func (e *flagValueRefusal) Unwrap() error { return e.err }

// validateFlags rejects every flag value the tool cannot act on, before any
// target is resolved or any connection is attempted.
//
// --port was the only numeric flag that was checked. --concurrency 0 hung
// forever on an unbuffered semaphore with nothing on either stream,
// --concurrency -1 panicked out of make() with a Go stack trace that also printed
// absolute source paths, and --timeout 0 or a negative value meant no timeout at
// all, so a single unresponsive host wedged an entire sweep.
func validateFlags(cmd *cobra.Command) error {
	// Reject an unrecognized format rather than falling back to text. A pipeline
	// asking for "--format JSON" previously received a text report and a success
	// exit code, so the mistake was invisible until something downstream failed
	// to parse it.
	if err := validateFormat(outputFormat); err != nil {
		return err
	}

	if cmd.Flags().Changed("port") {
		if err := scanner.ValidatePort(port); err != nil {
			return fmt.Errorf("--port: %w", err)
		}
	}

	if concurrency < 1 {
		return fmt.Errorf("--concurrency: invalid value %d: must be at least 1", concurrency)
	}

	if timeout < 1 {
		return fmt.Errorf("--timeout: invalid value %d: must be at least 1 second", timeout)
	}

	// Both flags name a policy and only one can be applied. --policy-file won
	// silently, so a run could be evaluated against a different policy than the
	// one the command line most visibly asked for, with nothing in the output
	// saying which had been used.
	if policyName != "" && policyFile != "" {
		// Both values come from the invocation, which this tool treats as
		// untrusted text, and policyName is already scrubbed where it is printed
		// as an unknown policy. Printing the same variable raw here was the split
		// that makes "fixing one print site is not fixing the class" concrete.
		return fmt.Errorf(
			"--policy %s and --policy-file %s both name a policy, and only one can be applied. "+
				"Pass one of them",
			sanitize.ForReport(policyName, sanitize.MaxReportDetail),
			sanitize.ForReport(policyFile, sanitize.MaxReportDetail))
	}

	return nil
}

// supportedFormats lists the accepted --format values, in help-text order.
var supportedFormats = []string{"text", "json", "sarif", "cbom", "html"}

// validateFormat rejects an unknown output format. Matching is case-sensitive
// so that "--format JSON" fails loudly rather than silently producing text.
func validateFormat(format string) error {
	for _, supported := range supportedFormats {
		if format == supported {
			return nil
		}
	}
	// The rejected value came from the invocation and is echoed back, so it is
	// scrubbed for the same reason --policy and --policy-file are.
	return fmt.Errorf("unknown format: %s (supported: %s)",
		sanitize.ForReport(format, sanitize.MaxReportDetail), strings.Join(supportedFormats, ", "))
}

func createReporter() reporter.Reporter {
	switch reporter.Format(outputFormat) {
	case reporter.FormatJSON:
		return &reporter.JSONReporter{Compact: jsonCompact}
	case reporter.FormatSARIF:
		return &reporter.SARIFReporter{}
	case reporter.FormatCBOM:
		return &reporter.CBOMReporter{}
	case reporter.FormatHTML:
		return &reporter.HTMLReporter{IncludeCSS: true}
	default:
		return &reporter.TextReporter{NoColor: !useColorForTextReport(noColor, outputFile, stdoutIsTTY())}
	}
}

// useColorForTextReport decides whether the text report may carry ANSI escapes.
//
// Colour is decided by the DESTINATION, not by stdout. Before 0.4.0 this read
// only stdout's TTY-ness, so `tlsanalyzer host -o report.txt` run from a
// terminal wrote 363 escape bytes into the saved file: the report went to the
// file while the colour decision still consulted the terminal. A saved report is
// read later by a pager, an editor, a diff or an auditor, so it has to be plain.
func useColorForTextReport(noColorFlag bool, outputPath string, stdoutIsTerminal bool) bool {
	if noColorFlag {
		return false
	}
	if outputPath != "" {
		return false
	}
	return stdoutIsTerminal
}

// stdoutIsTTY is a variable so tests can drive the decision in both directions.
// Under `go test` stdout is never a terminal, so a test that read the real one
// would pass before the fix and prove nothing.
var stdoutIsTTY = isTTY

// isTTY checks if stdout is a terminal
func isTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// colorBold makes s bold for the policies listing, which is written to stdout.
// It read --no-color and nothing else, so `tlsanalyzer policies | cat` carried
// an escape sequence on each side of every policy name. The scan report already
// asks whether stdout is a terminal, and this asks the same.
func colorBold(s string) string {
	if noColor || !stdoutIsTTY() {
		return s
	}
	return "\033[1m" + s + "\033[0m"
}
