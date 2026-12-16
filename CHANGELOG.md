# Changelog

All notable changes to QRAMM TLS Analyzer are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-16

### A public Go package, and a scan that connects only where the caller says

The analysis is now a public package, `pkg/analyze`, which another Go program
can import. It was under `internal/`, so only this module could call it. The
command is built on the same package, so both take one code path, and
`analyze.Scan` returns the `types.ScanResult` the command prints with
`--format json`, CNSA 2.0 timeline included.

```go
result, err := analyze.Scan(ctx, "example.com", 443, analyze.Options{
	Dial:      dial,
	Addresses: []netip.Addr{checked},
})
```

`Options.Dial` and `Options.Addresses` let a caller decide where every
connection goes. With either set, the scan performs no name lookup, and every
connection, including the extra one made only when no handshake completes,
goes through `Dial`, or to `Addresses` when `Dial` is not set. Before, the scan
looked the name up and then every probe dialled the host name again, so a name
that answered differently between lookups could send a probe to an address the
caller had not checked. Without either option the scan looks the name up and
connects as before.

The new `--connect-to <ip>` flag does the same from the command line: the scan
connects to that address, looks nothing up, and still sends the host name as
the SNI and names it in the report. `--sni` still sets the name sent. The flag
takes one target, and an address with brackets or a port is refused.

Verifying the certificate chain of such a scan makes no network request. With
no root pool, Go hands verification on macOS and Windows to the operating
system's verifier, which can fetch a missing issuer from the leaf's Authority
Information Access URL, a URL the server chooses, outside `Dial`. On those
systems a scan given `Dial` or `Addresses` now reports the chain as not
verified (`chainTrust` `notPerformed`, with a scan warning) unless
`Options.TrustRoots` gives a pool built from certificate data. On Linux, where
Go's own verifier fetches nothing, the chain is verified as before. Each of
`Addresses` gets its own `ConnectTimeout`, so an address that drops traffic no
longer uses up the time of the next. A scan whose context is cancelled or
expires returns an error instead of a result graded on the probes that
finished. `ip` is the remote address of the scan's connections, which is a
proxy's address when `Dial` connects through one.

Each probe now connects through one function and completes its TLS handshake
on that connection, where it used `tls.Dialer` or `tls.DialWithDialer`. The
connect timeout still covers the connection and the handshake together, and
the JSON report of a local test server has the same fields as before the
change. A connection whose remote address is not a `*net.TCPAddr`, which a
caller's dial function can return, still sets the result's `ip` when the
address is TCP and reads as an IP address and port.

The `pkg/analyze` tests run a local TLS server and a dial function that records
every address and refuses any other. They fail if the server accepts a
connection the dial function did not make, if the scan looks a name up, or if
a connection goes to an address that was not given. Each was observed to fail
with one probe, or the no-handshake connection, dialling on its own, and with a
lookup added before the scan. Further tests fail if a pinned scan requests a
URL from the certificate (observed on macOS with the system verifier), if a
silent first address stops the second from being tried, if a scan stopped part
way returns a result, if a zero address reaches the dial function, or if a
pinned scan without a dial function sends any connection elsewhere. The
`cmd/tlsanalyzer` tests hold the JSON report
of a local server to the keys it had before the change, and check that
`--connect-to` looks nothing up, keeps the host name, sends `--sni` when it is
given, and refuses a value that is not one address.

### The CBOM security levels hold security strength, not key size

In `--format cbom` output, `classicalSecurityLevel` now holds the classical
security strength in bits, which is what CycloneDX 1.6 defines the field as. It
held the key size before, so every certificate claimed far more security than
its key provides, and a schema validator could not catch it because the
document stayed valid. The values come from NIST SP 800-57 Part 1 Rev. 5,
Table 2, and a key between two rows of that table takes the lower row, so
RSA-4096 is 128.

| certificate key | before | after |
|---|---|---|
| ECDSA P-256 (example.com) | 256 | 128 |
| RSA-2048 | 2048 | 112 |
| RSA-1024 | 1024 | 80 |

An Ed25519 key takes 128 from NIST SP 800-186. A key that no NIST table covers,
such as RSA below 1024 bits, now has no `classicalSecurityLevel` instead of its
key size. The public key component still carries the key size, in `size`.

For cipher suites, 3DES now carries 112 instead of its 168-bit key size, and RC4
carries no `classicalSecurityLevel`, because no security strength is published
for it. AES-128, AES-256 and ChaCha20 are unchanged.

`nistQuantumSecurityLevel` is now read from the post-quantum parameter set
instead of assumed. For key exchange, ML-KEM-512, ML-KEM-768 and ML-KEM-1024 are
categories 1, 3 and 5 (FIPS 203), and a hybrid group takes its ML-KEM part, so
`SecP384r1MLKEM1024` now reports 5 instead of 3. `X25519MLKEM768` stays at 3.
For certificates, ML-DSA-44, ML-DSA-65 and ML-DSA-87 are categories 2, 3 and 5
(FIPS 204), where every quantum-safe certificate used to report 2. The scanner
does not yet mark any certificate as quantum-safe, so that value has not
appeared in a real scan. A parameter set the tool does not know now leaves the
field out.

### A certificate check that did not run is graded as failed

A scan pinned with `--connect-to`, or through `pkg/analyze` with `Dial` or
`Addresses`, does not verify the certificate chain on macOS and Windows, and
the grade still gave the certificate dimension 25 of 25, because only a
failed check zeroed it. Measured on macOS against a local server whose chain
ends at a root no trust store holds, before this change:

| scan | chain trust | certificate | grade |
|---|---|---|---|
| `localhost:18443` | failed | 0/25 | D (51/100) |
| `untrusted.test:18443 --connect-to 127.0.0.1` | not performed | 25/25 | A (91/100) |

A check that did not run now scores as a failed one: the certificate dimension
scores 0 of 25, and the grade deducts the penalty of the HIGH finding a failed
check raises (15 points), so the pinned scan above now grades D (51/100), the
same as the unpinned one. The headline says
`lower bound: certificate chain trust not verified, scored as failed`, the
breakdown has a `Checks not run, counted as failed` line, the certificate line
names the check that did not run instead of "name or chain verification did
not run", and JSON carries `grade.unverifiedChecks` and
`grade.unverifiedPenalty`. A not-performed name check is graded the same way.
With `--skip-vulns` a failed check raises no finding, so nothing is deducted
for it either.

The 0.4.1 rule for a skipped dimension, that a check that did not run
contributes neither points nor maximum, was not applied here, because it
raises this grade. A failed chain check zeroes the whole certificate dimension
and adds a HIGH finding, so the lowest grade is always the failed one, and
leaving the dimension out renormalizes over the other three: the same pinned
scan graded A (88/100). The only grade that cannot exceed the grade of a scan
that ran the check is the one it gets when the check fails. The cost is that a
pinned scan of a trusted host on macOS or Windows also grades as if its chain
had failed: `example.com --connect-to 104.20.23.154` grades F (0/100) against
F (21/100) unpinned. Scan from Linux, or pass `Options.TrustRoots`, to verify
the chain and grade it as measured. A chain check that stepped aside because
the leaf is expired or not yet valid is not counted: that certificate already
scores 0 for its validity window, pinned or not.

`TestAPinnedScanNeverGradesAboveAnUnpinnedOne` (`pkg/analyze`) scans that
server pinned and unpinned on every system and fails if the pinned grade is
higher. `TestAnUnverifiedCertificateCheckNeverGradesAboveAFailedOne`
(`internal/scanner`) compares the grader's output for a check not run and the
same check failed across 72 combinations of the other dimensions, so it also
runs where the pinned scan verifies the chain, as on Linux CI. Observed with
the old scoring put back: the pinned scan graded A (91/100) against D
(51/100) and both tests failed. They also fail with the dimension left out of
the total (A 88) and with the 15-point deduction removed (C 66).

### SARIF and CBOM report a certificate check that did not run

The grade above counts a check that did not run as failed, and the text, JSON
and HTML reports named it, but SARIF and CBOM did not. Measured on macOS
against a local server whose chain ends at a root no trust store holds,
`untrusted.test:18443 --connect-to 127.0.0.1 --format sarif` produced 0
results, while `localhost:18443 --format sarif` produced
`CERT_CHAIN_UNTRUSTED` at level `error`. A CI gate reading SARIF passed the
pinned scan only because the check had not run.

SARIF now reports each check in `grade.unverifiedChecks` as a result with its
own rule, `CERT_CHAIN_NOT_VERIFIED` or `CERT_NAME_NOT_VERIFIED`, at level
`error`, the level of the HIGH finding a failed check raises. The message says
the check did not run, gives the reason the scanner recorded, and says the
grade counts it as failed. The rule id differs from `CERT_CHAIN_UNTRUSTED`
because the chain was not found untrusted; it was not checked. CBOM carries
`qramm:unverifiedChecks` and `qramm:unverifiedChecksDetail` in
`metadata.properties`, and on each target's service in batch mode. The same
pinned scan now gives 2 SARIF results, `CERT_EXPIRING` (warning) and
`CERT_CHAIN_NOT_VERIFIED` (error); unpinned, `CERT_EXPIRING` and
`CERT_CHAIN_UNTRUSTED`.

`TestPinnedSARIFReportsTheChainCheckEitherWay` (`cmd/tlsanalyzer`) scans a
local server with an untrusted root pinned and unpinned and accepts either
`CERT_CHAIN_NOT_VERIFIED` (the check did not run) or `CERT_CHAIN_UNTRUSTED`
(it ran, as on Linux), never neither.
`TestEveryFormatNamesAChainCheckThatDidNotRun` (`internal/reporter`) renders
all five formats with and without the unverified check. With the SARIF results
removed, the pinned test and two reporter tests fail; with the CBOM property
removed, the every-format test fails.

### CNSA 2.0 statuses follow the NSA advisory

The CNSA 2.0 section approved algorithms that CNSA 2.0 does not. The symmetric
check approved any cipher of 256 bits or more, so ChaCha20-Poly1305 read
`approved`, and the key exchange and signature lists approved ML-KEM-768,
`X25519MLKEM768`, `SecP256r1MLKEM768`, ML-DSA-65, every SLH-DSA parameter set
and SHA3. The New NSS Systems milestone was met by any hybrid ML-KEM group and
any 256-bit cipher. Each status now follows the NSA Cybersecurity Advisory
"Announcing the Commercial National Security Algorithm Suite 2.0" (September
2022), Tables IV and V: AES-256 is the only approved symmetric cipher,
ML-KEM-1024 the only approved key establishment, ML-DSA-87 the only approved
general-use signature, LMS and XMSS are approved for software and firmware
signing only, and SHA-384 and SHA-512 are the approved hashes. A hybrid group
is not approved, because its classical half is not a CNSA 2.0 algorithm.

- A new status, `not-approved`, marks an algorithm CNSA 2.0 does not list.
  `deprecated` stays for broken or weak ones. `transitional` now means a CNSA
  1.0 algorithm (P-384 ECDH and ECDSA, RSA of 3072 bits or more, SHA-384),
  with 2033, the advisory's date for web servers to use CNSA 2.0 exclusively.
- Post-quantum ready and CNSA 2.0 compliant stay separate. `X25519MLKEM768`
  still earns the Q grade and is now `not-approved` in the CNSA 2.0 section.
- The CNSA 2.0 status of ChaCha20-Poly1305, ML-KEM-768 and the hybrid groups
  changed from `approved` to `not-approved`, and AES-128 from `transitional`
  to `not-approved`. The New NSS Systems milestone now requires ML-KEM-1024
  and an AES-256 suite; csnp.org, example.com and pq.cloudflareresearch.com,
  which negotiate `X25519MLKEM768`, moved from met to partial, and their
  timeline score from 84 to 72 (the first release-test build of 0.5.0 against
  this one, 2026-12-16).
- The built-in `cnsa-2.0-2027`, `cnsa-2.0-2030` and `cnsa-2.0-2035` policies
  now ban ChaCha20, require `MLKEM1024` key exchange and ML-KEM-1024 as the
  post-quantum part, and `cnsa-2.0-2035` requires an ML-DSA-87 signature. So a
  policy run can now fail where 0.4.1 passed. The scanner cannot offer pure
  ML-KEM-1024, because Go's TLS stack defines no such group, so under these
  presets the key exchange rules are not evaluated (see the next item) and the
  best verdict is "compliance not established", exit 2.
- **A required key exchange group the scanner cannot offer is not evaluated,
  not failed.** When none of the groups a policy requires in
  `cipher.requiredKeyExchange` or `quantum.requiredKeyExchangeAlgorithms` was
  observed, and at least one is a group this build cannot offer (the pure
  ML-KEM groups, and any hybrid group the build leaves out of its
  ClientHello), the rule is listed as not evaluated with that reason instead
  of raising "Required key exchange algorithm not found". The scanner never
  asked the server for such a group, so it cannot say the server lacks it. The
  verdict is then incomplete and the command exits 2. A required group the
  scanner can offer and did not observe is still a violation, and the policy
  violation's Fix now names the required groups instead of suggesting
  `X25519MLKEM768`. `TestAnUnofferableRequiredGroupIsNotEvaluatedNotFailed`
  evaluates `cnsa-2.0-2027` against a host meeting every measurable rule: no
  violations, the rule listed as not evaluated, and, with `MLKEM1024`
  observed, a complete compliant verdict. `cmd/tlsanalyzer` checks that this
  verdict exits 2 as not established. With the skip disabled, those tests and
  the built-in policy test fail; with the skip applied to every rule, the
  test for an offerable group that is absent and an existing rule test
  fail.
- Symmetric findings name the key size, for example
  `[approved    ] symmetric: AES 256-bit (6 cipher suites)` and
  `[not-approved] symmetric: ChaCha20-Poly1305 256-bit (2 cipher suites)`, so
  approved and not-approved AES rows no longer read the same.

Table tests in `internal/analyzer/cnsa2_status_test.go` hold each algorithm's
status. `TestAHybridChaChaServerIsNotCNSA2Approved`, in `cmd/tlsanalyzer`
against a local server negotiating `X25519MLKEM768` and accepting
ChaCha20-Poly1305, and in `internal/analyzer` against the same configuration
as a fixture, fails if either is reported approved or the milestone is met.
With the 256-bit rule put back, or with hybrid groups approved, the matching
table test and both of those tests fail.

- The TLS 1.3 Required (2030) milestone lists only what it checks: "TLS 1.3
  supported" and "TLS 1.0 to 1.2 disabled". It used to list "Hybrid PQC key
  exchange required" and "RSA/ECDH no longer acceptable", which it never
  measured, so a TLS 1.3-only server with classical X25519 printed the
  milestone as met beside a hybrid requirement it did not meet. Post-quantum
  key exchange is measured by the New NSS Systems milestone.
  `TestTLS13MilestoneListsOnlyWhatItChecks` fails on the old list.
- The `quantum.requireHybridKeyExchange` violation reads "Post-quantum key
  exchange required but not detected" and expects "a hybrid or pure ML-KEM key
  exchange group", which is what the rule measures. It used to name
  `X25519MLKEM768`, a group the same report lists as not approved under CNSA 2.0.

### Fixed

- **`--targets` with `--format sarif`, `cbom` or `html` writes one valid
  document.** Each wrote one complete document per target into one stream:
  back-to-back JSON documents that no strict parser accepts, and one HTML
  document per target in one file. `docs/cnsa-2.0-compliance.md` and the
  README show these commands. SARIF now writes one log with one run per target
  in input order, each naming its target in `properties.target`. CBOM writes
  one CycloneDX 1.6 BOM with the components of every target: each target is a
  service with bom-ref `service-<target>`, whose `dependencies` entry lists that
  target's components, and whether it was reached and its policy verdict are
  in the service's `properties`. `metadata.properties` gives the counts of
  targets reached and not reached. HTML writes one page with a linked list of
  the targets and one section per target, with the section ids made unique.
  Measured on csnp.org and example.com: the SARIF and CBOM files parse with
  `json.loads`, the CBOM's 42 bom-refs are unique and every dependency
  reference resolves, and the HTML has one `html` and one `body` element and
  no repeated id. The tests scan two local servers and one target that fails,
  and check each format against the CycloneDX enums vendored in testdata.
  Observed with the old loop put back: all three fail.
- **`--connect-to ""` is refused.** An empty value, often an unset shell
  variable, was read as the flag being absent, and the scan looked the name up,
  which is what the flag exists to prevent. It now fails with
  `--connect-to: the value is empty`. Observed with the check removed: the test
  records a lookup of the target.
- **The CI lint job lints, and fails on a finding** (issue #39). It ran
  golangci-lint `latest`, which resolved to v1.64.8, built with go1.24, which
  refuses this go 1.25 module and exits 3, and `continue-on-error` reported the
  step as passed. The job now runs golangci-lint v2.12.2 through
  `golangci/golangci-lint-action` v9.3.0, pinned by commit SHA, without
  `continue-on-error`. `actionlint` reports no issues on the workflow.
- The policy result now appears in every output format, not only in text and
  JSON. A scan with `--policy` or `--policy-file` exited 2 with "policy not
  satisfied", and the SARIF, HTML or CBOM file it wrote did not name the
  violation or the policy.
- SARIF reports each policy violation as a result whose rule id starts with
  `POLICY.`, at the level its severity sets, with the expected value, the actual
  value and the fix in the message and the fix as the rule's help. Policy
  warnings appear the same way at note level, so they cannot fail a gate. The
  run's `properties.policy` carries the policy name, status, compliant,
  complete, score and the rules that were not evaluated. If you upload SARIF to
  code scanning with a policy applied, expect new alerts for policy violations.
- When rules were not evaluated, SARIF adds a warning notification to the
  invocation saying compliance was not established and naming each rule with
  its reason. Before, a policy whose only rule was skipped produced the same
  document as a pass.
- CBOM metadata carries the verdict as `qramm:policyName`,
  `qramm:policyStatus`, `qramm:policyCompliant`, `qramm:policyComplete`,
  `qramm:policyScore` and `qramm:policyViolations`, plus
  `qramm:policySkippedRules` when rules were not evaluated.
- The HTML report gains the sections the text report already had: the policy
  evaluation with each violation's expected value, actual value and fix and
  each skipped rule's reason, the CNSA 2.0 timeline with a milestone legend, the
  certificate with its name and chain checks (including when a check did not
  run), the cipher suites and key exchange groups, and the scan coverage notes.
- In SARIF, HTML and CBOM, an evaluation that skipped rules reads "compliance
  not established" and never shows a pass mark or COMPLIANT on its own. In the
  HTML report, a milestone or algorithm status the report does not recognise is
  shown as its plain word, never as met.
- The HTML report now removes control characters from everything it prints, as
  the text report and the not-scanned page already did. A certificate subject,
  issuer or name carrying a terminal escape sequence can no longer steer a
  terminal that displays the saved file.
- The Fix for the quantum readiness score rule (`quantum.minQuantumScore`) used
  to say "Enable PQC key exchange to improve quantum readiness" whatever the
  score was made of, so a server already using hybrid ML-KEM key exchange was
  told to take a step it had already taken. Under `cnsa-2.0-2030`, which asks
  for 70, such a server scores 64. The Fix now says which part is short and what
  each remaining step would bring the score to, with every figure taken from
  the scoring code: a server with classical key exchange is pointed at hybrid
  ML-KEM key exchange first, and under `cnsa-2.0-2030` a hybrid server is told
  that its key exchange is in place, that pure ML-KEM key exchange or a
  post-quantum certificate would pass, and, when there is room, that publicly
  trusted CAs do not issue post-quantum certificates yet. It ends with an
  `openssl s_client` command that checks the server, using the same server name
  the scan asked for with `--sni`. The report limits a Fix to 500 bytes and
  cuts from the end, so when the Fix would be longer its sentences are left
  out, the one about CAs first and the opening sentence last, and the command
  is kept whole. The command names the host twice, so scanned without `--sni`
  a host name of more than 195 to 200 characters, depending on the key exchange
  and the port, made it longer than 500 bytes on its own, and its end was still
  cut. Such a command now connects to the IP address the scan reached and names
  the host once, after `-servername`.
- The same Fix no longer quotes pure ML-KEM key exchange as a way to raise the
  score without saying that this version cannot detect it. The scanner never
  offers a pure ML-KEM group, because Go's TLS stack defines none, so a server
  with a classical certificate that enables `MLKEM1024` next to hybrid key
  exchange is still scored 64. The
  Fix now says, for example, "pure ML-KEM key exchange would reach 80, but this
  version cannot detect it and would still report 64", and `docs/policies.md`
  says the same.
- The `ip` field of a report, and the quantum score Fix's `openssl s_client`
  command when it connects by address, name the address the scan's connections
  reached, not the first address the host name resolved to. A name can resolve
  to several addresses and a connection moves on to the next when one refuses
  it, so the two differed: a TLS 1.3 server listening on 127.0.0.1 only,
  scanned under `cnsa-2.0-2030` as a 213-character `.localhost` name that
  resolves to `::1` and then `127.0.0.1`, was measured over 127.0.0.1,
  reported `"ip": "::1"`, and its Fix ended with `-connect '[::1]:52144'`, an
  address the server was not listening on. The same scan now reports
  `"ip": "127.0.0.1"`, the text report's IP line says the same, and the
  498-byte Fix ends with `-connect 127.0.0.1:50983 -servername <the name>
  -groups X25519MLKEM768 </dev/null`; run as printed, that command reached
  the server and received its handshake failure alert for the group it does
  not offer. When the connections of one scan reached more than one address,
  a scan coverage note names them and `ip` is the one reached first.
- The text report now heads a policy evaluation with the same verdict as the
  HTML report, SARIF and CBOM. An evaluation that skipped a rule and found no
  violation was printed as `✓ COMPLIANT` in the text report while the other
  formats said compliance was not established, and it now reads
  `? COMPLIANCE NOT ESTABLISHED`. The CNSA 2.0 milestones in the text report
  use the HTML report's marks and words, for example
  `✓ met: TLS 1.3 Required (2030-01-02)`, and a milestone status the report
  does not recognise is shown as its plain word instead of with the check mark
  for met.
- Built with Go 1.26 or later, the scanner no longer reports
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` as unsupported. Go 1.26
  implements both groups but keeps them disabled for this module, so every
  probe of them failed, and a server offering `SecP384r1MLKEM1024` next to
  `X25519` was graded as classical only, with no scan coverage note. Both are
  now listed as key exchange groups not probed, as a Go 1.25 build already
  listed them, and the grade is still computed from the groups that were
  probed. Release builds use Go 1.25 and are unchanged.
- Run with `GODEBUG=fips140=on,tlsmlkem=0`, the scanner can offer none of the
  hybrid key exchange groups. In 0.4.1 a completed scan then left
  `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` out of its
  results with no scan coverage note, and a handshake failure named no groups.
  A completed scan now lists the three groups as key exchange groups not
  probed, with the same grade 0.4.1 gave. Against a server offering only
  `X25519MLKEM768` and `X25519`, the handshake failure now names the three
  groups. The check for which groups the scanner offers was added after 0.4.1,
  and until it was fixed it waited 5 seconds for a ClientHello that was never
  sent; no release carried that stall. Measured with Go 1.26.3 against a local
  server offering `X25519MLKEM768`, `X25519` and P-256, the scan took under 15
  ms on 0.4.1, 5.00 seconds on the commit before the fix, and under 10 ms on
  0.5.0.
- The HTML report's Score Breakdown table now stacks its cells on a narrow
  screen like the other tables. Measured on a saved report at a 375px wide
  viewport, the page was 444px wide and scrolled sideways, and it is now 375px
  wide.
- `docs/policies.md` now says what `cnsa-2.0-2030` asks for, and that its score
  rule cannot be met with hybrid key exchange and a classical certificate,
  which is the best a publicly trusted setup reaches today.
- **`--targets` now checks every line before looking anything up.** A line that
  is not a host name, an IP address or host:port stops the run, and the message
  gives its line number and the reason without printing the line. Up to 0.4.1,
  every line of the file was treated as a target: it was printed in the text
  report, in the JSON `target` and `error` fields and in the closing error
  message, and each line without a colon was handed to the operating system's
  name lookup. If you ever pointed `--targets` at a file that holds passwords,
  tokens or keys, please treat those values as exposed wherever that output went
  (terminal scrollback, CI logs, saved reports), and replace them with new ones.
  On Linux, measured with a local DNS server that logged every query it
  received, a line holding a single word, such as a token on a line by itself,
  reached the DNS server, and `KEY=VALUE` lines did not, with Go's own resolver
  and with the system resolver alike. On macOS, every line without a colon,
  `KEY=VALUE` lines included, was handed to the system's name lookup, and whether
  those lookups then reached a DNS server was not measured. On Windows this was
  not measured. A line whose host is a single word is a valid host name, as
  `localhost` is, so this check passes it; such a line is now refused unless
  `--allow-single-label` is given, as described below. Only point `--targets`
  at a file of host names.
- **A target on the command line is checked by the same rule**, before any
  lookup, and a refusal gives the reason without repeating the argument. An
  empty target says "the target is empty". A URL is refused with a pointer to
  use the host name, or host:port, so a user name, password or path in it is
  never recorded.
- **Clearer messages for the usual mistakes.** Two targets on the command line
  now point to `--targets` instead of "accepts at most 1 arg(s), received 2", and
  a targets file holding only comments and blank lines says "the targets file
  has no targets" instead of asking for a targets file.
- **A target listed twice is scanned once.** Two lines name the same target when
  their hosts match ignoring case and they give the same port, with 443 where
  none is written. A note on stderr names the lines it was listed on. With
  `--format json`, a run given more than one target still prints an array, as
  0.4.1 did, also when the file names one target on several lines, and a run
  given one target prints one object.
- **A targets file that starts with a UTF-8 byte order mark is read.** Some
  Windows editors and PowerShell write one. The mark stayed on the first line,
  so the check above refused the whole file at line 1, and 0.4.1 looked that
  line up and reported it as a target it could not resolve.
- **An IPv6 link-local address with a zone, such as `[fe80::1%en0]:8443`, is
  scanned again** when the zone is an interface name or number: 1 to 15
  letters, digits, `-`, `_` or `.`. 0.4.1 did not check the zone, and the check
  above refused zones with "not a host name, IP address or host:port". A zone of
  other text is refused with "the IPv6 zone after % is not an interface name or
  number".
- **With `--timeout 1`, the error for a reachable service reads the server's
  reply.** Each connection may take half of `--timeout`, and that half was
  rounded down to whole seconds, so `--timeout 1` gave each connection a timeout
  of 0, which a dial reads as no timeout. The extra handshake made after a scan
  that completed none read the same 0 as a deadline that had already passed, so
  it failed before reading the server's reply: against a plain HTTP server,
  `--timeout 1` said the host may not speak TLS or may accept nothing this
  scanner offers and named two key exchange groups to check, where the default
  timeout said the reply was not TLS. The connection timeout is now half of
  `--timeout` without rounding, 0.5 seconds for `--timeout 1`.
- **When the error for a scan that completed no TLS handshake ends with an
  `openssl s_client` check, it gives one command per key exchange group** this
  scanner does not offer. It gave one command naming both, `-groups
  SecP256r1MLKEM768:SecP384r1MLKEM1024`, which negotiates one of them and says
  nothing about the other, as `docs/how-it-works.md` explains. Against a local
  server that answers every ClientHello with a handshake_failure alert, the
  message for the address 127.0.0.1 and a five-digit port is 426 bytes. The CLI
  prints up to 500, and the address appears three times, so against that server
  both commands fit for a host name or an IPv4 address and port of up to 39
  characters.
- **The `openssl s_client` commands in that error quote an IPv6 address**, for
  example `-connect '[::1]:56128'`. The address was printed bare, and zsh, the
  default shell on macOS, reads its brackets as a glob pattern, so it answered
  either command with `no matches found:` and the address, and openssl did not
  run. Measured with OpenSSL 4.0.3 against a local server on `::1` that offers
  only `SecP256r1MLKEM768`, both commands now run as printed in zsh and in
  bash, and the first reports `Negotiated TLS1.3 group: SecP256r1MLKEM768`. A
  zone-scoped address such as `[fe80::1%en0]:8443` is quoted the same way, and
  a host name or an IPv4 address is printed as before. The quotes add 4 bytes:
  against a local server on `::1` that answers every ClientHello with a
  handshake_failure alert, the message for a five-digit port is 418 bytes, so
  both commands fit for an IPv6 address and port of up to 38 characters.
- **When the `openssl s_client` commands in that error do not all fit, it still
  names each key exchange group this scanner does not offer.** Each command
  repeats the address, and the CLI prints up to 500 bytes of a scan error, so a
  long address pushed the last command past that limit, and its group was named
  nowhere else. Measured with Go 1.26.3 against a local server on `::1`: run
  with `GODEBUG=fips140=on,tlsmlkem=0`, where the scanner offers none of the
  three hybrid groups, the error for `scanner-target-example.localhost` on a
  five-digit port ended in `-groups SecP256r1MLKEM768 and openssl s_client
  -connect sca...`, and without that setting the error for a 51-character host
  name on a five-digit port lost `SecP384r1MLKEM1024` the same way. Such an
  error now names the groups straight after its first sentence and gives only
  the commands that fit whole, which for both of those host names is the
  command for the first group. An error whose commands all fit names the groups
  only in its commands, as before: after a handshake_failure alert on a
  five-digit port, it is 426 bytes for `127.0.0.1` and 418 bytes for `::1`, and
  495 bytes for `127.0.0.1` with `GODEBUG=tlsmlkem=0`, where the scanner offers
  none of the three hybrid groups. A test builds the error for every host name
  length the scanner accepts, at ports 443 and 65535, and for the longest name
  after each of the 256 TLS alert values, and finds each group named within the
  500 bytes.
- **A port that is not a number from 1 to 65535 is refused without quoting it.**
  The error used to repeat the text after the colon, which on a `key: value` line
  is the value.
- **A bracketed IPv6 address without a port, such as `[2001:db8::1]`, is now
  accepted** and scanned on 443. It was refused with "missing port in address".
- **The test that scans a zone-scoped link-local address passes on Linux
  kernels that offer Multipath TCP**, which Go listeners use there since 1.24.
  The kernel reports such a listener's link-local address without its scope,
  so the test's target had no zone, the scan dialed the address without one
  and failed at once, as on Ubuntu in CI. The test now writes the target from
  the address and interface it bound to, as a user does, and takes only the
  port from the listener.
- **The error for a target that no TCP connection could be made to writes an
  IPv6 address in brackets.** `tlsanalyzer '[::1]:1'` said "no TLS connection
  could be established to ::1:1", where the port reads as part of the address,
  and now names `[::1]:1`. A zone-scoped address keeps its brackets the same
  way: `[fe80::1%lo0]:9` was written `fe80::1%lo0:9`. `127.0.0.1:1` and
  `localhost:1` are written as before.
- **The service endpoint in `--format cbom` output writes an IPv6 address in
  brackets.** Against a local server on `::1`, `tlsanalyzer '[::1]:8443'
  --format cbom` listed the endpoint `https://::1:8443`, where the port reads as
  part of the address, and now lists `https://[::1]:8443`. A zone-scoped address
  is bracketed the same way, and the `%` before its zone is written `%25`, the
  form RFC 6874 gives a zone in a URI: `fe80::1%lo0` on port 9 is written
  `https://[fe80::1%25lo0]:9`, where it was `https://fe80::1%lo0:9`. Go's
  `net/url` refuses the form with a bare `%`, `https://[fe80::1%lo0]:9`, with
  `invalid URL escape "%lo"`. A host name or an IPv4 address is written as
  before, for example `https://localhost:8443` and `https://127.0.0.1:8443`.
- **The README header no longer shows the Go Report Card badge.** goreportcard.com
  has retired its service, and the badge rendered "go report: retired" instead
  of a grade. The CI, Go Reference and License badges remain.
- **`tlsanalyzer --version` prints the version.** It answered `Error: unknown
  flag: --version`. `--version` and `-v` now print the same text as
  `tlsanalyzer version`.
- **`tlsanalyzer policies` writes no escape sequences to a pipe or a file, and
  takes `--no-color`.** Piped, the listing wrapped each of its 5 policy names in
  an ANSI bold sequence and a reset, because it read `--no-color` and never asked
  whether stdout is a terminal, as the scan report does. `--no-color` was
  defined for a scan only, so `tlsanalyzer policies --no-color` was refused as
  an unknown flag. On a terminal the names are still bold unless `--no-color`
  is given.
- **`tlsanalyzer policies extra` and `tlsanalyzer version extra` are refused.**
  Each printed its usual output and exited 0, while `tlsanalyzer print-policy
  strict extra` refused its extra argument. Both now exit 1 with an error that
  says the command takes no arguments, print nothing to stdout and do not
  repeat the argument. The `policies` error names `print-policy` as the way to
  print one policy.
- **A flag value that cannot be read is refused the way a value out of range
  is, without naming a Go function.** `--timeout abc` answered `invalid argument
  "abc" for "-t, --timeout" flag: strconv.ParseInt: parsing "abc": invalid
  syntax`, and now answers `--timeout: invalid value "abc": must be a whole
  number of seconds`, in the shape of `--timeout: invalid value 0: must be at
  least 1 second`. A value for `--port` or `--concurrency` that is not a whole
  number is answered with `must be a whole number`, a whole number outside the
  range of a 64-bit integer with `out of range`, and a value such as
  `--no-color=maybe` for an on or off flag with `must be true or false`.
- **The CLI Reference in `docs/commands.md` is the text `--help` prints.** It
  was written by hand and had drifted from `--help`: it described `--port` as
  "Target port, 1-65535, overrides a port in the target" where `--help` said
  "Target port (overrides port in target)", and it left out the `completion`
  and `help` commands. `--help` now uses that `--port` wording, the page shows
  the `--help` text from `Usage:` to its end and its exit codes, and a test
  fails if either block is not text `--help` prints.
- **A one-word line in a targets file is refused unless `--allow-single-label`
  is given.** A token on a line by itself passes the target check, so it was
  looked up as a host name: a file holding the line `single-label-repro` ended
  in `lookup single-label-repro: no such host`. Such a line, with or without a
  port, is now refused before anything is looked up, and the message gives its
  line number and the flag, never the line. `localhost` is accepted without the
  flag, in any case and with or without a trailing dot, and a single word given
  as the target on the command line is not refused.
- **The error for a server that accepts only cipher suites outside Go's
  default list names them as a possible cause.** It named only the key exchange
  groups this scanner does not offer. Against a local server accepting only
  `TLS_ECDHE_ECDSA_WITH_RC4_128_SHA`, it now reads `The server answered in TLS,
  so it is reachable. It may accept only cipher suites this handshake lacks,
  such as 3DES, RC4 or DHE, or only key exchange groups this scanner does not
  offer, one command each:` followed by the commands. Such a server still
  cannot be scanned.
- **IP address SANs are listed.** The SANs line of the text and HTML reports and
  `certificate.subjectAltNames` in JSON held the DNS names only, so a
  certificate valid for its target through an IP address SAN showed no SAN.
  They now give the DNS names and then the IP addresses: for a certificate
  naming `localhost` and `127.0.0.1`, JSON carries both.
- **A CNSA 2.0 milestone past its deadline says so.** Scanned on 2026-10-18, the
  timeline read `○ in progress: Preparation Phase (2025-12-31)` under
  `Current Phase: New NSS Systems`. A milestone that is not met and whose
  deadline is not after the assessment date now reads, for example,
  `○ in progress, deadline passed: Preparation Phase (2025-12-31)`, in the text
  and HTML reports. The status in JSON and the timeline score are unchanged.
- **Algorithm Status gives one line per algorithm and status.** It printed one
  line per finding, and there is one symmetric finding per cipher suite, so
  identical lines repeated. Findings that read the same are printed once with a
  count, as in `[transitional] symmetric: AES (9 cipher suites)` from
  `tlsanalyzer example.com`, in the text and HTML reports. JSON still lists
  every finding.
- **The SARIF `$schema` is a URL that answers.** It was
  `https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json`,
  which answered 404 on 2026-10-18, and is now
  `https://json.schemastore.org/sarif-2.1.0.json`, which answered 200 with the
  SARIF 2.1.0 schema.
- **A text report that cannot be written fails the run.** The text report wrote
  each line with an unchecked `fmt.Fprintf` and returned no error, where the
  other formats return the write error. An error closing the `--output` file
  and an error writing the blank line between batch results now fail the run
  too. With these, `golangci-lint run` (v2.12.2) reports no issues; it reported
  17, and 133 with its per-issue caps removed.
- **The reports draw `!` where they drew U+26A0, and `-` for a CNSA 2.0
  milestone not yet required.** The text report and the HTML page drew a
  supported deprecated protocol, a certificate with fewer than 30 days left and
  a self-signed certificate with U+26A0 WARNING SIGN, which has the Unicode
  Emoji property, and marked a milestone not yet required, in the legend and on
  the milestone, with U+2014 EM DASH. `tlsanalyzer example.com --no-color` now
  prints `TLS 1.0      ! Supported (Deprecated)` and
  `legend: ✓ met, ◐ partial, ○ in progress, ✗ not met, - not yet required`.
  The words and colours are unchanged.
- **The README's quick start starts with the release binary.** It opened with
  `git clone`, `go build` and `sudo mv`, which need Go 1.25+ and `sudo`, and
  left the pre-built archives to a link. The first block now downloads the
  latest release's archive for macOS on Apple silicon and its `checksums.txt`
  with `curl`, unpacks the archive only after `shasum` reports it `OK`, and runs
  `./tlsanalyzer version`. Building from source comes second and runs the
  binary where it was built, without `sudo`. `docs/install.md` names the
  archive for each platform.
- **Run with `GODEBUG=fips140=on`, a scan lists `X25519` as a key exchange
  group not probed**, instead of reporting a server that offers it as not
  supporting it. FIPS 140-3 mode leaves `X25519` out of the ClientHello, and
  the scan read only the three hybrid groups to learn which groups it could
  offer, so its probe of `X25519` could only fail. Measured with Go 1.26.3
  against a local server offering `X25519MLKEM768` and `X25519`, the scan found
  only `X25519MLKEM768`, and its scan coverage note named `SecP256r1MLKEM768`
  and `SecP384r1MLKEM1024`; the note now names `X25519` after them, and the
  grade is unchanged. Against a local server offering only `X25519`, the
  handshake failure gave a command for each of those two groups, and now gives
  a third, for example
  `openssl s_client -connect 127.0.0.1:60464 -groups X25519`. With
  `GODEBUG=fips140=on,tlsmlkem=0`, the note and the error name `X25519` after
  the three hybrid groups. Four groups leave less room for the commands, so the
  words before them are now `Check each group on its own, for example:`, 10
  bytes shorter than `Check each group with its own command, for example:`.
  With the longer words and four groups, the error for a 47-byte IPv6 address
  and port, such as `[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535`, gave no
  whole command after six of the 256 TLS alert values or after an unexpected
  EOF; it now gives one after each alert value and after the server closes the
  connection. By default and with `GODEBUG=tlsmlkem=0` alone, the groups listed
  and named are unchanged.

### Known issues

- **A scan that receives no certificate still grades one and exits 0**
  ([issue #48](https://github.com/csnp/tls-analyzer/issues/48)). Scans of some badssl.com hosts sometimes return no certificate,
  for a cause not yet confirmed. The report then has no certificate, the
  certificate dimension scores 0 of 25 with no scan warning, and the quantum
  section reports a certificate risk for a certificate it never received. The fix touches the grade, the quantum assessment, the CNSA 2.0
  timeline and the policy rules, so it is planned for 0.5.1, which is its
  milestone.

### Notes for anyone reading the tests

- The test that scans a zone-scoped link-local address
  (`internal/scanner/zone_scoped_target_test.go`) skips where the machine has
  no link-local IPv6 address that accepts a listener and carries bytes. That
  includes the Linux CI runners, so CI does not run it.

## [0.4.1] - 2026-08-05

**A patch, and it is safe to take unattended, with one exception noted below.**
0.4.0 closed a class of defects at the print sites it had itself created and left
the pre-existing sites of the same class open. This finishes that sweep, fixes
the two findings 0.4.0 recorded rather than repaired, and corrects six tests that
claimed evidence they did not have. Correcting one of those tests found a defect
in three output formats.

### The one thing that can change a grade

A certificate whose chain does not build to a trusted root now produces exactly
one HIGH finding, whatever shape the certificate has. Before, the untrusted-chain
finding stepped aside for a self-signed certificate and the self-signed finding
stepped aside for a CA, so a **self-signed CA certificate produced no finding at
all**, and `openssl req -x509` emits `CA:TRUE` by default. Measured on a local
listener, reading the numbers out of `--format json`:

| certificate | 0.4.0 | 0.4.1 |
|---|---|---|
| self-signed, `CA:TRUE` | penalty 5, no finding, C 61 | penalty 20, HIGH, D 46 |
| self-signed, `CA:FALSE` | penalty 10, MEDIUM, D 56 | penalty 20, HIGH, D 46 |
| untrusted CA-issued | penalty 20, HIGH, D 46 | penalty 20, HIGH, D 46 |
| untrusted CA-issued, `CA:TRUE` | penalty 20, HIGH, D 46 | penalty 20, HIGH, D 46 |

Five points of each penalty is a `CERT_EXPIRING` medium the 30-day fixtures
carry, so the trust findings themselves contributed 0, 5, 15 and 15 and now
contribute 15 throughout. **A self-signed host will grade lower than it did**,
and a scan of an internal service using a self-signed certificate may move from C
to D. The severity no longer depends on `isSelfSigned`, which is a
subject-equals-issuer string comparison the server controls both sides of; it
selects the wording of the diagnosis and nothing else. A client that verifies
refuses all of these the same way.

### Fixed

- **Every surface now says when a host was never reached.** 0.4.0's entry said
  batch mode no longer grades hosts it never reached; that was true of the text
  renderer alone. HTML rendered an empty grade letter, `0/100`, a full breakdown
  of zeros and a red `grade-f` class. SARIF emitted a valid run with no results,
  byte-for-byte the document a clean host produces, so a gate reading it passed a
  host nothing had connected to. CBOM emitted an inventory listing no
  cryptography, with a service asserted at `https://:0`. HTML now renders a "not
  scanned" page carrying the reason, SARIF emits
  `invocations[].executionSuccessful: false` with a notification, and CBOM emits
  no components and records `qramm:targetReached: false` in
  `metadata.properties`. The classification lives in one predicate, which the
  four renderers that have to BRANCH on it consult. JSON does not branch and does
  not consult it: it carries the reason in a named `error` field, which is what
  made it the one surface that was already honest and the one the batch fix read
  to become honest. JSON still emits a zero-valued `grade` block beside that
  error, unchanged from previous releases, and that is recorded rather than fixed
  here.
- **SARIF no longer emits `"results": null` or `"rules": null`.** Neither is an
  empty list, and the SARIF 2.1.0 schema rejects both. The results half affected
  any scanned host with no findings at all.
- **The machine-readable formats escape the control characters Go's JSON encoder
  leaves raw.** `encoding/json` escapes C0 and does not escape DEL or
  `U+0080`-`U+009F`. `U+009B` is CSI, the single-codepoint form of the `ESC [`
  0.4.0's headline fix exists to stop, it is valid UTF-8, and a certificate
  subject can carry it. Serving a certificate whose subject carries it, the 0.4.0
  binary wrote 4 raw CSI codepoints into `--format json` and 6 into
  `--format cbom`, so a saved report could steer a terminal when it was opened
  with `cat`, `less` or `grep`. They are escaped as `\uXXXX` now: a decoder
  yields the identical string, so nothing is lost to a consumer.
- **The remaining stderr forgery sites are scrubbed.** `--output` path,
  `--targets` open and read, `--format`, `--policy-file` read and an unknown flag
  each emitted 2 raw escape bytes and now emit none. The policy gate's message
  interpolated the target raw while its sibling scrubbed the same field.
- **A policy file can no longer choose how much of the terminal a refusal
  fills.** `%q` escapes control characters and does nothing about length, and the
  policy name was capped only after the refusals had already formatted it. A
  200 KB `name:` in a policy that declares no rules produced 205,096 bytes on
  stderr; it produces 416 now. The rule values quoted back by the protocol and
  algorithm refusals are bounded where they are echoed, without being
  transformed, so a trailing-space typo is still visible in the message written
  to show it.
- **A policy whose name is only control characters is refused as unnamed**
  rather than accepted and then reported as an empty policy name beside a
  verdict.

### Changed

- `--help` renders its grade bands and quantum weighting from the code that
  produces them rather than restating them. The output is byte-identical to
  0.4.0; what changed is that it can no longer drift.

### Notes for anyone reading the tests

Test files across the 0.4.0 tree claimed they could be built against the sources
before the fix and would fail there. Almost every one of those claims is false,
and the cause is structural: 0.4.0 landed as one squashed commit, so nothing in
it has an earlier tree to be built against. The measured table, and the command
that reproduces it, are in `docs/testing/red-proof.md`. Red proofs now name the mutation that kills them.
`docs/testing/red-proof.md` records the method, the measurement and the worked
examples.

`golangci-lint` reports 15 issues, against 16 at the 0.4.0 base and 17 in the
0.4.0 release.

## [0.4.0] - 2026-08-04

**A minor version rather than a patch, because three things a user can depend on
change.** A policy that is not satisfied now exits 2 where it exited 0, so a CI
job that passed can start failing, which is the point. A policy file with an
unknown key, no name or no rules is refused where it was accepted and reported
compliant. And a certificate that is not valid for the name it was served for,
or that does not chain to a trusted root, scores zero for its dimension where it
scored full marks, which can move the letter grade. A patch number would tell an
operator this upgrade is safe to take unattended, and it is not.

The release began as a reporting release: the score breakdown now reconciles,
the CNSA 2.0 verdicts state their differing scope, and batch output is
deterministic. Repeated review rounds then found a series of fail-open defects in
the analysis itself, and those are what set the version. Each round found the
next one a level below the last fix, several of them inside the previous round's
fix, and the most serious, a chain check that stepped aside for the wrong
certificate, was found in code an earlier round had just tightened and then found
again after its first repair proved inert on macOS and Windows.

### Security

- **The invocation itself could forge the report: a `--targets` file or an
  `--sni` value rewrote the grade a finished scan had printed.** A value carrying
  an ANSI cursor-up sequence reached the terminal unescaped through three print
  sites, so a report that measured `D (41/100)` displayed `A+ (100/100)`. It
  survived `--no-color`, and under `-o` it was worse: this tool strips its own
  colour from a saved report, so the injected sequences were the only escape
  bytes in the file an auditor opens later. The exit code and the JSON stayed
  honest throughout, which is exactly why the text report had to be fixed rather
  than relied on. A targets file is the same "arrives from a vendor, a repository
  or a colleague" shape this release already treats a policy file as.

  The cause was an incomplete list, not a missing call. The sanitiser's own
  documentation named two sources of untrusted text, the policy file and the
  scanned server's certificate, and ten call sites correctly covered those
  two. There is a third, the invocation: the target, which `--targets` may read
  from a file somebody else wrote, and `--sni`. Nothing covered it.

  This is the fourth repair of this defect class in one release and the first
  that does not depend on remembering. The text renderer now scrubs the entire
  result once, on the way in, and the ten per-print-site calls were removed
  rather than kept as a second layer: every print helper in that file is
  unexported and reachable only through the renderer's entry point, so they were
  not an independent defence and no test could tell them from nothing. A print
  site added later is covered without anyone thinking about it. A test fills
  every string the result type carries, found by reflection rather than by a
  list, renders text, JSON, SARIF and CBOM, and fails on any byte that can steer
  a terminal, so a field added to the result type is covered the day it is added.
  JSON, SARIF and CBOM are deliberately left carrying what the server really
  sent, since their encoders escape control characters rather than executing
  them.

  Also closed by the same work: a certificate whose common name was entirely
  control characters was named `""` in the chain-failure reason, because the
  fallback to another identifier tested the raw value for emptiness and scrubbed
  afterwards, so it never fired. It now decides on the value the reader will
  actually see, and falls back through the organization to the serial number,
  which is what the code's own comment always said it did. The cap that stops a
  server pushing this tool's words out of the report is now measured in what `%q`
  renders rather than in bytes: scrubbing removes control characters but leaves
  Unicode format characters, which `%q` expands roughly threefold, and a hostile
  name could still truncate away the sentence saying the platform verifier did
  not identify which certificate it rejected. `U+2028` and `U+2029` are collapsed
  along with the other line terminators.

- **A policy file could forge the tool's own refusal messages, by its contents
  and by its name.** Refusing a policy with an unrecognised key is new in this
  release, and the YAML decoder echoes the offending key's NAME back verbatim
  and untruncated, so a key name carrying a cursor-up sequence and newlines
  printed a fabricated `Status: COMPLIANT  Score: 100/100` on stderr, which
  shares a terminal with the report. The refusals this release added also
  interpolate the policy file's PATH, so a filename could forge the same
  verdict: a repository supplies a file's name as much as its contents, and git
  preserves control bytes in filenames.

  This is the same untrusted source the release already handles elsewhere, the
  policy file, arriving at print sites the release itself introduced. Both are
  closed now, and the sibling sites that print a policy's NAME were left alone
  deliberately, because they use `%q`, which escapes control characters.

  The decoder's message is scrubbed per diagnostic rather than as one string.
  That distinction is the fix's whole point and the first attempt got it wrong:
  yaml reports one entry per problem joined with newlines, those newlines are
  the decoder's rather than the attacker's, and scrubbing the joined text
  collapsed a file with eleven misspelled keys into a single wrapped line with
  five of the eleven dropped behind the length cap. Every misspelled key is
  named, on its own line, with its line number, which is the entire point of
  refusing unknown keys. Untrusted text loses its newlines; tool-authored text
  keeps them.

- **An expired intermediate certificate was reported as a healthy chain.** A
  chain built from a valid trusted root, an expired intermediate and a perfectly
  current leaf was reported as not evaluated rather than failed, took the
  certificate dimension's full 25 of 25 as "Certificate is current", graded
  **A 91/100** with zero findings, and satisfied a policy with exit 0. With
  `--skip-quantum`, where that dimension is excluded and the rest rescaled, the
  same chain graded `A+ 100/100`. An expired intermediate is the most common
  real-world chain failure there is, and no field of the report carried it: every
  other field describes the leaf, and the leaf was healthy.

  The chain check stepped aside whenever Go reported a validity failure, on the
  grounds that the certificate's window "is reported on its own". Go reports that
  for any certificate in the chain, while the expiry flags are derived from the
  leaf alone, so for an expired intermediate nothing reported the window
  anywhere. The check now steps aside only when the LEAF's own window is the one
  that failed. Any other certificate in the chain fails the check, with a reason
  naming that certificate and which end of its window failed, because every other
  field of the report describes the leaf and in this case the leaf is healthy.

  The verdict is decided on the leaf's own window rather than on which
  certificate the verifier blamed, because only one of Go's two verifiers answers
  that question truthfully. Every real scan passes a nil root pool, which on
  macOS and Windows routes to the platform verifier, and those report the leaf as
  the offender whatever actually failed. A first version of this fix compared the
  blamed certificate against the leaf and was therefore inert on exactly the
  platforms most operators run, while the whole suite stayed green, because every
  test passes an explicit pool and that is the only configuration reaching the
  pure-Go verifier. If a window failure is reported and the leaf is inside its
  window, the certificate at fault is by definition not the leaf, whichever
  verifier answered. Where the verifier does not identify it, the scan looks for
  itself: the server presented the rest of the chain on the same connection, so a
  certificate outside its own window is visible from the dates it carries and is
  named. That naming applies wherever the platform reports a validity-window
  failure at all; where it reports only that the chain is untrusted, which macOS
  and Windows may do, the check still fails and the reason is the platform's own,
  which need not name a certificate. The attribution is hedged, because the
  server chose that list and can ship an expired certificate that is not on the
  failing path.
  Where nothing presented is outside its window, the report says the certificate
  at fault came from this machine's trust store rather than from the server.

  The second half of the same defect was that a check which did not run was
  indistinguishable from one that passed. `notPerformed` was neither a violation
  nor a skipped rule in any consumer, so the one mechanism that fails closed
  never fired. Both certificate checks now record a skipped rule when they did
  not run, which marks the verdict incomplete and exits 2, the same path
  `certificate.requireCt` already took.

- **A policy file holding more than one YAML document silently applied only the
  first.** A file whose first document was trivially satisfiable and whose second
  was strict reported the first document's name, `COMPLIANT 100/100` and exit 0,
  while the second document alone failed the same host with seven violations and
  exit 2. The rules the author wrote were discarded without a word and the
  verdict named a policy that was only part of the file. Such a file is refused
  now, naming how many documents were found. A leading or trailing `---` around a
  single document is ordinary YAML and still loads.

- **A policy whose rules could only warn was accepted as a gate.** The guard that
  refuses a policy enforcing nothing asks whether a VALUE can constrain, never
  whether the RULE can produce a violation. Two rules report only into warnings,
  which neither the compliance verdict nor the exit code reads, so
  `quantum.requirePqcCertificates: true` on its own, and
  `certificate.minValidityDays: 3650` on its own, each loaded and then reported
  `COMPLIANT 98/100` with exit 0 forever, in the same report that measured the
  requirement as unmet.

  Both rules warn deliberately and `docs/policies.md` gives the reason for each:
  a certificate inside its renewal window is not misconfigured, and no publicly
  trusted CA issues a post-quantum certificate today, so failing a build on
  either would fail correctly configured hosts for a condition the operator
  cannot remedy. They still warn. What changed is that neither one can any longer
  be the rule that makes a policy look enforceable, so a policy built only from
  them is refused when it loads, naming the rule at fault rather than reporting
  that the policy "defines no rules", which would be false. A policy that also
  contains an enforceable rule is unaffected, and the warnings still appear.

- **A policy file could forge the report it appeared in.** A policy file is
  untrusted input: it arrives from a vendor, a repository or a colleague, and its
  name is rendered into a human-readable verdict. A name containing newlines
  printed its own `Status: COMPLIANT / Score: 100/100` block and pushed the real
  verdict off the screen, and an ANSI escape survived `--no-color`. The exit code
  and the JSON stayed honest throughout, which is why the text report had to be
  fixed rather than relied on. Control characters in the name and description are
  collapsed and the fields are capped, so supplied text can still appear as a
  name but can no longer displace the verdict.

- **A certificate whose validity period had not started was scored as healthy.**
  It took the certificate dimension's full 25 of 25 and graded `A+ 100/100`,
  indistinguishable from a good certificate. Go's verifier reports the same
  reason for both ends of the validity window, and the chain check steps aside
  for that reason because the window is "reported on its own"; the scanner
  derived expiry from `notAfter` alone, so nothing reported the other end. Both
  ends now score zero and raise a CRITICAL finding, and the policy verdict, the
  report status line, the recommendations and the CBOM all say so. A certificate
  with a short future window is no longer also reported as expiring soon, which
  was two findings and two penalties for one condition with the remediation
  pointing the wrong way. Clock skew and pre-staged certificates reach this
  without an adversary.

- **A policy that could not fail was accepted whenever the guard and the
  evaluator read a value differently.** The guard that refuses such a policy
  read the written scalar for itself, first with a hand-rolled number parser and
  then by decoding it into an untyped value, while the evaluator used what YAML
  decodes into the schema field. The readings disagreed in three ways:
  `minKeySize: 0x0` (and octal and binary) was accepted where `minKeySize: 0` was
  refused; `minKeySize: 0.4` was accepted and truncated to 0; and
  `requireForwardSecrecy: no` or `off` was accepted while setting the field to
  false. Each produced `COMPLIANT 100/100` with exit 0 from a policy that
  enforces nothing, and through `extends` that reopened the disarmed-overlay case
  this release closes elsewhere. The guard now reads presence from the document
  and the value from the decoded schema, so one decoder decides what a value
  means. `allowSelfSigned: no` and `off`, which are restrictive, are accepted for
  the same reason.

- **A policy file could burn CPU proportional to the square of its own length.**
  Truncating a long name or rule value rebuilt the whole string after dropping
  each character, so a 300 KB policy name cost about 100 seconds before any
  connection was opened, against 0.03 seconds for a short one. A policy file is
  untrusted input and this tool runs in CI.

### Fixed

- **A scanned server could also forge the findings block.** The
  `CERT_CHAIN_UNTRUSTED` and `CERT_NAME_MISMATCH` descriptions interpolate the
  chain and name reasons, and x509 builds the name reason by joining the
  certificate's own DNS names raw, so an ANSI sequence in a subject alternative
  name reached the finding line unescaped and could overprint it with a passing
  verdict, surviving `--no-color`. The certificate section three blocks above was
  defended first; sanitising one block and not its sibling is not a smaller
  version of that fix, it is the same hole.

- **A scanned server could forge the certificate section of the report.** The
  subject, issuer, SANs and both check reasons are chosen by the server, and the
  text report printed them raw. macOS formats verifier errors as
  `x509: "<subject>" certificate is not trusted`, so a common name carrying an
  ANSI sequence reached the terminal through the chain-trust line and could clear
  and rewrite the line above it, printing a green `Chain trust: OK` over the real
  verdict. It survived `--no-color`, because the escape is in the data rather
  than in the colouring, while the exit code and the JSON stayed honest. This is
  the same forgery the policy-name fix in this release closed, on the path that
  fix did not reach: the sanitiser lived in the analyzer package and nothing in
  the reporter could call it. It now lives in its own package and both use it.

- **The scan coverage notes did not say that revocation is never checked.** That
  section exists to enumerate what the scan does not cover, and it already
  disclosed the protocol probe range, the cipher enumeration limit, whose
  preference the negotiated suite reflects, and the trust store the chain is
  verified against. Leaving revocation out invited a reader to treat the list as
  complete, and revocation is the check most likely to be assumed once a chain
  is reported as trusted. Nothing in the report ever claimed a certificate was
  unrevoked; it now says so out loud, and names a way to check.

- **A policy file whose second document had a syntax error hung the process.**
  The multi-document refusal added in this release walked the rest of the stream
  looking for more documents, and broke out only on end of input. yaml.v3 does
  not advance past a syntax error: it returns the same error on every subsequent
  read, forever. So the walk never terminated, and the tool spun at 100 percent
  of a core before opening any socket, printing nothing at all. In CI that reads
  as a hung scan rather than a rejected file. A document that does not parse is
  now counted, which ends the walk and refuses the file, which was the outcome
  either way.

- **A certificate in its final hours raised no expiring-soon finding at all.**
  The finding was guarded on the remaining-days count being above zero, standing
  in for "the certificate has not expired". That count truncates hours to whole
  days, so a certificate with under 24 hours left counts zero and cleared neither
  that guard nor the expiry finding. The last day of a certificate's life, the
  window where renewal is most urgent, produced silence. The guard asks whether
  the certificate has expired now, which is the question it always meant.

- **A comment claimed a guard was safe in a direction where it was not.** The
  check deciding whether a policy declares any enforceable rule called its own
  fallback arm unreachable, on the strength of a test that inspects yaml tags but
  never the field's kind, so a rule field added as a pointer or a map would have
  reached it with the suite green. The same comment called accepting an unknown
  kind the safe direction, which is backwards: a policy is accepted as soon as
  one rule appears to constrain, so accepting admits a policy that may enforce
  nothing, the exact shape the guard exists to refuse. The arm refuses now, and
  the test asserts the kind against a separately written list so an unhandled
  kind fails the suite when it is added.

- **A text report written with `-o <file>` carried ANSI escape codes.** Colour
  was decided from whether stdout was a terminal, even though the report was
  going to a file, so running the scan from a terminal put 363 escape bytes into
  every saved report. The destination decides now. `--no-color -o <file>` was the
  workaround and is no longer needed.

- **The fix offered for a banned certificate signature could contradict the
  policy that raised it.** The remediation was fixed text reading "reissue with
  SHA-256 or stronger" whatever the policy banned, and the built-in `strict`
  policy bans SHA-256 because it targets SHA-384 or better, so following the
  advice reproduced the violation. The remediation is derived from the policy
  now: it names what the policy requires when it says so, and otherwise names the
  strongest algorithm the policy does not ban. Post-quantum signatures are never
  suggested, because no publicly trusted CA issues one.

- **`requiredVersions` naming SSL 2.0 or SSL 3.0 reported it "not detected".**
  That is as unfounded as reporting it absent, since this scanner cannot offer
  either protocol. It is recorded as not evaluated now, matching
  `bannedVersions`. This is deliberately NOT extended to `minVersion`: every
  policy sets a minimum, so recording the unmeasurable region below TLS 1.0 as a
  skipped rule would mark every evaluation incomplete forever and make that
  signal meaningless. The protocol probe range is disclosed in the scan coverage
  notes instead.
- **Policy rule VALUES were never validated, so a typo turned a rule off and the
  report read compliant.** The strict validation added in this release covers
  keys only. `bannedVersions: ["TLSv1.2"]` matched no scanned protocol, so the
  rule left the verdict and the report read `COMPLIANT 100/100` with exit 0
  against a server that does enable TLS 1.2; `tls 1.2`, `TLS1.2`, a trailing
  space and `nonsense` behaved the same way. `minVersion` was worse than silent,
  because an unrecognised key in a Go map reads back as 0, which is the rank of
  SSL 3.0, so `minVersion: garbage` was satisfied by any protocol at all. An
  unrecognised protocol version is now refused when the policy loads, naming the
  value and listing the accepted spellings. Algorithm, cipher suite and signature
  names are a free-form space rather than a closed set, so those are matched
  without regard to case instead: `sha1` banned nothing while `SHA1` banned two
  suites on the same host, with nothing in the output saying which had happened.
- **`minVersion` checked what the server could reach, not what it still
  accepted.** `minVersion: TLS 1.3` reported `COMPLIANT 100/100` with exit 0
  against a server that also accepted TLS 1.0, in the same report that listed
  TLS 1.0 as supported and raised a HIGH finding for it. The rule's name, the
  Scope paragraph printed beside the verdict, and every server configuration
  directive of the same name all mean a floor on what is accepted, so that is
  what it checks now; the capability half still fires separately when a server
  cannot reach the minimum at all. `cnsa-2.0-2027` and `cnsa-2.0-2035` set a
  minVersion and no `bannedVersions`, so both gave a clean protocol verdict to a
  TLS 1.0 server: on example.com they now report 2 and 3 protocol violations
  where they reported none.
- **A certificate no client would accept could satisfy a certificate policy.**
  A policy asking for key size, lifetime and a CA-issued certificate reported
  `COMPLIANT 100/100` against `wrong.host.badssl.com` and
  `untrusted-root.badssl.com`, in the same report that printed
  `NOT VALID FOR THIS NAME` and scored the certificate dimension 0 of 25. Every
  individual rule really was satisfied, so the name and chain results are now
  read by the policy evaluator as well as by the grade. A check that did not run
  is still not read as a failure.
- **A protocol version the policy said MUST be supported produced only a
  warning.** `requiredVersions: ["TLS 1.3"]` against a server without TLS 1.3
  reported `COMPLIANT` and exit 0, while the same report printed
  `TLS 1.3  Not Supported` and `Fix: Enable TLS 1.3`. Two built-in CNSA 2.0
  policies require TLS 1.3, so a CI gate on either was green whatever the server
  did. It is a violation now. `certificate.minValidityDays` and
  `quantum.requirePqcCertificates` remain warnings, which is deliberate in both
  cases and is now stated in `docs/policies.md` rather than left to be
  discovered: the first is a renewal threshold rather than a compliance failure,
  and no publicly trusted CA issues a post-quantum certificate yet.
- **Algorithm names were matched literally, so the separators decided whether a
  rule applied.** Banning `SHA-256`, which is the spelling NIST uses and the one
  this tool's own remediation text teaches, silently did nothing against a
  certificate whose signature field reads `SHA256-RSA`, and reported
  `COMPLIANT 100/100`. Algorithm, cipher suite and signature names are now
  compared on their letters and digits alone, so `SHA-256`, `SHA256`, `sha_256`
  and `Sha 256` all name the same thing.
- **Three ways to write a policy that constrains nothing, and one restrictive
  rule that was refused.** A rules block whose only key was `cnsa2TargetYear`, a
  rule set to an empty list, and a list whose only item was blank each loaded and
  reported `COMPLIANT 100/100` against a host that satisfied nothing, which is
  exactly what the "defines no rules" guard exists to prevent. The same guard
  refused `allowSelfSigned: false`, the restrictive setting every built-in policy
  uses, because Go cannot tell an unset field from one set to its zero value.
  Whether the document declares a rule is now read from the YAML instead.
- **Six rule fields were declared, documented, printed by `print-policy`, and
  never read.** `protocol.maxVersion`, `certificate.maxValidityDays`,
  `certificate.requiredSignatureAlgorithms`, `cipher.allowedCipherSuites` and
  `quantum.requiredKeyExchangeAlgorithms` produced no violation, no warning and
  no "not evaluated" entry, which reads as a pass. Requiring ML-DSA-65 of a
  SHA256-RSA certificate, or ML-KEM-768 of a host with no post-quantum key
  exchange at all, reported `COMPLIANT 100/100` and exit 0. The last two are
  named by all three built-in CNSA 2.0 policies, where the gap was masked by
  `cipher.requiredKeyExchange` covering the same ground, so a user who kept only
  the quantum block of a printed policy got an unconditional pass on this tool's
  flagship post-quantum use case. All five are evaluated now.
  `certificate.requireCt` is the sixth: this scanner collects no signed
  certificate timestamps and queries no Certificate Transparency log, so it is
  recorded as not evaluated with a reason, which marks the verdict incomplete
  rather than reporting a requirement met by a scanner that never looked.
- **Banning SSL 2.0 or SSL 3.0 passed without being tested.** Go's TLS stack will
  not offer either protocol, so the scanner never reports one and the ban could
  not fire. `modern`, `strict` and `cnsa-2.0-2030` all banned SSL 3.0, so that
  rule had passed on every host ever scanned without once being checked. The
  built-in policies no longer declare it, because a policy shipped with the tool
  should only state what the tool can check. Both names are still accepted in a
  policy file you write, and each records the rule as not evaluated, marking the
  verdict incomplete and exiting 2, the same way `certificate.requireCt` does.
  The reason points at a scanner with legacy protocol support rather than at
  `openssl s_client -ssl3`, which OpenSSL 3.x no longer accepts.
- **The certificate name and chain were asserted, not verified.** The scanner
  handshakes with verification disabled on purpose, so it can connect to and
  describe a certificate a verifying client would refuse. Nothing replaced the
  two checks that disabling verification skipped, so both of these were reported
  as perfect: `tlsanalyzer wrong.host.badssl.com` gave `Certificate 25/25` and
  `Status: Valid` for a certificate whose only names are `*.badssl.com` and
  `badssl.com`, and `tlsanalyzer untrusted-root.badssl.com` gave
  `Certificate 25/25` and "Valid certificate from trusted CA" for a chain built
  on a root nothing trusts. openssl answers `verify error:num=62:hostname
  mismatch` and `verify error:num=19` for the same two hosts. Reproducible
  without badssl as `tlsanalyzer example.com --sni cloudflare.com`. Both checks
  now run as separate questions with separate answers, and each is printed
  whatever its outcome including when it did not run. Either failing scores the
  certificate dimension zero, as expiry already did. The authoritative name is
  the one sent in the ClientHello, which is the `--sni` value when given and the
  target otherwise; when the two differ a scan warning names both. Chain trust is
  decided against the trust store of the machine running the scan, which a scan
  warning also states. Measured on five well-configured public hosts: grade and
  certificate score unchanged, both checks passing.
- **An empty or unparseable `--policy-file` reported `COMPLIANT 100/100`.** An
  empty file produced `{"policyName": "", "compliant": true, "score": 100}` and
  exit 0 on a host that `--policy strict` failed with 35 HIGH violations at the
  same moment, and a file whose keys were all misspelled did the same, because
  unknown keys were ignored. Refused now, each with a reason and a next step: no
  YAML document, no `name`, no rules after inheritance, an unknown key, or an
  `extends` naming a policy that does not exist. Parse errors name the YAML path
  rather than the Go type, so the tool's own diagnostics are no longer where the
  schema leaks.
- **`extends` silently discarded most of the policy file.** The merge copied a
  hand-picked eight rule fields; measured against the current schema it dropped
  13 of 16 overridden fields plus the whole `weights` block, so a file extending
  `modern` to ban AES, require an 8192-bit RSA key or forbid a signature
  algorithm was accepted, reported under its own name, and evaluated against the
  base policy's looser rules. The overlay is applied by decoding the document
  onto a copy of the base now, so it cannot drift as rule fields are added. The
  inheritance example in `docs/policies.md` was one of the cases that did not
  work.
- **`docs/policies.md` documented four keys that do not exist.**
  `cipher.preferredCipherSuites`, `quantum.requireFullPqc`,
  `quantum.requiredSignatureAlgorithms` and `certificate.requireCT` (the tag is
  `requireCt`) were all silently ignored, so a policy written from the complete
  example in that document applied fewer rules than it appeared to. Now that
  unknown keys are refused, such a policy would be rejected outright, so the
  document is corrected and two tests keep it honest: every YAML block in it is
  put through the real loader, and every key in the schema has to appear in it.
  Five keys the schema defines were also missing from the document.
- **A policy rule whose input was never measured was failed as if it were zero.**
  `tlsanalyzer google.com --skip-quantum --policy cnsa-2.0-2035` printed
  `Quantum Ready: not assessed` and `[HIGH] Quantum readiness score below
  minimum, Expected: >= 90 | Actual: 0` in the same report, against a host whose
  full scan reports 64. The assessment now records whether it ran; the rule is
  skipped and named, with its reason, and the whole verdict is marked
  incomplete. That matters because the policy score deducts from 100, so a rule
  that is not evaluated can only raise it: measured on the same host and policy,
  the skipped run scores higher, and both the status and the score now say the
  number is not comparable.
- **Three more consumers read the same unmeasured value as a measurement.**
  Sweeping every reader of the quantum score found the SARIF reporter publishing
  a `QUANTUM_VULNERABLE` finding with an empty message into the format CI systems
  act on, and the HTML report drawing a Quantum Risk Assessment section with an
  empty risk level badge styled as low risk and a score of 0 out of 100. Both are
  guarded, and `riskClass` no longer returns the reassuring class for a level it
  does not recognise. A cross-surface test now asserts over text, JSON, SARIF and
  HTML at once.
- **`--policy` non-compliance exited 0, so no CI gate was possible.** The tool
  could report 35 HIGH violations and let a pipeline through, and the exit codes
  were documented nowhere. A policy that is not satisfied, or that could not be
  fully evaluated, exits 2 now; a scan that could not complete exits 1; both are
  documented in `--help`, the README and `docs/policies.md`. A scan failure
  outranks the policy gate, because a target that was never reached carries no
  verdict.
- **A batch sweep in `--format json` exited 0 with an unreachable target**, while
  the same sweep in text format exited 1. Released 0.3.0 exits 0 in both formats,
  so this release's own batch fix had landed on one of the two output paths.
- **The HTML report painted supported TLS 1.0 and TLS 1.1 rows with the same
  green check as TLS 1.3**, while the text report marked them "Supported
  (Deprecated)" and the vulnerability list flagged TLS 1.0 HIGH. The
  `.status-warn` class was defined in the stylesheet and used nowhere, so the
  warning styling was intended and lost. The icon and the badge now read one
  shared predicate, asserted against both reports.
- **The text report discarded the per-violation remediation that JSON carried**,
  so the default output named every problem and no fix.
- **`--policy` and `--policy-file` both named a policy and only one was applied**,
  with nothing saying which. Passing both is an error.

- **The CBOM did not validate against CycloneDX 1.6.** A scan of a host offering
  any non-AEAD cipher suite produced a document declaring `specVersion: 1.6` that
  no 1.6 validator would accept: `primitive: "cipher"` and `mode: "stream"` are
  not members of their closed enums, and one non-member value invalidates the
  whole document. A real scan of example.com produced 19 such errors. This was the
  same defect 0.3.0 fixed for key exchange, where `"kex"` was emitted, one
  function away. A suite with no separate MAC stays `ae`; one that carries a MAC is
  classified by its cipher (`block-cipher` for AES and 3DES, `stream-cipher` for
  ChaCha20 and RC4, `other` for anything unrecognised). The mode now comes from
  the suite name, which carries it, instead of from the encryption summary, which
  is `AES` for every CBC suite and so reported no mode for exactly the suites
  whose mode matters. Verified against the published schema: 0 errors on
  example.com, cloudflare.com and badssl.com.
- **A TLS 1.3-only server was penalised for it.** The protocol dimension added 15
  points for TLS 1.3 and a further 10 for TLS 1.2, so a server offering only TLS
  1.3 could not score above 15 of 25, and turning TLS 1.2 off cost ten points of
  the grade. That is the configuration the `strict` and `cnsa-2.0-2030` policies
  require, so following this tool's own advice lowered its grade. TLS 1.3 now
  carries the dimension on its own, TLS 1.2 alongside it is neither a bonus nor a
  penalty, and only deprecated versions deduct. Measured across all sixteen
  protocol combinations: four change and twelve do not, and all four are
  configurations offering TLS 1.3 without TLS 1.2. Any server that still offers
  TLS 1.2, which is every host checked, reports exactly the same grade as before.
- **The score breakdown could not be added up to the score it sat under.** The
  vulnerability penalty was applied to the grade and never printed, so a
  breakdown reading `Protocol 10 + Cipher 15 + Certificate 25 + Quantum 16 = 66`
  appeared under a headline of `21/100` with nothing to account for the
  difference. The report now prints the dimension subtotal, the penalty itemised
  by severity (`-45  (1 HIGH x 15, 6 MEDIUM x 5)`), and the final score, and the
  arithmetic between them closes. When a dimension was skipped the subtotal also
  shows the raw points, because four dimensions worth 25 each do not total 100
  when one of them did not run. When the penalty exceeds the subtotal the report
  says the score is held at zero rather than leaving the arithmetic open. The
  same three rows are in the HTML report, and `grade.dimensionScore`,
  `grade.vulnerabilityPenalty` and `grade.penalties` are in JSON.
- **One report gave two opposite verdicts for the same standard and the same
  deadline.** `cnsa-2.0-2027: NON-COMPLIANT, 0/100, 16 violations` printed above
  `New NSS Systems (2027-01-01): compliant`. Both were defensible, because they
  measure different things: a policy requires every protocol and cipher suite the
  server still accepts to qualify, while a milestone asks whether the required
  algorithms are available at all. Neither said so. Each verdict now carries a
  scope note that states what it covers and names the other, so a reader who sees
  one can find and interpret the other. Also in JSON as `policyResult.scope` and
  `cnsa2Timeline.scope`.
- **The New NSS Systems milestone reported compliance against a requirement it
  did not check.** Its own requirement list names AES-256, but an absent 256-bit
  suite recorded no gap, so a server whose strongest suite was 128-bit was
  reported compliant. The gap is now recorded, and the milestone reads `partial`
  instead. A scan that enumerated no suites at all still records no gap, because
  missing evidence is not a measured absence. This changes the verdict only for
  servers offering a hybrid post-quantum group and no 256-bit encryption.
- **`--skip-quantum` raised the grade, on a post-quantum readiness tool.**
  Excluding a skipped dimension keeps the score honest about what it measured, but
  it also renormalises over the dimensions that remain, and quantum readiness is
  the one most servers score worst on. So declining the assessment moved
  github.com from `D (40/100)` to `C (61/100)`, and a well-configured host reached
  `A+ (100/100)` by not looking. The raise is inherent to excluding a dimension and
  is unchanged; what is new is that the score now says it is not comparable with a
  full scan's and names the dimension that did not run, both on the headline and in
  the breakdown. `grade.skippedDimensions` carries the same in JSON.
- **A `--targets` sweep graded hosts it never reached, and exited 0.** Every
  unreachable host rendered as a finished assessment: `TLS Security: (0/100)` with
  a blank letter, a quantum score of 0 and an unticked hybrid PQC line, for a host
  that did not resolve. The reason was on the result and in `--format json` all
  along; the text renderer, the default format, discarded it. A sweep during a DNS
  blip therefore produced a confident failing row per host and a success exit, so
  `tlsanalyzer --targets hosts.txt && deploy` proceeded on a scan that measured
  nothing. The same defect 0.3.0 fixed for the single-target path, surviving in
  batch because the error travels on the result rather than as a returned error. An
  unscanned target now renders a `NOT SCANNED` block with the reason and no grade,
  and batch exits non-zero naming every target that failed.
- **`--concurrency` and `--timeout` accepted values the tool could not act on.**
  `--concurrency 0` hung forever on an unbuffered semaphore with nothing on either
  stream, `--concurrency -1` panicked out of `make()` with a stack trace that also
  printed absolute source paths, and `--timeout 0` or a negative value meant no
  timeout at all, so one unresponsive host wedged a whole sweep. `--port` was the
  only numeric flag that was checked; all three are now refused by name. Flag
  validation also moved ahead of target collection, so
  `tlsanalyzer --concurrency 0` no longer answers that it has no targets while
  saying nothing about the value it cannot use.
- **`--skip-vulns` raised the grade.** Declining to run the vulnerability checks
  removed their penalties, so on cloudflare.com the reported result moved from
  `F (21/100)` to `C (66/100)` purely by looking at less. The penalty cannot be
  known when the check did not run, so the score is now labelled
  `upper bound, vulnerability checks skipped` and the breakdown records the
  penalty as `not measured` rather than as none. `grade.vulnerabilitiesAssessed`
  carries the same distinction in JSON.
- **Batch output was collected in completion order**, so two identical runs
  produced different output and a `--targets` sweep could not be diffed in CI.
  It did not follow the input order at `--concurrency 1` either, because the
  semaphore does not hand out its slot in the order goroutines queued for it.
  Each target now writes to a fixed slot, and a target whose scan fails holds its
  place instead of shuffling the rows around it.
- **An out-of-range or non-numeric port was accepted.** `-p 0`, `-p -5` and
  `-p 70000` all reached the dialer and failed with "no TLS connection could be
  established to example.com:-5 (host unreachable, port closed, or not speaking
  TLS)", which describes the host rather than the rejected argument. Separately,
  a port that was not a number silently fell back to 443, so `example.com:abc`
  reported the target the user typed and scanned a port they never named. Both
  are now refused, and both routes are validated in the one place the flag and
  the target meet.
- **Every error printed the full usage block after the message**, roughly thirty
  lines of stderr for a one-line failure. Runtime errors now print the error
  alone. A mistyped flag points at `--help` rather than listing every flag.
- **The quantum readiness grades and the milestone status glyphs had no key.**
  `Quantum Ready: Q` and a column of `✓ ◐ ○ ✗ —` appeared with nothing to say
  whether either was a good result. Both are now explained in the report, and the
  quantum grades in `--help`.
- **`pkg/types.Duration` marshalled but could not be read back.** It had a
  `MarshalJSON` and no `UnmarshalJSON`, so a consumer importing the public types
  could not decode the tool's own `--format json` output into them.

### Added

- **`tlsanalyzer print-policy <name>`** prints a built-in policy in exactly the
  shape `--policy-file` accepts. That matters more now that unknown keys are
  refused: a user needs a correct starting point, not just a stricter parser. All
  five built-in policies round-trip through it back into the loader.
- **Releases now publish `checksums.txt`.** Up to 0.3.0 a release carried five
  archives and nothing else, so a downloaded archive could not be checked against
  anything. Download the archives and the file into one directory and run
  `shasum -a 256 -c --ignore-missing checksums.txt`. The flag is required:
  without it the archives you did not download are reported as failures and the
  command exits 1.

### Changed

- **The suite reported for TLS 1.3 is marked as the one this scan negotiated.**
  Go offers all three TLS 1.3 suites and ignores per-suite configuration, so the
  suite reported is chosen by this scanner's client preference and not the
  server's. Measured against openssl 3.6.1: example.com, cloudflare.com and
  google.com each negotiate `TLS_AES_256_GCM_SHA384` with a client that offers
  AES-256 first, while this scanner reports `TLS_AES_128_GCM_SHA256` for all
  three. The verdict is unchanged, since a server that accepts a 128-bit suite is
  reported as accepting one; what changes is that the evidence no longer claims
  to be the server's preference.
- **The CycloneDX enum check reads the spec instead of a copy of it.** The schema
  test hand-wrote the enum lists and validated a fixture holding one AEAD suite,
  which is the single shape whose primitive was legal, so it passed for three
  releases while the emitted document was invalid. The lists now come from a copy
  of the published schema under `internal/reporter/testdata/cyclonedx/`, guarded
  against being empty, truncated, or containing `"cipher"`, and a new table drives
  every encryption value the scanner can assign with a MAC present and absent.
- **CI fails when a test file is not tracked by git.** The `.gitignore` binary
  patterns were unanchored, so `tlsanalyzer` matched the `cmd/tlsanalyzer`
  directory as well as the built binary and excluded everything in it.
  `cmd/tlsanalyzer/port_test.go`, which holds the regression tests for two of the
  0.3.0 release blockers, was never committed and never ran in CI, while the
  local suite passed throughout because Go does not consult git. The patterns are
  now anchored to the repository root, the two files are committed, and a CI step
  fails on any untracked `_test.go` and prints the rule responsible.

## [0.3.0] - 2026-07-27

### Fixed (found by the second pre-release fresh-user pass)

- **`--skip-quantum` fabricated a negative post-quantum finding.** Excluding the
  assessment from the grade was not enough: the report still printed
  `Quantum Ready: QV`, `✗ Hybrid PQC Key Exchange`, `hybridPqcReady: false`, and
  a priority-1 recommendation to enable hybrid key exchange, for servers that
  demonstrably negotiate `X25519MLKEM768`, while the CNSA section of the same
  report listed that group as approved. A suppressed check now produces no
  quantum findings, no quantum recommendations, and a quantum grade of
  "not assessed" rather than "quantum vulnerable". Not measured is not absent.
- **IPv6 targets could not be scanned.** Connection addresses were built with
  `fmt.Sprintf("%s:%d", host, port)`, producing `::1:19502` instead of
  `[::1]:19502`, so every IPv6 target failed as "unreachable" and was
  indistinguishable from a real finding. Verified fixed against a local TLS
  server on `[::1]` that OpenSSL also reaches.
- **Scan coverage warnings were invisible in text output**, the default format.
  The caveats existed only in JSON, which is exactly where they were not needed.
  Text reports now carry a "Scan coverage" section.
- **The cipher enumeration warning overstated its own completeness.** It claimed
  "TLS 1.2 and earlier suites are enumerated in full", but Go does not implement
  the CBC-SHA256 and CBC-SHA384 families, so a server can accept suites that do
  not appear. The warning now states that limit instead of denying it.
- **An unknown `--format` silently produced text with exit 0.** A pipeline
  asking for `--format JSON` (wrong case) received a text report and a success
  code. Unknown formats are now rejected with the list of supported values.

### Fixed (found by the pre-release fresh-user test)

- **`--port` was declared and documented but never read.** `tlsanalyzer host -p 8443`
  silently scanned port 443 and reported a confident grade for a port the user
  never asked about. Only the `host:port` form worked. The flag now applies when
  explicitly passed, and overrides a port already present in the target.
- **Unreachable hosts produced a fabricated report.** A name that did not resolve,
  or a port that refused the connection, yielded `F (0/100)`, `Risk: CRITICAL`,
  `HNDL: CRITICAL - no forward secrecy`, and exit code 0, with no error field
  anywhere. A host that was never contacted was indistinguishable from one
  measured to be insecure, and in a `--targets` sweep every typo became a
  confident failing row. Both cases are now errors with a non-zero exit.
- **Only the negotiated cipher suite was reported.** The scanner asked once and
  presented the answer as the server's full cipher configuration, which produced
  the grade rationale "all ciphers have forward secrecy" after a single
  handshake, and a false CNSA 2.0 violation ("key size below minimum, 128 bits")
  against servers that also offer AES-256. Cipher suites for TLS 1.2 and earlier
  are now enumerated by probing each one. TLS 1.3 suites cannot be enumerated
  this way, because Go's TLS stack ignores per-suite configuration for TLS 1.3,
  and that limitation is now stated in `scanWarnings` rather than left implicit.
- **`--targets ... --format json` emitted invalid JSON**, as concatenated objects
  rather than an array. This is a documented example in `--help`, and every
  strict parser rejected it. Batch mode now emits a single JSON array.
- **`--skip-quantum` lowered the grade and printed false claims.** The skipped
  assessment still counted zero points against a full 25-point maximum, so
  declining to run an analysis dropped the grade a whole band and reported a
  quantum score of 0 for servers that verifiably negotiate a hybrid ML-KEM
  group. A check that did not run now contributes neither points nor maximum,
  and skipped checks are disclosed in `scanWarnings`.
- **ChaCha20 and 3DES cipher suites reported a key size of 0**, which made
  ChaCha20-Poly1305 read as weaker than AES-128 in reports and policy
  evaluation. ChaCha20 now reports 256 bits and 3DES reports its 168-bit key,
  with its 112-bit effective strength and Sweet32 exposure stated in the
  deprecation reason.


This release fixes a defect that prevented the analyzer from ever reporting a
quantum-safe connection, along with several correctness problems found while
reproducing it. Reported in [#1](https://github.com/csnp/tls-analyzer/issues/1).

### Fixed

- **Post-quantum key exchange was never detected.** `parseKeyExchange` returned a
  hardcoded classical `X25519` for every TLS 1.3 connection, and `quantumSafe`
  was a constant `false` in three separate places. A server negotiating
  `X25519MLKEM768` was reported as quantum vulnerable, so no scan could ever
  produce a quantum-safe result. The scanner now reads the negotiated group from
  `tls.ConnectionState.CurveID` and recognizes `X25519MLKEM768`,
  `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`.
- **Certificate fingerprints were not hashes.** `sha256Fingerprint` returned
  `hex(der[:20]) + "..."` and `sha1Fingerprint` returned `hex(der[:10]) + "..."`,
  which are prefixes of the certificate itself. Both values began with the same
  DER header bytes and matched no real fingerprint. They are now genuine SHA-256
  and SHA-1 digests that agree with `openssl x509 -fingerprint`.
- **Elliptic curve key sizes reported as 0.** The public key type switch matched
  only types implementing `Size() int`, which excludes ECDSA and Ed25519, so
  every EC certificate reported `publicKeyBits: 0`. RSA, ECDSA, Ed25519, and ECDH
  keys now report correct sizes.
- **AES-128 cipher suites reported as 256-bit.** `strings.Contains(name, "256")`
  matched the `SHA256` suffix of `TLS_AES_128_GCM_SHA256` before the key size was
  considered. Encryption key size is now matched specifically.
- **Nondeterministic scan output.** Protocol probes ran concurrently and appended
  results in completion order while the code assumed declaration order, so the
  protocol list and the `preferred` marker varied between identical runs.
  Results are now written to a fixed index per version, and the preferred
  protocol is the highest supported one.
- **Reports carried the wrong version.** Generated SARIF, CBOM, and HTML reports
  recorded scanner version `0.1.0` regardless of the installed release. The
  binary's version is now stamped on results and injected at build time.

### Changed

- **Quantum risk is now weighted 80/20 toward key exchange, up from 60/40.**
  Under the old weighting, a server running the strongest configuration
  available today (hybrid ML-KEM key exchange with a classical certificate)
  scored 48/100, graded HIGH risk, and was advised to "begin hybrid PQC
  implementation", which it had already completed. No publicly trusted CA issues
  ML-DSA certificates, so the certificate dimension could not be improved by any
  operator at any price. Key exchange is also the only dimension that applies
  retroactively, through harvest-now-decrypt-later. The same server now scores
  64/100, grades MEDIUM, and is advised to track CA readiness.
- Recommended time-to-action is derived from the key exchange and certificate
  dimensions separately rather than from the combined score.
- Key exchange results now list every group the server supports, not only the
  one this client negotiated. The negotiated group is marked with `negotiated`.
- Connection probes honour the caller's context for cancellation.

### Added

- `scanWarnings` field on scan results, recording coverage limits such as key
  exchange groups the running build cannot offer, so an absent result is never
  mistaken for a negative one.
- Regression tests covering key exchange group mapping, cipher suite key sizes,
  fingerprint correctness, public key sizing, merge ordering determinism, and
  the quantum advice regression.

### Requirements

- Go 1.25 or later is now required, for `tls.ConnectionState.CurveID`. CI and
  release builds moved from Go 1.21 to Go 1.25.

[0.5.0]: https://github.com/csnp/tls-analyzer/releases/tag/v0.5.0
[0.4.1]: https://github.com/csnp/tls-analyzer/releases/tag/v0.4.1
[0.4.0]: https://github.com/csnp/tls-analyzer/releases/tag/v0.4.0
[0.3.0]: https://github.com/csnp/tls-analyzer/releases/tag/v0.3.0
