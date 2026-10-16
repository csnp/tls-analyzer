# CNSA 2.0 Compliance Guide

This guide explains the CNSA 2.0 (Commercial National Security Algorithm Suite 2.0) requirements and how QRAMM TLS Analyzer helps you achieve compliance.

## What is CNSA 2.0?

CNSA 2.0 is the NSA's guidance for transitioning to quantum-resistant cryptographic algorithms. It establishes a timeline for adopting post-quantum cryptography (PQC) to protect National Security Systems (NSS) against the future threat of quantum computers.

## Timeline Overview

The NSA gives different dates for different kinds of equipment. Two of its
categories fit a TLS endpoint: web browsers, servers and cloud services, and
traditional networking equipment such as VPNs and routers. Tell the tool which
one your target is with `--cnsa2-category web` or `--cnsa2-category network`. If
you leave it out, the report lists the dates for both.

| Milestone | Category | Deadline | What it asks |
|-----------|----------|----------|--------------|
| **Web and cloud: support and prefer CNSA 2.0** | web | 2025 | Offer and prefer ML-KEM-1024 key exchange and AES-256 |
| **Network equipment: support and prefer CNSA 2.0** | network | 2026 | Offer and prefer ML-KEM-1024 key exchange and AES-256 |
| **New NSS Systems** | both | 2027-01-01 | New acquisitions are CNSA 2.0 compliant |
| **Network equipment: CNSA 2.0 only** | network | 2030 | Accept nothing but CNSA 2.0 algorithms |
| **Web and cloud: CNSA 2.0 only** | web | 2033 | Accept nothing but CNSA 2.0 algorithms |
| **All NSS: transition complete** | both | 2035 | The move to quantum-resistant algorithms is finished |

The NSA states most of these dates as a year. The report prints the year, and
counts the days left to the end of that year. A scan can see which algorithms a
server offers but not which it prefers, so the "support and prefer" milestones
check support.

### The federal TLS 1.3 date

OMB M-26-15 asks federal agencies to support TLS 1.3 no later than January 2,
2030. It is a federal civilian requirement, not part of CNSA 2.0, and it does not
apply to national security systems. It asks for TLS 1.3 support, so a server that
also still allows TLS 1.2 meets it. The report lists it under its own heading and
leaves it out of the CNSA 2.0 timeline score.

## Algorithm Requirements

### Key Exchange

| Algorithm | Status | Notes |
|-----------|--------|-------|
| ML-KEM-1024 | **Approved** | The CNSA 2.0 parameter set for every classification level |
| SecP384r1MLKEM1024 | **Approved** | Hybrid of P-384 and ML-KEM-1024 for TLS 1.3 |
| ML-KEM-768 | Not approved | Quantum-resistant, but not a CNSA 2.0 parameter set |
| X25519MLKEM768 | Not approved | Hybrid with ML-KEM-768, so not CNSA 2.0 |
| ECDH-P384 | Transitional | Phase out by 2030 |
| ECDH-P256 | Deprecated | Phase out immediately |
| RSA-3072+ | Transitional | Phase out by 2030 |

### Digital Signatures

| Algorithm | Status | Notes |
|-----------|--------|-------|
| ML-DSA-87 | **Approved** | The CNSA 2.0 parameter set for every classification level |
| ML-DSA-65 | Not approved | Not a CNSA 2.0 parameter set |
| SLH-DSA (every parameter set) | Not approved | The NSA states SLH-DSA is not part of CNSA |
| ECDSA-P384 | Transitional | Phase out by 2030 |
| RSA-3072+ | Transitional | Phase out by 2030 |

### Symmetric Encryption

| Algorithm | Status | Notes |
|-----------|--------|-------|
| AES-256 | **Approved** | Required |
| AES-128 | Transitional | Phase out by 2030 |

### Hash Functions

| Algorithm | Status | Notes |
|-----------|--------|-------|
| SHA-384 | **Approved** | Minimum for new systems |
| SHA-512 | **Approved** | Preferred |
| SHA-256 | Transitional | Phase out by 2030 |
| SHA-1 | **Prohibited** | Never use |

## Using TLS Analyzer for CNSA 2.0

### Evaluate Against 2027 Requirements

```bash
tlsanalyzer example.com --policy cnsa-2.0-2027
```

This checks:
- ML-KEM-1024 key exchange (the SecP384r1MLKEM1024 group) is available
- AES-256 cipher suites are negotiated
- SHA-384+ hash functions are used
- TLS 1.2+ is supported

### Evaluate Against 2030 Requirements

```bash
tlsanalyzer example.com --policy cnsa-2.0-2030
```

2030 is the year the NSA expects networking equipment such as VPNs and routers
to use CNSA 2.0 exclusively. This checks:
- TLS 1.3 only, because ML-KEM cannot be negotiated on TLS 1.2 or earlier
- ML-KEM-1024 key exchange is required
- RSA/ECDH without PQC is rejected
- All deprecated algorithms are banned

### Evaluate Against 2035 Requirements

```bash
tlsanalyzer example.com --policy cnsa-2.0-2035
```

This checks:
- ML-KEM-1024 key exchange is required (a hybrid group such as SecP384r1MLKEM1024 counts)
- An ML-DSA-87 certificate is required
- Classical-only key exchange and classical certificates fail the policy

All three policies require ML-KEM-1024. A scanner built with Go 1.25 cannot
offer SecP384r1MLKEM1024, so on that build the key exchange rules are reported
as not evaluated rather than failed, and the verdict is marked incomplete. A
build made with Go 1.26 or later probes the group.

## Understanding the Output

### Timeline Score

The CNSA 2.0 Timeline Score (0-100) indicates how well your configuration meets the next deadline:

| Score | Meaning |
|-------|---------|
| 90-100 | Excellent - Ready for next milestone |
| 70-89 | Good - Minor improvements needed |
| 50-69 | Moderate - Significant work required |
| 25-49 | Poor - Major changes needed |
| 0-24 | Critical - Immediate action required |

### Milestone Status

Each milestone shows one of these statuses:

The values below are what the JSON emits, verbatim. They are lowercase and
hyphenated, and a consumer filtering on them must match these exact strings.

- `compliant` - all requirements met
- `partial` - some requirements met
- `non-compliant` - requirements not met
- `not-applicable` - an exclusive-use deadline is still ahead; its gaps are
  listed so the remaining work is visible
- `not-measured` - the scan could not observe what the milestone needs, for
  example a build that cannot offer SecP384r1MLKEM1024. It earns no credit in
  the timeline score, and the score is marked "not comparable"

The federal TLS 1.3 item is in a separate `federal` list in the JSON, and
`targetCategory` says whether the milestones are for `web`, `network` or
`unknown` (both listed).

## Migration Strategy

### Phase 1: Assessment (Now - Dec 2025)

1. **Inventory cryptographic assets**
   ```bash
   tlsanalyzer --targets hosts.txt --format cbom -o crypto-inventory.json
   ```

2. **Identify quantum-vulnerable systems**
   ```bash
   tlsanalyzer --targets hosts.txt --format json | jq '.[] | select(.quantumRisk.level == "CRITICAL")'
   ```

3. **Establish baseline**
   ```bash
   tlsanalyzer --targets hosts.txt --policy cnsa-2.0-2027 --format json -o baseline.json
   ```

### Phase 2: Preparation (2025-2027)

1. Upgrade to TLS 1.3 where possible
2. Test hybrid PQC key exchange in staging
3. Update certificate infrastructure for larger keys
4. Train staff on PQC concepts

### Phase 3: Implementation (2027-2030)

1. Enable hybrid PQC key exchange on new systems
2. Migrate existing systems to TLS 1.3
3. Update cipher suite ordering
4. Monitor compliance continuously

### Phase 4: Completion (2030-2035)

1. Transition to pure PQC where supported
2. Retire hybrid configurations
3. Update to ML-DSA certificates
4. Retire all classical algorithms

## Continuous Monitoring

Set up automated compliance checking:

```yaml
# .github/workflows/cnsa2-compliance.yml
name: CNSA 2.0 Compliance Check

on:
  schedule:
    - cron: '0 0 * * 1'  # Weekly on Monday

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Install TLS Analyzer
        run: go install github.com/csnp/qramm-tls-analyzer/cmd/tlsanalyzer@latest

      - name: Check CNSA 2.0 Compliance
        run: |
          tlsanalyzer api.example.com --policy cnsa-2.0-2027 --format json | \
            jq -e '.policyResult.compliant == true' || \
            echo "::warning::CNSA 2.0 compliance check failed"
```

## References

- [NSA CNSA 2.0 advisory](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF)
- [NSA CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)
- [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf), the federal TLS 1.3 date (not part of CNSA 2.0)
- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
