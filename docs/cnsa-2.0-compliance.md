# CNSA 2.0 compliance guide

This guide explains the CNSA 2.0 (Commercial National Security Algorithm Suite 2.0) requirements and how QRAMM TLS Analyzer reports against them.

## What is CNSA 2.0?

CNSA 2.0 is the NSA's guidance for transitioning to quantum-resistant cryptographic algorithms. It establishes a timeline for adopting post-quantum cryptography (PQC) to protect National Security Systems (NSS) against the future threat of quantum computers.

## Source

Every algorithm status in this guide and in the scanner's CNSA 2.0 section is
taken from the NSA Cybersecurity Advisory "Announcing the Commercial National
Security Algorithm Suite 2.0" (U/OO/194427-22, PP-22-1338, September 2022,
Ver. 1.0), Table IV ("CNSA 2.0 algorithms") and Table V ("CNSA 1.0
algorithms"). The advisory names CRYSTALS-Kyber and CRYSTALS-Dilithium at
Level V parameters; NIST has since standardized them as ML-KEM-1024 (FIPS 203)
and ML-DSA-87 (FIPS 204).

## Post-quantum ready is not CNSA 2.0 compliant

The scanner reports two separate verdicts:

- **Post-quantum ready** is the quantum grade (Q+, Q, Q-, QV). A hybrid group
  such as `X25519MLKEM768` protects the key exchange against a future quantum
  computer and earns Q.
- **CNSA 2.0 compliant** means every algorithm is one CNSA 2.0 lists. A hybrid
  group is not: its classical half (X25519, P-256 or P-384) is not a CNSA 2.0
  algorithm, and ML-KEM-768 is not the approved parameter set. So
  `X25519MLKEM768` earns Q and is reported `not-approved` in the CNSA 2.0
  section.

## Algorithm status

The CNSA 2.0 section reports each algorithm with one of these statuses, which
are the exact strings in the JSON output:

| Status | Meaning |
|--------|---------|
| `approved` | Listed in Table IV of the advisory |
| `transitional` | A CNSA 1.0 algorithm (Table V), acceptable until CNSA 2.0 is required exclusively. For web browsers, servers and cloud services the advisory sets that at 2033 |
| `not-approved` | Neither CNSA 2.0 nor CNSA 1.0. This includes post-quantum algorithms CNSA 2.0 does not list |
| `deprecated` | Broken or weak (RC4, 3DES, MD5 or SHA-1 signatures, keys under 128 bits, RSA under 3072 bits) |
| `prohibited` | Classical key exchange only, with no post-quantum group at all |

### Key establishment

| Algorithm | CNSA 2.0 status | Notes |
|-----------|-----------------|-------|
| ML-KEM-1024 (`MLKEM1024`) | **Approved** | The only approved key establishment algorithm |
| ML-KEM-768, ML-KEM-512 | Not approved | Table IV requires Level V parameters |
| X25519MLKEM768 | Not approved | Post-quantum ready (Q), not CNSA 2.0 compliant |
| SecP256r1MLKEM768 | Not approved | ML-KEM-768 and P-256 are both outside CNSA 2.0 |
| SecP384r1MLKEM1024 | Not approved | P-384 ECDH is CNSA 1.0, not CNSA 2.0. The advisory says hybrid solutions "may be allowed or required due to protocol standards, product availability, or interoperability requirements", but does not approve a hybrid group, so the scanner does not report one as approved |
| ECDH P-384 (`secp384r1`) | Transitional | CNSA 1.0 |
| X25519, P-256, P-521 | Not approved | Not in CNSA 1.0 or CNSA 2.0 |

### Signatures

| Algorithm | CNSA 2.0 status | Notes |
|-----------|-----------------|-------|
| ML-DSA-87 | **Approved** | The only approved general-use signature |
| ML-DSA-44, ML-DSA-65 | Not approved | Table IV requires Level V parameters |
| SLH-DSA (any parameter set) | Not approved | Not listed in the advisory |
| LMS, XMSS | Approved for software and firmware signing only | Not approved for a TLS certificate |
| ECDSA P-384, RSA 3072 bits or more, with SHA-384 or SHA-512 | Transitional | CNSA 1.0 |
| ECDSA P-256, Ed25519, SHA-256 signatures | Not approved | Not in CNSA 1.0 or CNSA 2.0 |
| SHA-1 or MD5 signatures, RSA under 3072 bits | Deprecated | |

### Symmetric encryption

| Algorithm | CNSA 2.0 status | Notes |
|-----------|-----------------|-------|
| AES-256 (GCM or CBC) | **Approved** | "Use 256-bit keys for all classification levels" |
| AES-128 | Not approved | |
| ChaCha20-Poly1305 | Not approved | A 256-bit key, but not AES |
| 3DES, RC4 | Deprecated | |

### Hash functions

| Algorithm | CNSA 2.0 status |
|-----------|-----------------|
| SHA-384 | **Approved** |
| SHA-512 | **Approved** |
| SHA-256, SHA3-384, SHA3-512 | Not approved |
| SHA-1 | Deprecated |

## Timeline

The scanner tracks five milestones. Their dates are the scanner's model of the
transition and are not all stated in the advisory. The advisory's own dates for
web browsers, servers and cloud services are: support and prefer CNSA 2.0 by
2025, and use CNSA 2.0 exclusively by 2033. Its overall end date for the
transition is 2035.

| Milestone | Deadline | What the scanner checks |
|-----------|----------|-------------------------|
| **Preparation Phase** | December 2025 | Nothing; reported as in progress |
| **New NSS Systems** | January 2027 | ML-KEM-1024 key exchange and an AES-256 cipher suite. A hybrid ML-KEM-768 group leaves the milestone partial |
| **TLS 1.3 Required** | January 2030 | TLS 1.3 supported and TLS 1.0 to 1.2 disabled |
| **Legacy System Update** | January 2033 | A post-quantum certificate |
| **Full PQC Transition** | January 2035 | A post-quantum certificate |

The scanner cannot offer a pure ML-KEM group, because Go's TLS stack defines
none, so it never observes ML-KEM-1024 key exchange and the New NSS Systems
milestone is never reported as met. Confirm pure ML-KEM-1024 support with a
client that offers it, for example
`openssl s_client -groups MLKEM1024 -connect example.com:443` with OpenSSL 3.5
or later.

## Using TLS Analyzer for CNSA 2.0

The three built-in CNSA 2.0 policies require ML-KEM-1024 key exchange
(`cipher.requiredKeyExchange: [MLKEM1024]` and
`quantum.requiredKeyExchangeAlgorithms: [ML-KEM-1024]`) and ban ChaCha20
(`cipher.bannedAlgorithms: [CHACHA20]`); `minKeySize: 256` removes AES-128.
The scanner cannot offer pure ML-KEM-1024, so it cannot measure either key
exchange rule. Both are listed as not evaluated, with the reason, rather than
failed, so the best verdict under these policies is "compliance not
established" (exit 2), and a host that breaks a measurable rule is reported
non-compliant. Before 0.5.0 they accepted `X25519MLKEM768`, ML-KEM-768 and
ChaCha20-Poly1305, so a run that passed with 0.4.1 now exits 2 at best.

### Evaluate against 2027 requirements

```bash
tlsanalyzer example.com --policy cnsa-2.0-2027
```

This checks:
- ML-KEM-1024 key exchange is available
- Every cipher suite has a key of 256 bits or more, forward secrecy, and no ChaCha20
- TLS 1.3 is supported
- The certificate key is RSA 3072 bits or more, or ECC 384 bits or more
- A hybrid or post-quantum key exchange is available and the quantum readiness score is at least 50

### Evaluate against 2030 requirements

```bash
tlsanalyzer example.com --policy cnsa-2.0-2030
```

This checks the 2027 rules, with TLS 1.3 only (TLS 1.0 to 1.2 banned) and a
quantum readiness score of at least 70.

### Evaluate against 2035 requirements

```bash
tlsanalyzer example.com --policy cnsa-2.0-2035
```

This checks the cipher and key exchange rules above, an ML-DSA-87 certificate
signature, a certificate key of RSA 4096 bits or ECC 384 bits or more, and a
quantum readiness score of at least 90. A post-quantum certificate is
requested as a warning, since no publicly trusted CA issues one yet.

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
- `in-progress` - the deadline is ahead and the requirements are partly met
- `not-applicable` - the deadline is not yet relevant to this system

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
2. Test hybrid PQC key exchange in staging (post-quantum ready, not CNSA 2.0 compliant)
3. Update certificate infrastructure for larger keys
4. Train staff on PQC concepts

### Phase 3: Implementation (2027-2030)

1. Enable ML-KEM-1024 key exchange and AES-256 cipher suites on new systems
2. Migrate existing systems to TLS 1.3
3. Update cipher suite ordering
4. Monitor compliance continuously

### Phase 4: Completion (2030-2035)

1. Transition to pure PQC where supported
2. Retire hybrid configurations
3. Update to ML-DSA-87 certificates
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

- [NSA Cybersecurity Advisory "Announcing the Commercial National Security Algorithm Suite 2.0", September 2022](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)
- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
