package reporter

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/csnp/qramm-tls-analyzer/pkg/types"
	"github.com/google/uuid"
)

// CBOMReporter outputs results in CycloneDX CBOM format.
type CBOMReporter struct{}

// Report writes the scan result as a CycloneDX CBOM.
func (r *CBOMReporter) Report(w io.Writer, result *types.ScanResult) error {
	return WriteJSON(w, r.generateCBOM(result), "  ")
}

// Format returns the format name.
func (r *CBOMReporter) Format() string {
	return "cbom"
}

// ReportBatch writes the results of several targets as one CycloneDX BOM.
//
// CycloneDX allows one BOM per document, and batch mode wrote one complete BOM
// per target back to back, which no JSON parser accepts as one document. The
// components of every target are merged here. Each target is a service whose
// bom-ref is "service-" and the target, every component's bom-ref already
// carries its target, and a dependency entry ties each reached service to its
// components. The facts a single-target BOM keeps in metadata.properties,
// whether the target was reached and its policy verdict, are on that target's
// service instead.
func (r *CBOMReporter) ReportBatch(w io.Writer, results []*types.ScanResult) error {
	version := ""
	if len(results) > 0 && results[0] != nil {
		version = results[0].ScannerVersion
	}
	cbom := cbomShell(version, &types.CBOMComponent{
		Type: "application",
		Name: fmt.Sprintf("tlsanalyzer batch scan of %d targets", len(results)),
	})

	reached, unreached := 0, 0
	for _, result := range results {
		if result == nil {
			continue
		}
		service := types.CryptoService{
			BOMRef:      "service-" + result.Target,
			Name:        result.Target,
			Description: "TLS-enabled service",
		}
		if targetWasNeverReached(result) {
			unreached++
			service.Description = "Target not scanned; nothing was measured"
			service.Properties = []types.CBOMProperty{
				{Name: "qramm:targetReached", Value: "false"},
				{Name: "qramm:scanError", Value: result.Error},
			}
			cbom.Services = append(cbom.Services, service)
			continue
		}
		reached++
		service.Endpoints = []string{serviceEndpoint(result)}
		service.Properties = []types.CBOMProperty{
			{Name: "qramm:targetReached", Value: "true"},
			{Name: "qramm:scanTimestamp", Value: result.Timestamp.Format(time.RFC3339)},
		}
		service.Properties = append(service.Properties, unverifiedCheckProperties(result)...)
		if pr := result.PolicyResult; pr != nil {
			service.Properties = append(service.Properties, policyProperties(pr)...)
		}
		cbom.Services = append(cbom.Services, service)

		components := r.targetComponents(result)
		refs := make([]string, 0, len(components))
		seen := make(map[string]bool, len(components))
		for _, c := range components {
			if !seen[c.BOMRef] {
				seen[c.BOMRef] = true
				refs = append(refs, c.BOMRef)
			}
		}
		cbom.Components = append(cbom.Components, components...)
		cbom.Dependencies = append(cbom.Dependencies, types.CBOMDependency{
			Ref: service.BOMRef, DependsOn: refs,
		})
	}

	cbom.Metadata.Properties = []types.CBOMProperty{
		{Name: "qramm:targets", Value: strconv.Itoa(len(results))},
		{Name: "qramm:targetsReached", Value: strconv.Itoa(reached)},
		{Name: "qramm:targetsNotReached", Value: strconv.Itoa(unreached)},
		{Name: "qramm:inventoryComplete", Value: strconv.FormatBool(unreached == 0)},
	}
	return WriteJSON(w, cbom, "  ")
}

// cbomShell returns a BOM with its header and metadata and no inventory.
func cbomShell(scannerVersion string, subject *types.CBOMComponent) types.CryptoBOM {
	return types.CryptoBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + uuid.New().String(),
		Version:      1,
		Metadata: types.CBOMMetadata{
			Timestamp: time.Now(),
			Tools: []types.CBOMTool{
				{
					Vendor:  "CSNP",
					Name:    "qramm-tls-analyzer",
					Version: scannerVersion,
				},
			},
			Component: subject,
		},
		Components:   make([]types.CryptoComponent, 0),
		Dependencies: make([]types.CBOMDependency, 0),
	}
}

// serviceEndpoint is the target's URL. net.JoinHostPort puts an IPv6 address
// in brackets, and url.URL writes the % before a zone as %25. Written from host
// and port with "https://%s:%d", ::1 came out as https://::1:8443, where the
// port reads as part of the address.
func serviceEndpoint(result *types.ScanResult) string {
	endpoint := url.URL{Scheme: "https", Host: net.JoinHostPort(result.Host, strconv.Itoa(result.Port))}
	return endpoint.String()
}

// targetComponents lists the cryptographic assets measured on one target.
func (r *CBOMReporter) targetComponents(result *types.ScanResult) []types.CryptoComponent {
	var components []types.CryptoComponent
	for _, p := range result.Protocols {
		if p.Supported {
			components = append(components, r.protocolComponent(p, result.Target))
		}
	}
	for _, cs := range result.CipherSuites {
		components = append(components, r.cipherComponent(cs, result.Target))
	}
	for _, ke := range result.KeyExchanges {
		components = append(components, r.keyExchangeComponent(ke, result.Target))
	}
	if result.Certificate != nil {
		components = append(components,
			r.certificateComponent(result.Certificate, result.Target),
			r.publicKeyComponent(result.Certificate, result.Target))
	}
	return components
}

func (r *CBOMReporter) generateCBOM(result *types.ScanResult) types.CryptoBOM {
	cbom := cbomShell(result.ScannerVersion, &types.CBOMComponent{
		Type:    "application",
		Name:    result.Target,
		Version: result.Timestamp.Format(time.RFC3339),
	})

	// A target that produced no measurements gets no inventory.
	//
	// This used to emit the full document shape with an empty component list, so
	// a host nothing had ever connected to was indistinguishable from one that
	// uses no cryptography, and the service entry asserted an endpoint at
	// "https://:0" because the host and port were never filled in. A CBOM is
	// consumed as an inventory, so an empty one is a claim, not an absence.
	if targetWasNeverReached(result) {
		cbom.Metadata.Properties = []types.CBOMProperty{
			{Name: "qramm:targetReached", Value: "false"},
			{Name: "qramm:scanError", Value: result.Error},
			{Name: "qramm:inventoryComplete", Value: "false"},
		}
		return cbom
	}

	cbom.Services = []types.CryptoService{
		{
			BOMRef:      "service-" + result.Target,
			Name:        result.Target,
			Endpoints:   []string{serviceEndpoint(result)},
			Description: "TLS-enabled service",
		},
	}
	cbom.Components = append(cbom.Components, r.targetComponents(result)...)

	// The policy verdict, beside the inventory it was reached from. A scan run
	// with --policy exits 2 on a violation, and the CBOM it wrote said nothing
	// about any policy, so the file kept as the record of that run could not
	// show why it failed.
	cbom.Metadata.Properties = append(cbom.Metadata.Properties, unverifiedCheckProperties(result)...)
	if pr := result.PolicyResult; pr != nil {
		cbom.Metadata.Properties = append(cbom.Metadata.Properties, policyProperties(pr)...)
	}

	return cbom
}

// unverifiedCheckProperties records the certificate checks that did not run.
// The certificate component describes the certificate as received, so without
// this a CBOM of a pinned scan on macOS or Windows read the same whether or not
// the chain had been verified.
func unverifiedCheckProperties(result *types.ScanResult) []types.CBOMProperty {
	checks := unverifiedChecks(result)
	if len(checks) == 0 {
		return nil
	}
	names := make([]string, 0, len(checks))
	texts := make([]string, 0, len(checks))
	for _, c := range checks {
		names = append(names, c.Check)
		texts = append(texts, c.Text())
	}
	return []types.CBOMProperty{
		{Name: "qramm:unverifiedChecks", Value: strings.Join(names, ", ")},
		{Name: "qramm:unverifiedChecksDetail", Value: strings.Join(texts, " ")},
	}
}

// policyProperties records a policy verdict as CycloneDX metadata properties.
//
// The status is carried in words as well as in the two flags, because an
// evaluation that skipped rules has compliant true and complete false, and only
// the pair together says that compliance was not established.
func policyProperties(pr *types.PolicyResult) []types.CBOMProperty {
	violations := make([]string, 0, len(pr.Violations))
	for _, v := range pr.Violations {
		violations = append(violations, fmt.Sprintf("%s: %s (expected %s, actual %s)",
			v.Rule, v.Description, v.Expected, v.Actual))
	}
	described := strings.Join(violations, "; ")
	if described == "" {
		described = "none"
	}

	props := []types.CBOMProperty{
		{Name: "qramm:policyName", Value: pr.PolicyName},
		{Name: "qramm:policyStatus", Value: policyStatusWord(pr)},
		{Name: "qramm:policyCompliant", Value: strconv.FormatBool(pr.Compliant)},
		{Name: "qramm:policyComplete", Value: strconv.FormatBool(pr.Complete)},
		{Name: "qramm:policyScore", Value: strconv.Itoa(pr.Score)},
		{Name: "qramm:policyViolations", Value: described},
	}
	if skipped := describeSkippedRules(pr); skipped != "" {
		props = append(props, types.CBOMProperty{Name: "qramm:policySkippedRules", Value: skipped})
	}
	return props
}

func (r *CBOMReporter) protocolComponent(p types.Protocol, target string) types.CryptoComponent {
	ref := fmt.Sprintf("protocol-%s-%s", target, p.Version)

	return types.CryptoComponent{
		Type:        "cryptographic-asset",
		BOMRef:      ref,
		Name:        p.Version,
		Description: fmt.Sprintf("TLS protocol version %s", p.Version),
		CryptoProperties: types.CryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &types.ProtocolProps{
				Type:    "tls",
				Version: p.Version,
			},
		},
		Evidence: &types.CryptoEvidence{
			Occurrences: []types.CryptoOccurrence{
				{
					Location:          "TLS handshake",
					AdditionalContext: fmt.Sprintf("Protocol %s supported on %s", p.Version, target),
				},
			},
		},
	}
}

func (r *CBOMReporter) cipherComponent(cs types.CipherSuite, target string) types.CryptoComponent {
	ref := fmt.Sprintf("cipher-%s-%s", target, cs.Name)

	quantumLevel := 0
	if cs.QuantumSafe {
		quantumLevel = 1 // NIST Level 1 minimum for PQC
	}

	return types.CryptoComponent{
		Type:        "cryptographic-asset",
		BOMRef:      ref,
		Name:        cs.Name,
		Description: fmt.Sprintf("TLS cipher suite with %d-bit encryption", cs.Bits),
		CryptoProperties: types.CryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &types.AlgorithmProps{
				Primitive:              cipherPrimitive(cs),
				Mode:                   cipherMode(cs),
				ClassicalSecurityLevel: cipherStrength(cs),
				QuantumSecurityLevel:   quantumLevel,
				CryptoFunctions:        []string{"encrypt", "decrypt"},
			},
		},
		Evidence: &types.CryptoEvidence{
			Occurrences: []types.CryptoOccurrence{
				{
					Location:          "TLS cipher negotiation",
					AdditionalContext: fmt.Sprintf("Cipher ID: 0x%04X", cs.ID),
				},
			},
		},
	}
}

func (r *CBOMReporter) keyExchangeComponent(ke types.KeyExchange, target string) types.CryptoComponent {
	ref := fmt.Sprintf("kex-%s-%s", target, ke.Name)

	// CycloneDX 1.6 constrains primitive to a fixed enum. "kex" is not a member
	// of it, so emitting that value made the whole document fail schema
	// validation. A classical Diffie-Hellman style exchange is "key-agree";
	// ML-KEM is a key encapsulation mechanism, and a hybrid group is a
	// "combiner" of the two.
	primitive := "key-agree"
	switch ke.Type {
	case "pqc":
		primitive = "kem"
	case "hybrid":
		primitive = "combiner"
	}

	// The category is read from the ML-KEM parameter set, which for a hybrid
	// group is its post-quantum part. It was 3 for every such group, so
	// SecP384r1MLKEM1024, which uses ML-KEM-1024, was reported a category low.
	quantumLevel := 0
	if ke.Type == "pqc" || ke.Type == "hybrid" {
		quantumLevel = nistQuantumCategory(ke.PQCAlgorithm)
	}

	comp := types.CryptoComponent{
		Type:        "cryptographic-asset",
		BOMRef:      ref,
		Name:        ke.Name,
		Description: r.keyExchangeDescription(ke),
		CryptoProperties: types.CryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &types.AlgorithmProps{
				Primitive:            primitive,
				QuantumSecurityLevel: quantumLevel,
				CryptoFunctions:      []string{"keygen", "encapsulate", "decapsulate"},
			},
		},
		Evidence: &types.CryptoEvidence{
			Occurrences: []types.CryptoOccurrence{
				{
					Location:          "TLS key exchange",
					AdditionalContext: fmt.Sprintf("Key exchange type: %s", ke.Type),
				},
			},
		},
	}

	if ke.PQCAlgorithm != "" {
		comp.CryptoProperties.AlgorithmProperties.ParameterSetID = ke.PQCAlgorithm
	}

	return comp
}

// publicKeyComponent emits the certificate's public key as its own
// related-crypto-material asset, so the certificate component can reference
// real key material instead of carrying a dangling reference.
func (r *CBOMReporter) publicKeyComponent(cert *types.Certificate, target string) types.CryptoComponent {
	return types.CryptoComponent{
		Type:        "cryptographic-asset",
		BOMRef:      publicKeyRef(target),
		Name:        fmt.Sprintf("%s public key", cert.PublicKeyAlgorithm),
		Description: fmt.Sprintf("Subject public key of the certificate presented by %s", target),
		CryptoProperties: types.CryptoProperties{
			AssetType: "related-crypto-material",
			RelatedCryptoMaterialProperties: &types.RelatedCryptoMaterialProps{
				Type: "public-key",
				Size: cert.PublicKeyBits,
			},
		},
	}
}

func publicKeyRef(target string) string { return fmt.Sprintf("cert-key-%s", target) }

func (r *CBOMReporter) certificateComponent(cert *types.Certificate, target string) types.CryptoComponent {
	ref := fmt.Sprintf("cert-%s", target)

	// Only a certificate the scanner judged quantum-safe carries a category, and
	// it is read from the parameter set of the subject key, the same key the
	// classical level describes. It was 2 for every such certificate, under an
	// assumption of ML-DSA-65, which is in category 3.
	quantumLevel := 0
	if cert.QuantumSafe {
		quantumLevel = nistQuantumCategory(cert.PublicKeyAlgorithm)
	}

	return types.CryptoComponent{
		Type:        "cryptographic-asset",
		BOMRef:      ref,
		Name:        cert.Subject,
		Description: fmt.Sprintf("X.509 certificate with %s signature", cert.SignatureAlgorithm),
		CryptoProperties: types.CryptoProperties{
			AssetType: "certificate",
			CertificateProperties: &types.CertificateProps{
				SubjectName:         cert.Subject,
				IssuerName:          cert.Issuer,
				NotValidBefore:      cert.NotBefore,
				NotValidAfter:       cert.NotAfter,
				CertificateFormat:   "X.509",
				SubjectPublicKeyRef: publicKeyRef(target),
			},
			AlgorithmProperties: &types.AlgorithmProps{
				Primitive:              "signature",
				ClassicalSecurityLevel: certificateKeyStrength(cert),
				QuantumSecurityLevel:   quantumLevel,
				CryptoFunctions:        []string{"sign", "verify"},
			},
		},
		Evidence: &types.CryptoEvidence{
			Occurrences: []types.CryptoOccurrence{
				{
					Location:          "TLS certificate",
					AdditionalContext: certificateValidityContext(cert),
				},
			},
		},
	}
}

// cipherPrimitive classifies a cipher suite for CycloneDX.
//
// `primitive` is a closed enum and "cipher" is not a member of it, so every
// document containing a suite with a separate MAC failed schema validation
// outright. That is the same defect 0.3.0 fixed for key exchange, where "kex"
// was emitted, and left in place here.
//
// A suite with no separate MAC is an AEAD construction. A suite that carries one
// is a cipher composed with a MAC, and is classified by the cipher.
func cipherPrimitive(cs types.CipherSuite) string {
	if cs.MAC == "" {
		return "ae"
	}

	switch {
	case strings.Contains(cs.Encryption, "ChaCha20"), strings.Contains(cs.Encryption, "RC4"):
		return "stream-cipher"
	case strings.Contains(cs.Encryption, "AES"), strings.Contains(cs.Encryption, "DES"):
		return "block-cipher"
	default:
		// Better an honest "other" than a value outside the enum, which would
		// invalidate the entire document rather than one field.
		return "other"
	}
}

// cipherMode returns the block cipher mode of operation.
//
// `mode` is a closed enum of block modes, so the previous "stream" for
// ChaCha20-Poly1305 was not a member. A stream cipher has no block mode, and the
// field is omitempty, so it is left out rather than filled with a value outside
// the enum.
//
// The mode is taken from the suite name, which carries it, rather than from the
// Encryption summary. The summary is "AES" for every CBC suite, so reading it
// reported no mode at all for the suites that have the most interesting one.
func cipherMode(cs types.CipherSuite) string {
	name := strings.ToUpper(cs.Name)

	switch {
	case strings.Contains(name, "_GCM"):
		return "gcm"
	case strings.Contains(name, "_CCM"):
		return "ccm"
	case strings.Contains(name, "_CBC"):
		return "cbc"
	case strings.Contains(strings.ToUpper(cs.Encryption), "GCM"):
		return "gcm"
	default:
		return ""
	}
}

func (r *CBOMReporter) keyExchangeDescription(ke types.KeyExchange) string {
	switch ke.Type {
	case "hybrid":
		return fmt.Sprintf("Hybrid key exchange combining %s with %s", ke.HybridClassical, ke.PQCAlgorithm)
	case "pqc":
		return fmt.Sprintf("Post-quantum key encapsulation: %s", ke.PQCAlgorithm)
	default:
		return fmt.Sprintf("Classical key exchange: %s", ke.Name)
	}
}

// certificateValidityContext describes the certificate's validity window for a
// CBOM consumer.
//
// It said "Expires in N days" whatever the window was, so a certificate dated to
// start next year read as a healthy long-lived one: the only human-readable
// string in the component described it by a date it never reaches in a usable
// state. The structured notValidBefore is present either way, but the prose has
// to agree with it.
//
// A certificate can set both flags if its notAfter precedes its notBefore, and
// that window is never open at all, so it is named rather than described by
// whichever branch happens to be tested first. Expiry is tested before the start
// of the window, matching the text report and the grade, so one scan cannot
// describe one certificate two ways.
func certificateValidityContext(cert *types.Certificate) string {
	switch {
	case cert.Expired && cert.NotYetValid:
		return fmt.Sprintf("Never valid; the validity period ends %s, before it starts %s",
			cert.NotAfter.Format("2006-01-02"), cert.NotBefore.Format("2006-01-02"))
	case cert.Expired:
		return fmt.Sprintf("Expired on %s", cert.NotAfter.Format("2006-01-02"))
	case cert.NotYetValid:
		return fmt.Sprintf("Not yet valid; validity period starts %s",
			cert.NotBefore.Format("2006-01-02"))
	default:
		return fmt.Sprintf("Expires in %d days", cert.DaysUntilExpiry)
	}
}
