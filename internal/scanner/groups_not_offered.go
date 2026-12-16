package scanner

// GroupNotOffered is a key exchange group this build of the scanner cannot
// offer a server, so no scan can observe whether the server supports it.
type GroupNotOffered struct {
	// Name is the group's name as a scan reports it, for example "MLKEM1024".
	Name string
	// PQCAlgorithm is the group's post-quantum part, for example "ML-KEM-1024",
	// or empty for a classical group.
	PQCAlgorithm string
	// Reason states why the group cannot be offered.
	Reason string
}

// pureMLKEMGroups are the pure ML-KEM groups of the TLS Supported Groups
// registry. Go's crypto/tls defines none of them, so the scanner never offers
// one, on any build.
var pureMLKEMGroups = []GroupNotOffered{
	{Name: "MLKEM512", PQCAlgorithm: "ML-KEM-512"},
	{Name: "MLKEM768", PQCAlgorithm: "ML-KEM-768"},
	{Name: "MLKEM1024", PQCAlgorithm: "ML-KEM-1024"},
}

// KeyExchangeGroupsNotOffered lists the key exchange groups this build cannot
// offer: the pure ML-KEM groups, and every probed group this build's TLS client
// leaves out of its ClientHello (see buildOffersGroup).
//
// A policy that requires one of these groups asks a question no scan from this
// build can answer. Reporting the group as missing would say a server lacks
// something the scanner never asked it for, so the policy evaluator marks such
// a rule not evaluated instead.
func KeyExchangeGroupsNotOffered() []GroupNotOffered {
	groups := make([]GroupNotOffered, 0, len(pureMLKEMGroups)+len(keyExchangeCandidates))
	for _, g := range pureMLKEMGroups {
		g.Reason = "Go's TLS stack defines no pure ML-KEM group, so this scanner never offers " + g.Name
		groups = append(groups, g)
	}
	for _, id := range keyExchangeCandidates {
		if buildOffersGroup(id) {
			continue
		}
		info := tlsGroups[id]
		groups = append(groups, GroupNotOffered{
			Name:         info.name,
			PQCAlgorithm: info.pqcAlgorithm,
			Reason:       "this build of the scanner leaves " + info.name + " out of its ClientHello, so it never offers it",
		})
	}
	return groups
}
