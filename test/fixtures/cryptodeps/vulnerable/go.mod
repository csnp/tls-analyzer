// A test fixture, never built. The cryptodeps workflow scans this file and
// requires the scan to fail: the cryptodeps database lists golang.org/x/crypto
// as quantum-vulnerable for its Ed25519 signatures and X25519 key exchange.
module example.com/cryptodeps-control

go 1.26.0

require golang.org/x/crypto v0.58.0
