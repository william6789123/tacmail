// Package mixnet provides experimental fixed-size onion packet primitives,
// batch/cover scheduling, and an offline-only mixnet simulator.
//
// The onion primitives authenticate each X25519-derived AES-GCM layer. They do
// not provide a complete node runtime, SMTP receiver, or a
// global-passive-adversary anonymity guarantee. Batch and cover scheduling
// require a caller to dispatch packets. The simulator does not encrypt or
// authenticate layers; use synthetic test data only.
package mixnet
