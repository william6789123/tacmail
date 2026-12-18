// Package mixnet provides an offline-only simulator for fixed-size packets,
// replay checks, batch shuffling, and onion-layer state transitions.
//
// The simulator does not encrypt or authenticate layers and does not provide
// sender anonymity. Do not pass sensitive plaintext to it.
package mixnet
