package mixnet

import (
	"crypto/ecdh"
	"time"

	"github.com/william6789123/tacmail/internal/relay"
)

type Hop = relay.Hop
type PeelResult = relay.PeelResult
type OnionReplayGuard = relay.ReplayGuard

func NewOnionReplayGuard(maxEntries int, ttl time.Duration) (*OnionReplayGuard, error) {
	return relay.NewReplayGuard(maxEntries, ttl)
}

func WrapOnion(hops []Hop, deadDrop string, payload []byte) ([]byte, error) {
	return relay.WrapLayers(hops, deadDrop, payload)
}

func PeelLayer(packet []byte, privateKey *ecdh.PrivateKey, replayGuard *OnionReplayGuard) (PeelResult, error) {
	return relay.PeelLayer(packet, privateKey, replayGuard)
}
