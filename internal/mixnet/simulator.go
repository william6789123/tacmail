package mixnet

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"sync"
)

const (
	PacketSize     = 8192
	MinOnionLayers = 3
	MaxOnionLayers = 5
)

var (
	ErrPayloadTooLarge   = errors.New("mixnet: simulated payload exceeds fixed packet size")
	ErrInvalidLayerCount = errors.New("mixnet: simulated onion must have 3 to 5 layers")
	ErrOnionExhausted    = errors.New("mixnet: no simulated onion layers remain")
	ErrInvalidCapacity   = errors.New("mixnet: replay cache capacity must be positive")
	ErrReplayCacheFull   = errors.New("mixnet: replay cache is full")
)

// FixedPacket is a test-only packet whose wire representation is always
// PacketSize bytes. Bytes are not encrypted; use synthetic test data only.
type FixedPacket struct {
	wire    [PacketSize]byte
	payload []byte
}

func NewFixedPacket(payload []byte) (FixedPacket, error) {
	var packet FixedPacket
	if len(payload) > PacketSize {
		return packet, ErrPayloadTooLarge
	}
	if _, err := rand.Read(packet.wire[:]); err != nil {
		return packet, fmt.Errorf("generate simulated padding: %w", err)
	}
	copy(packet.wire[:], payload)
	packet.payload = append([]byte(nil), payload...)
	return packet, nil
}

func NewDummyPacket() (FixedPacket, error) {
	return NewFixedPacket(nil)
}

func (p FixedPacket) Bytes() [PacketSize]byte {
	return p.wire
}

func (p FixedPacket) Payload() []byte {
	return append([]byte(nil), p.payload...)
}

// OnionSimulation tracks only a layer count; it performs no cryptography.
type OnionSimulation struct {
	packet    FixedPacket
	remaining int
}

func WrapOnionSimulation(packet FixedPacket, layers int) (*OnionSimulation, error) {
	if layers < MinOnionLayers || layers > MaxOnionLayers {
		return nil, ErrInvalidLayerCount
	}
	return &OnionSimulation{packet: packet, remaining: layers}, nil
}

func (o *OnionSimulation) PeelLayer() (FixedPacket, int, error) {
	if o == nil || o.remaining == 0 {
		return FixedPacket{}, 0, ErrOnionExhausted
	}
	o.remaining--
	return o.packet, o.remaining, nil
}

// ReplayGuard is an in-memory, bounded replay detector for simulator packets.
type ReplayGuard struct {
	mu       sync.Mutex
	capacity int
	seen     map[[sha256.Size]byte]struct{}
}

func NewReplayGuard(capacity int) (*ReplayGuard, error) {
	if capacity <= 0 {
		return nil, ErrInvalidCapacity
	}
	return &ReplayGuard{
		capacity: capacity,
		seen:     make(map[[sha256.Size]byte]struct{}, capacity),
	}, nil
}

// SeenOrRecord reports whether packet was already recorded. A full cache
// returns an error rather than evicting entries and weakening replay checks.
func (g *ReplayGuard) SeenOrRecord(packet FixedPacket) (bool, error) {
	if g == nil {
		return false, ErrInvalidCapacity
	}
	fingerprint := sha256.Sum256(packet.wire[:])
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.seen[fingerprint]; exists {
		return true, nil
	}
	if len(g.seen) == g.capacity {
		return false, ErrReplayCacheFull
	}
	g.seen[fingerprint] = struct{}{}
	return false, nil
}

// ShuffleBatchSimulation cryptographically shuffles a local test batch in place.
func ShuffleBatchSimulation(batch []FixedPacket) error {
	for i := len(batch) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return fmt.Errorf("shuffle simulated batch: %w", err)
		}
		jIndex := int(j.Int64())
		batch[i], batch[jIndex] = batch[jIndex], batch[i]
	}
	return nil
}
