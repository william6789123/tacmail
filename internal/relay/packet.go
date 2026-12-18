package relay

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	PacketSize         = 8192
	MinHops            = 3
	MaxHops            = 5
	layerVersion       = 1
	layerMagic         = "RLYv1"
	layerHeaderSize    = len(layerMagic) + 32 + 12 + 2
	maxLayerPlaintext  = PacketSize - layerHeaderSize - 16
	maxRouteBytes      = 1024
	deadDropHeaderSize = 4
)

var (
	ErrInvalidPacket   = errors.New("relay: invalid packet")
	ErrInvalidRoute    = errors.New("relay: invalid route")
	ErrReplay          = errors.New("relay: replayed ephemeral key")
	ErrReplayCacheFull = errors.New("relay: replay cache is full")
	ErrTamperedPacket  = errors.New("relay: packet authentication failed")
	ErrInvalidHopCount = errors.New("relay: route must contain 3 to 5 hops")
)

type Hop struct {
	Address   string
	PublicKey []byte
}

type PeelResult struct {
	NextHop  string
	Packet   []byte
	DeadDrop string
	Payload  []byte
}

type ReplayGuard struct {
	mu      sync.Mutex
	entries map[[32]byte]time.Time
	max     int
	ttl     time.Duration
}

func NewReplayGuard(maxEntries int, ttl time.Duration) (*ReplayGuard, error) {
	if maxEntries <= 0 || ttl <= 0 {
		return nil, errors.New("relay: replay guard limits must be positive")
	}
	return &ReplayGuard{
		entries: make(map[[32]byte]time.Time),
		max:     maxEntries,
		ttl:     ttl,
	}, nil
}

func WrapLayers(hops []Hop, deadDrop string, payload []byte) ([]byte, error) {
	if len(hops) < MinHops || len(hops) > MaxHops {
		return nil, ErrInvalidHopCount
	}
	if len(payload) == 0 || len(payload) > PacketSize-deadDropHeaderSize || !validEndpoint(deadDrop, true) {
		return nil, ErrInvalidRoute
	}
	for _, hop := range hops {
		if !validEndpoint(hop.Address, false) {
			return nil, ErrInvalidRoute
		}
		if _, err := ecdh.X25519().NewPublicKey(hop.PublicKey); err != nil {
			return nil, fmt.Errorf("%w: invalid relay public key", ErrInvalidRoute)
		}
	}

	var inner []byte
	for index := len(hops) - 1; index >= 0; index-- {
		action := byte(1)
		destination := deadDrop
		content := payload
		if index < len(hops)-1 {
			action = 0
			destination = hops[index+1].Address
			content = inner
		}
		plaintext, err := encodeLayerPayload(action, destination, content)
		if err != nil {
			return nil, err
		}
		sealed, err := sealLayer(hops[index].PublicKey, plaintext, index == 0)
		clearBytes(plaintext)
		if err != nil {
			return nil, err
		}
		inner = sealed
	}
	if len(inner) != PacketSize {
		return nil, fmt.Errorf("%w: outer packet size %d, want %d", ErrInvalidPacket, len(inner), PacketSize)
	}
	return inner, nil
}

func PeelLayer(packet []byte, privateKey *ecdh.PrivateKey, replayGuard *ReplayGuard) (PeelResult, error) {
	if len(packet) != PacketSize || privateKey == nil || replayGuard == nil {
		return PeelResult{}, ErrInvalidPacket
	}
	header, ciphertext, err := parseLayer(packet)
	if err != nil {
		return PeelResult{}, err
	}
	ephemeral, err := ecdh.X25519().NewPublicKey(header[5 : 5+32])
	if err != nil {
		return PeelResult{}, ErrInvalidPacket
	}
	tag := sha256.Sum256(header[5 : 5+32])
	if replayGuard.seen(tag) {
		return PeelResult{}, ErrReplay
	}
	shared, err := privateKey.ECDH(ephemeral)
	if err != nil {
		return PeelResult{}, ErrTamperedPacket
	}
	defer clearBytes(shared)
	aead, err := layerAEAD(shared, header[5:5+32])
	if err != nil {
		return PeelResult{}, fmt.Errorf("derive relay layer key: %w", err)
	}
	plaintext, err := aead.Open(nil, header[5+32:5+32+12], ciphertext, header[:layerHeaderSize])
	if err != nil {
		return PeelResult{}, ErrTamperedPacket
	}
	defer clearBytes(plaintext)
	result, err := decodeLayerPayload(plaintext)
	if err != nil {
		return PeelResult{}, err
	}
	if err := replayGuard.add(tag, time.Now()); err != nil {
		return PeelResult{}, err
	}
	return result, nil
}

func sealLayer(recipientPublic []byte, plaintext []byte, pad bool) ([]byte, error) {
	recipient, err := ecdh.X25519().NewPublicKey(recipientPublic)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid relay public key", ErrInvalidRoute)
	}
	if pad {
		if len(plaintext) > maxLayerPlaintext {
			return nil, ErrInvalidPacket
		}
		padded := make([]byte, maxLayerPlaintext)
		if _, err := rand.Read(padded); err != nil {
			return nil, fmt.Errorf("pad relay packet: %w", err)
		}
		copy(padded, plaintext)
		plaintext = padded
		defer clearBytes(padded)
	} else if len(plaintext) > maxLayerPlaintext {
		return nil, ErrInvalidPacket
	}

	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate relay ephemeral key: %w", err)
	}
	shared, err := ephemeral.ECDH(recipient)
	if err != nil {
		return nil, fmt.Errorf("derive relay shared secret: %w", err)
	}
	defer clearBytes(shared)
	aead, err := layerAEAD(shared, ephemeral.PublicKey().Bytes())
	if err != nil {
		return nil, fmt.Errorf("derive relay layer key: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate relay nonce: %w", err)
	}

	header := make([]byte, layerHeaderSize)
	copy(header, layerMagic)
	copy(header[len(layerMagic):], ephemeral.PublicKey().Bytes())
	copy(header[len(layerMagic)+32:], nonce)
	ciphertextSize := len(plaintext) + aead.Overhead()
	if ciphertextSize > PacketSize-layerHeaderSize {
		return nil, ErrInvalidPacket
	}
	binary.BigEndian.PutUint16(header[layerHeaderSize-2:], uint16(ciphertextSize)) // #nosec G115 -- size is bounded by the fixed packet limit.
	ciphertext := aead.Seal(nil, nonce, plaintext, header)
	frame := append(header, ciphertext...)
	if pad && len(frame) != PacketSize {
		return nil, ErrInvalidPacket
	}
	return frame, nil
}

func layerAEAD(sharedSecret, ephemeralPublic []byte) (cipher.AEAD, error) {
	reader := hkdf.New(sha256.New, sharedSecret, ephemeralPublic, []byte("tacmail/private-relay/layer/v1"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, err
	}
	defer clearBytes(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encodeLayerPayload(action byte, destination string, content []byte) ([]byte, error) {
	if destination == "" || len(destination) > maxRouteBytes || content == nil || len(content) > PacketSize {
		return nil, ErrInvalidRoute
	}
	encoded := make([]byte, 1+1+2+4+len(destination)+len(content))
	encoded[0] = layerVersion
	encoded[1] = action
	binary.BigEndian.PutUint16(encoded[2:4], uint16(len(destination))) // #nosec G115 -- destination is bounded to maxRouteBytes above.
	binary.BigEndian.PutUint32(encoded[4:8], uint32(len(content)))     // #nosec G115 -- content is bounded to PacketSize above.
	copy(encoded[8:8+len(destination)], destination)
	copy(encoded[8+len(destination):], content)
	return encoded, nil
}

func decodeLayerPayload(plaintext []byte) (PeelResult, error) {
	if len(plaintext) < 8 || plaintext[0] != layerVersion {
		return PeelResult{}, ErrInvalidPacket
	}
	action := plaintext[1]
	destinationLength := int(binary.BigEndian.Uint16(plaintext[2:4]))
	contentLength := int(binary.BigEndian.Uint32(plaintext[4:8]))
	if destinationLength == 0 || destinationLength > maxRouteBytes ||
		contentLength < 0 || 8+destinationLength+contentLength > len(plaintext) {
		return PeelResult{}, ErrInvalidPacket
	}
	destination := string(plaintext[8 : 8+destinationLength])
	content := plaintext[8+destinationLength : 8+destinationLength+contentLength]
	switch action {
	case 0:
		if !validEndpoint(destination, false) || !validCompactLayer(content) {
			return PeelResult{}, ErrInvalidPacket
		}
		packet := make([]byte, PacketSize)
		if _, err := rand.Read(packet); err != nil {
			return PeelResult{}, fmt.Errorf("re-pad forwarded relay packet: %w", err)
		}
		copy(packet, content)
		return PeelResult{NextHop: destination, Packet: packet}, nil
	case 1:
		if !validEndpoint(destination, true) || len(content) == 0 {
			return PeelResult{}, ErrInvalidPacket
		}
		padded, err := PadDeadDropPayload(content)
		if err != nil {
			return PeelResult{}, err
		}
		return PeelResult{DeadDrop: destination, Payload: padded}, nil
	default:
		return PeelResult{}, ErrInvalidPacket
	}
}

func PadDeadDropPayload(content []byte) ([]byte, error) {
	if len(content) == 0 || len(content) > PacketSize-deadDropHeaderSize {
		return nil, ErrInvalidPacket
	}
	packet := make([]byte, PacketSize)
	if _, err := rand.Read(packet); err != nil {
		return nil, fmt.Errorf("pad dead drop payload: %w", err)
	}
	binary.BigEndian.PutUint32(packet[:deadDropHeaderSize], uint32(len(content))) // #nosec G115 -- content is bounded to PacketSize above.
	copy(packet[deadDropHeaderSize:], content)
	return packet, nil
}

func UnpadDeadDropPayload(packet []byte) ([]byte, error) {
	if len(packet) != PacketSize {
		return nil, ErrInvalidPacket
	}
	contentLength := uint64(binary.BigEndian.Uint32(packet[:deadDropHeaderSize]))
	if contentLength == 0 || contentLength > PacketSize-deadDropHeaderSize {
		return nil, ErrInvalidPacket
	}
	return append([]byte(nil), packet[deadDropHeaderSize:deadDropHeaderSize+int(contentLength)]...), nil
}

func parseLayer(packet []byte) ([]byte, []byte, error) {
	if len(packet) != PacketSize || !bytes.Equal(packet[:len(layerMagic)], []byte(layerMagic)) {
		return nil, nil, ErrInvalidPacket
	}
	header := packet[:layerHeaderSize]
	ciphertextLength := int(binary.BigEndian.Uint16(header[layerHeaderSize-2:]))
	if ciphertextLength < 16 || ciphertextLength > PacketSize-layerHeaderSize {
		return nil, nil, ErrInvalidPacket
	}
	return header, packet[layerHeaderSize : layerHeaderSize+ciphertextLength], nil
}

func validCompactLayer(packet []byte) bool {
	if len(packet) < layerHeaderSize || len(packet) > PacketSize ||
		!bytes.Equal(packet[:len(layerMagic)], []byte(layerMagic)) {
		return false
	}
	ciphertextLength := int(binary.BigEndian.Uint16(packet[layerHeaderSize-2:]))
	return ciphertextLength >= 16 && layerHeaderSize+ciphertextLength == len(packet)
}

func validEndpoint(value string, mailbox bool) bool {
	if strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n") {
		return false
	}
	if mailbox {
		parsed, err := url.Parse(value)
		return err == nil && (parsed.Scheme == "https" || parsed.Scheme == "smtps") &&
			parsed.Host != "" && parsed.User == nil && parsed.Fragment == ""
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" {
		return false
	}
	portNumber, err := strconv.Atoi(port)
	return err == nil && portNumber > 0 && portNumber <= 65535
}

func (g *ReplayGuard) seen(tag [32]byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	expiry, ok := g.entries[tag]
	if ok && time.Now().Before(expiry) {
		return true
	}
	if ok {
		delete(g.entries, tag)
	}
	return false
}

func (g *ReplayGuard) add(tag [32]byte, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key, expiry := range g.entries {
		if !now.Before(expiry) {
			delete(g.entries, key)
		}
	}
	if _, exists := g.entries[tag]; exists {
		return ErrReplay
	}
	if len(g.entries) >= g.max {
		return ErrReplayCacheFull
	}
	g.entries[tag] = now.Add(g.ttl)
	return nil
}

func clearBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
