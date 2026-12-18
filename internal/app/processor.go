package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/relay"
	"github.com/william6789123/tacmail/internal/storage"
)

const privateRelayPayloadMagic = "PRV3"

var (
	ErrProcessorUnavailable   = errors.New("app: processor storage is unavailable")
	ErrUnsupportedTrack       = errors.New("app: processor only accepts public broadcasts")
	ErrSignatureSuiteMismatch = errors.New("app: signature cipher suite does not match envelope")
	ErrPrivateRelaySuite      = errors.New("app: private relay requires v2-hybrid-pqc")
)

type QuarantinedError struct {
	Cause error
}

func (e *QuarantinedError) Error() string {
	return fmt.Sprintf("app: input quarantined: %v", e.Cause)
}

func (e *QuarantinedError) Unwrap() error {
	return e.Cause
}

type BroadcastStore interface {
	CommitBroadcast(context.Context, framing.Envelope) error
	AddQuarantine(context.Context, []byte, string) (int64, error)
}

type privateRelayStore interface {
	CommitPrivateRelay(context.Context, framing.Envelope) error
}

type DeadDropQueue interface {
	ListDeadDrop(context.Context, int) ([]storage.DeadDropEntry, error)
	DeleteDeadDrop(context.Context, int64) error
}

// PrivateRelayPayload is the compact inner representation signed and encrypted
// for a private-relay message.
type PrivateRelayPayload struct {
	Envelope  framing.Envelope        `json:"envelope"`
	Signature cryptocore.G2GSignature `json:"signature"`
}

type Processor struct {
	store     BroadcastStore
	providers map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider
	policy    cryptocore.Policy
}

func NewProcessor(
	store BroadcastStore,
	providers map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider,
	policy cryptocore.Policy,
) (*Processor, error) {
	if store == nil || len(providers) == 0 {
		return nil, ErrProcessorUnavailable
	}
	providerSnapshot := make(map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider, len(providers))
	for suite, provider := range providers {
		if provider == nil {
			return nil, fmt.Errorf("%w: nil provider for %q", ErrProcessorUnavailable, suite)
		}
		providerSnapshot[suite] = provider
	}
	return &Processor{store: store, providers: providerSnapshot, policy: policy}, nil
}

func (p *Processor) ProcessBroadcast(
	ctx context.Context,
	envelope framing.Envelope,
	signature cryptocore.BroadcastSignature,
	rawData []byte,
) error {
	if p == nil || p.store == nil {
		return ErrProcessorUnavailable
	}
	if envelope.Track == framing.TrackPrivateRelay {
		return ErrUnsupportedTrack
	}
	quarantine := func(cause error) error {
		raw := append([]byte(nil), rawData...)
		if raw == nil {
			encoded, err := json.Marshal(struct {
				Envelope  framing.Envelope
				Signature cryptocore.BroadcastSignature
			}{Envelope: envelope, Signature: signature})
			if err != nil {
				return errors.Join(cause, fmt.Errorf("encode quarantine record: %w", err))
			}
			raw = encoded
		}
		return p.QuarantineBroadcast(ctx, raw, cause)
	}

	suite := cryptocore.CipherSuiteID(envelope.CipherSuiteID)
	provider, err := cryptocore.SelectProvider(suite, p.policy, p.providers)
	if err != nil {
		return quarantine(err)
	}
	if signature.CipherSuiteID != suite {
		return quarantine(ErrSignatureSuiteMismatch)
	}
	signingBytes, err := BroadcastSigningBytes(envelope)
	if err != nil {
		return quarantine(fmt.Errorf("encode signed envelope: %w", err))
	}
	if err := provider.VerifyBroadcast(signingBytes, signature); err != nil {
		return quarantine(err)
	}
	if err := envelope.Validate(); err != nil {
		return quarantine(fmt.Errorf("invalid framing envelope: %w", err))
	}
	if envelope.Track != framing.TrackPublicBroadcast {
		return quarantine(ErrUnsupportedTrack)
	}

	if err := p.store.CommitBroadcast(ctx, envelope); err != nil {
		switch {
		case errors.Is(err, storage.ErrDuplicateMessage),
			errors.Is(err, storage.ErrStalePolicy),
			errors.Is(err, storage.ErrInvalidSupersedes),
			errors.Is(err, storage.ErrSequenceConflict),
			errors.Is(err, storage.ErrSequenceOutOfRange),
			errors.Is(err, storage.ErrInvalidTrack):
			return quarantine(err)
		default:
			return err
		}
	}
	return nil
}

func (p *Processor) ProcessPrivateRelay(ctx context.Context, packet, rawData []byte) (bool, error) {
	if p == nil || p.store == nil || ctx == nil {
		return false, ErrProcessorUnavailable
	}
	privateStore, ok := p.store.(privateRelayStore)
	if !ok {
		return false, ErrProcessorUnavailable
	}
	raw := append([]byte(nil), rawData...)
	if raw == nil {
		raw = append([]byte(nil), packet...)
	}
	quarantine := func(cause error) (bool, error) {
		return false, p.QuarantineBroadcast(ctx, raw, cause)
	}
	if len(packet) == 0 || len(packet) > relay.PacketSize {
		return quarantine(errors.New("private relay packet has an invalid size"))
	}

	suite, err := cryptocore.PacketSuite(packet, p.policy)
	if err != nil {
		return quarantine(err)
	}
	if suite != cryptocore.SuiteV2HybridPQC {
		return quarantine(ErrPrivateRelaySuite)
	}
	provider, err := cryptocore.SelectProvider(suite, p.policy, p.providers)
	if err != nil {
		return quarantine(err)
	}
	verifier, ok := provider.(cryptocore.G2GVerifier)
	if !ok {
		return quarantine(fmt.Errorf("%w: provider does not support private-relay signatures", ErrProcessorUnavailable))
	}
	plaintext, err := provider.OpenG2G(packet)
	if errors.Is(err, cryptocore.ErrNotRecipient) {
		return false, nil
	}
	if err != nil {
		return quarantine(err)
	}
	defer clear(plaintext)

	payload, err := UnmarshalPrivateRelayPayload(plaintext)
	if err != nil {
		return quarantine(err)
	}
	if payload.Envelope.Track != framing.TrackPrivateRelay ||
		payload.Envelope.CipherSuiteID != framing.CipherSuiteV2HybridPQC ||
		payload.Signature.CipherSuiteID != cryptocore.SuiteV2HybridPQC ||
		payload.Envelope.Supersedes != nil {
		return quarantine(ErrPrivateRelaySuite)
	}
	if err := payload.Envelope.Validate(); err != nil {
		return quarantine(fmt.Errorf("invalid private relay envelope: %w", err))
	}
	if !payload.Envelope.ExpiresAt.After(time.Now()) {
		return quarantine(errors.New("private relay message has expired"))
	}
	signingBytes, err := PrivateRelaySigningBytes(payload.Envelope)
	if err != nil {
		return quarantine(err)
	}
	if err := verifier.VerifyG2G(signingBytes, payload.Signature); err != nil {
		return quarantine(err)
	}
	if err := privateStore.CommitPrivateRelay(ctx, payload.Envelope); err != nil {
		switch {
		case errors.Is(err, storage.ErrDuplicateMessage),
			errors.Is(err, storage.ErrSequenceConflict),
			errors.Is(err, storage.ErrSequenceOutOfRange),
			errors.Is(err, storage.ErrInvalidPrivateRelay):
			return quarantine(err)
		default:
			return false, err
		}
	}
	return true, nil
}

func (p *Processor) ProcessDeadDrop(ctx context.Context, entry storage.DeadDropEntry) (bool, error) {
	if p == nil || p.store == nil || ctx == nil {
		return false, ErrProcessorUnavailable
	}
	if !entry.ExpiresAt.After(time.Now()) {
		return false, nil
	}
	packet, err := relay.UnpadDeadDropPayload(entry.Packet)
	if err != nil {
		if p == nil {
			return false, ErrProcessorUnavailable
		}
		return false, p.QuarantineBroadcast(ctx, entry.Packet, err)
	}
	return p.ProcessPrivateRelay(ctx, packet, entry.Packet)
}

func (p *Processor) DrainDeadDrop(ctx context.Context, queue DeadDropQueue, limit int) (int, error) {
	if p == nil || queue == nil || ctx == nil || limit <= 0 {
		return 0, ErrProcessorUnavailable
	}
	entries, err := queue.ListDeadDrop(ctx, limit)
	if err != nil {
		return 0, fmt.Errorf("list Dead Drop entries: %w", err)
	}
	processed := 0
	for _, entry := range entries {
		_, processErr := p.ProcessDeadDrop(ctx, entry)
		if processErr != nil {
			var quarantined *QuarantinedError
			if !errors.As(processErr, &quarantined) {
				return processed, processErr
			}
		}
		if err := queue.DeleteDeadDrop(ctx, entry.ID); err != nil {
			return processed, fmt.Errorf("delete processed Dead Drop entry: %w", err)
		}
		processed++
	}
	return processed, nil
}

func (p *Processor) RunDeadDropWorker(
	ctx context.Context,
	queue DeadDropQueue,
	limit int,
	interval time.Duration,
) error {
	if ctx == nil || queue == nil || limit <= 0 || interval <= 0 {
		return ErrProcessorUnavailable
	}
	if _, err := p.DrainDeadDrop(ctx, queue, limit); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if _, err := p.DrainDeadDrop(ctx, queue, limit); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
		}
	}
}

func (p *Processor) QuarantineBroadcast(ctx context.Context, rawData []byte, cause error) error {
	if err := p.QuarantineRelay(ctx, rawData, cause); err != nil {
		return err
	}
	return &QuarantinedError{Cause: cause}
}

func (p *Processor) QuarantineRelay(ctx context.Context, rawData []byte, cause error) error {
	if p == nil || p.store == nil {
		return errors.Join(cause, ErrProcessorUnavailable)
	}
	if cause == nil {
		return errors.New("app: quarantine cause is required")
	}
	raw := make([]byte, len(rawData))
	copy(raw, rawData)
	if _, err := p.store.AddQuarantine(ctx, raw, cause.Error()); err != nil {
		return errors.Join(cause, fmt.Errorf("store quarantined broadcast: %w", err))
	}
	return nil
}

func SealPrivateRelay(
	provider cryptocore.CryptoProvider,
	recipient cryptocore.Fingerprint,
	envelope framing.Envelope,
) ([]byte, error) {
	if provider == nil {
		return nil, ErrProcessorUnavailable
	}
	if envelope.Track != framing.TrackPrivateRelay ||
		envelope.CipherSuiteID != framing.CipherSuiteV2HybridPQC ||
		provider.CipherSuite() != cryptocore.SuiteV2HybridPQC {
		return nil, ErrPrivateRelaySuite
	}
	if !envelope.ExpiresAt.After(time.Now()) {
		return nil, errors.New("private relay message has expired")
	}
	signer, ok := provider.(cryptocore.G2GSigner)
	if !ok {
		return nil, fmt.Errorf("%w: provider does not support private-relay signatures", ErrProcessorUnavailable)
	}
	signingBytes, err := PrivateRelaySigningBytes(envelope)
	if err != nil {
		return nil, err
	}
	signature, err := signer.SignG2G(signingBytes)
	if err != nil {
		return nil, err
	}
	if signature.CipherSuiteID != cryptocore.SuiteV2HybridPQC {
		return nil, ErrSignatureSuiteMismatch
	}
	plaintext, err := MarshalPrivateRelayPayload(PrivateRelayPayload{Envelope: envelope, Signature: signature})
	if err != nil {
		return nil, fmt.Errorf("encode private relay payload: %w", err)
	}
	defer clear(plaintext)
	packet, err := provider.SealG2G(recipient, plaintext)
	if err != nil {
		return nil, err
	}
	if len(packet) > relay.PacketSize {
		clear(packet)
		return nil, errors.New("private relay packet exceeds fixed-size onion capacity")
	}
	return packet, nil
}

func PrivateRelaySigningBytes(envelope framing.Envelope) ([]byte, error) {
	if err := envelope.Validate(); err != nil {
		return nil, fmt.Errorf("validate private relay envelope: %w", err)
	}
	if envelope.Track != framing.TrackPrivateRelay ||
		envelope.CipherSuiteID != framing.CipherSuiteV2HybridPQC ||
		envelope.Supersedes != nil {
		return nil, ErrPrivateRelaySuite
	}
	return envelope.Marshal()
}

// MarshalPrivateRelayPayload encodes the signed envelope without base64
// expansion so it can fit inside a fixed-size onion packet.
func MarshalPrivateRelayPayload(payload PrivateRelayPayload) ([]byte, error) {
	envelope, err := PrivateRelaySigningBytes(payload.Envelope)
	if err != nil {
		return nil, err
	}
	signature := payload.Signature
	if signature.CipherSuiteID != cryptocore.SuiteV2HybridPQC ||
		len(signature.PKCS7Signature) == 0 || len(signature.PKCS7Signature) > 65535 ||
		len(signature.Ed25519Signature) != 64 ||
		len(signature.MLDSASignature) == 0 || len(signature.MLDSASignature) > 65535 ||
		len(envelope) > relay.PacketSize {
		return nil, errors.New("invalid or oversized private relay payload")
	}
	result := make([]byte, 0,
		len(privateRelayPayloadMagic)+len(signature.SignerFingerprint)+2+
			len(signature.PKCS7Signature)+len(signature.Ed25519Signature)+2+
			len(signature.MLDSASignature)+4+len(envelope),
	)
	result = append(result, privateRelayPayloadMagic...)
	result = append(result, signature.SignerFingerprint[:]...)
	var length16 [2]byte
	binary.BigEndian.PutUint16(length16[:], uint16(len(signature.PKCS7Signature))) // #nosec G115 -- length is bounded to uint16 above.
	result = append(result, length16[:]...)
	result = append(result, signature.PKCS7Signature...)
	result = append(result, signature.Ed25519Signature...)
	binary.BigEndian.PutUint16(length16[:], uint16(len(signature.MLDSASignature))) // #nosec G115 -- length is bounded to uint16 above.
	result = append(result, length16[:]...)
	result = append(result, signature.MLDSASignature...)
	var length32 [4]byte
	binary.BigEndian.PutUint32(length32[:], uint32(len(envelope))) // #nosec G115 -- envelope length is bounded to one packet above.
	result = append(result, length32[:]...)
	result = append(result, envelope...)
	return result, nil
}

// UnmarshalPrivateRelayPayload decodes and bounds-checks the compact payload.
func UnmarshalPrivateRelayPayload(encoded []byte) (PrivateRelayPayload, error) {
	var payload PrivateRelayPayload
	reader := bytes.NewReader(encoded)
	magic := make([]byte, len(privateRelayPayloadMagic))
	if _, err := io.ReadFull(reader, magic); err != nil || string(magic) != privateRelayPayloadMagic {
		return payload, errors.New("invalid private relay payload header")
	}
	payload.Signature.CipherSuiteID = cryptocore.SuiteV2HybridPQC
	if _, err := io.ReadFull(reader, payload.Signature.SignerFingerprint[:]); err != nil {
		return payload, errors.New("truncated private relay signer fingerprint")
	}
	var length16 [2]byte
	if _, err := io.ReadFull(reader, length16[:]); err != nil {
		return payload, errors.New("truncated private relay classical signature length")
	}
	classicalLength := int(binary.BigEndian.Uint16(length16[:]))
	if classicalLength == 0 || classicalLength > reader.Len() {
		return payload, errors.New("invalid private relay classical signature length")
	}
	payload.Signature.PKCS7Signature = make([]byte, classicalLength)
	if _, err := io.ReadFull(reader, payload.Signature.PKCS7Signature); err != nil {
		return payload, errors.New("truncated private relay classical signature")
	}
	payload.Signature.Ed25519Signature = make([]byte, 64)
	if _, err := io.ReadFull(reader, payload.Signature.Ed25519Signature); err != nil {
		return payload, errors.New("truncated private relay Ed25519 signature")
	}
	if _, err := io.ReadFull(reader, length16[:]); err != nil {
		return payload, errors.New("truncated private relay ML-DSA signature length")
	}
	mldsaLength := int(binary.BigEndian.Uint16(length16[:]))
	if mldsaLength == 0 || mldsaLength > reader.Len()-4 {
		return payload, errors.New("invalid private relay ML-DSA signature length")
	}
	payload.Signature.MLDSASignature = make([]byte, mldsaLength)
	if _, err := io.ReadFull(reader, payload.Signature.MLDSASignature); err != nil {
		return payload, errors.New("truncated private relay ML-DSA signature")
	}
	var length32 [4]byte
	if _, err := io.ReadFull(reader, length32[:]); err != nil {
		return payload, errors.New("truncated private relay envelope length")
	}
	envelopeLength := uint64(binary.BigEndian.Uint32(length32[:]))
	if envelopeLength == 0 || envelopeLength > relay.PacketSize {
		return payload, errors.New("invalid private relay envelope length")
	}
	envelopeSize := int(envelopeLength) // #nosec G115 -- bounded to PacketSize above.
	if envelopeSize > reader.Len() {
		return payload, errors.New("invalid private relay envelope length")
	}
	envelopeBytes := make([]byte, envelopeSize)
	if _, err := io.ReadFull(reader, envelopeBytes); err != nil {
		return payload, errors.New("truncated private relay envelope")
	}
	if reader.Len() != 0 {
		return payload, errors.New("unexpected trailing private relay payload data")
	}
	decoder := json.NewDecoder(bytes.NewReader(envelopeBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload.Envelope); err != nil {
		return payload, fmt.Errorf("decode private relay envelope: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return payload, errors.New("private relay envelope contains multiple JSON values")
		}
		return payload, fmt.Errorf("decode trailing private relay envelope data: %w", err)
	}
	return payload, nil
}

// BroadcastSigningBytes returns the deterministic envelope encoding that
// senders must sign with CryptoProvider.SignBroadcast.
func BroadcastSigningBytes(envelope framing.Envelope) ([]byte, error) {
	return json.Marshal(envelope)
}
