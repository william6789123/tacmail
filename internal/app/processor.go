package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/storage"
)

var (
	ErrProcessorUnavailable   = errors.New("app: processor storage is unavailable")
	ErrUnsupportedTrack       = errors.New("app: processor only accepts public broadcasts")
	ErrSignatureSuiteMismatch = errors.New("app: signature cipher suite does not match envelope")
)

type QuarantinedError struct {
	Cause error
}

func (e *QuarantinedError) Error() string {
	return fmt.Sprintf("app: broadcast quarantined: %v", e.Cause)
}

func (e *QuarantinedError) Unwrap() error {
	return e.Cause
}

type BroadcastStore interface {
	CommitBroadcast(context.Context, framing.Envelope) error
	AddQuarantine(context.Context, []byte, string) (int64, error)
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
	if envelope.Track == framing.TrackG2GAnon {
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

func (p *Processor) QuarantineBroadcast(ctx context.Context, rawData []byte, cause error) error {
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
	return &QuarantinedError{Cause: cause}
}

// BroadcastSigningBytes returns the deterministic envelope encoding that
// senders must sign with CryptoProvider.SignBroadcast.
func BroadcastSigningBytes(envelope framing.Envelope) ([]byte, error) {
	return json.Marshal(envelope)
}
