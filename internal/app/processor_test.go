package app_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	appcore "github.com/william6789123/tacmail/internal/app"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/storage"
)

func TestProcessorStoresVerifiedBroadcast(t *testing.T) {
	store := openTestStore(t)
	provider := &testProvider{suite: cryptocore.SuiteV2HybridPQC}
	processor := newTestProcessor(t, store, provider, cryptocore.Policy{})
	envelope := validEnvelope("11111111-1111-4111-8111-111111111111", 1, nil)
	signature := cryptocore.BroadcastSignature{CipherSuiteID: envelopeSuite(envelope)}

	if err := processor.ProcessBroadcast(context.Background(), envelope, signature, []byte("signed raw input")); err != nil {
		t.Fatal(err)
	}
	signingBytes, err := appcore.BroadcastSigningBytes(envelope)
	if err != nil {
		t.Fatal(err)
	}
	marshaledEnvelope, err := envelope.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signingBytes, marshaledEnvelope) || !bytes.Equal(provider.verifiedMessage, signingBytes) {
		t.Fatal("processor did not verify the serialized envelope")
	}
	tamperedEnvelope := envelope
	tamperedEnvelope.ThreadID = "different-thread"
	tamperedBytes, err := appcore.BroadcastSigningBytes(tamperedEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(signingBytes, tamperedBytes) {
		t.Fatal("signed envelope encoding did not bind the thread ID")
	}
	stored, err := store.GetMessage(context.Background(), envelope.MsgID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Envelope.MsgID != envelope.MsgID || provider.verifyCalls != 1 {
		t.Fatalf("stored message = %s, verify calls = %d", stored.Envelope.MsgID, provider.verifyCalls)
	}
	if seen, err := store.HasSeenMessage(context.Background(), envelope.MsgID); err != nil || !seen {
		t.Fatalf("message seen = %t, error = %v; want true, nil", seen, err)
	}
}

func TestProcessorQuarantinesInvalidSignatureAndFraming(t *testing.T) {
	t.Run("invalid signature", func(t *testing.T) {
		store := openTestStore(t)
		provider := &testProvider{suite: cryptocore.SuiteV2HybridPQC, verifyErr: cryptocore.ErrTamperedContent}
		processor := newTestProcessor(t, store, provider, cryptocore.Policy{})
		envelope := validEnvelope("22222222-2222-4222-8222-222222222222", 1, nil)
		raw := []byte("original signed bytes")

		err := processor.ProcessBroadcast(
			context.Background(),
			envelope,
			cryptocore.BroadcastSignature{CipherSuiteID: envelopeSuite(envelope)},
			raw,
		)
		if !errors.Is(err, cryptocore.ErrTamperedContent) {
			t.Fatalf("ProcessBroadcast() error = %v, want ErrTamperedContent", err)
		}
		assertQuarantine(t, store, raw)
	})

	t.Run("invalid framing after signature verification", func(t *testing.T) {
		store := openTestStore(t)
		provider := &testProvider{suite: cryptocore.SuiteV2HybridPQC}
		processor := newTestProcessor(t, store, provider, cryptocore.Policy{})
		envelope := validEnvelope("", 1, nil)
		raw := []byte("malformed envelope bytes")

		err := processor.ProcessBroadcast(
			context.Background(),
			envelope,
			cryptocore.BroadcastSignature{CipherSuiteID: envelopeSuite(envelope)},
			raw,
		)
		if err == nil || provider.verifyCalls != 1 {
			t.Fatalf("ProcessBroadcast() = %v, verify calls = %d; expected framing rejection after verification", err, provider.verifyCalls)
		}
		assertQuarantine(t, store, raw)
	})
}

func TestProcessorRejectsReplayAndStalePolicy(t *testing.T) {
	store := openTestStore(t)
	provider := &testProvider{suite: cryptocore.SuiteV2HybridPQC}
	processor := newTestProcessor(t, store, provider, cryptocore.Policy{})
	ctx := context.Background()

	first := validEnvelope("33333333-3333-4333-8333-333333333333", 1, nil)
	signature := cryptocore.BroadcastSignature{CipherSuiteID: envelopeSuite(first)}
	if err := processor.ProcessBroadcast(ctx, first, signature, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := processor.ProcessBroadcast(ctx, first, signature, []byte("replay")); !errors.Is(err, storage.ErrDuplicateMessage) {
		t.Fatalf("replayed broadcast error = %v, want ErrDuplicateMessage", err)
	}

	firstID := first.MsgID
	second := validEnvelope("44444444-4444-4444-8444-444444444444", 2, &firstID)
	if err := processor.ProcessBroadcast(
		ctx,
		second,
		cryptocore.BroadcastSignature{CipherSuiteID: envelopeSuite(second)},
		[]byte("second"),
	); err != nil {
		t.Fatal(err)
	}
	stale := validEnvelope("55555555-5555-4555-8555-555555555555", 3, &firstID)
	if err := processor.ProcessBroadcast(
		ctx,
		stale,
		cryptocore.BroadcastSignature{CipherSuiteID: envelopeSuite(stale)},
		[]byte("stale policy"),
	); !errors.Is(err, storage.ErrInvalidSupersedes) {
		t.Fatalf("stale policy error = %v, want ErrInvalidSupersedes", err)
	}
	assertQuarantineCount(t, store, 2)
}

func TestProcessorEnforcesAntiDowngradeAndDoesNotStoreG2G(t *testing.T) {
	t.Run("downgrade", func(t *testing.T) {
		store := openTestStore(t)
		provider := &testProvider{suite: cryptocore.SuiteV1ClassicalSMIME}
		processor := newTestProcessor(t, store, provider, cryptocore.Policy{RequireHybridPQC: true})
		envelope := validEnvelope("66666666-6666-4666-8666-666666666666", 1, nil)
		envelope.CipherSuiteID = framing.CipherSuiteV1ClassicalSMIME
		err := processor.ProcessBroadcast(
			context.Background(),
			envelope,
			cryptocore.BroadcastSignature{CipherSuiteID: cryptocore.SuiteV1ClassicalSMIME},
			[]byte("downgrade input"),
		)
		if !errors.Is(err, cryptocore.ErrDowngradeRejected) {
			t.Fatalf("ProcessBroadcast() error = %v, want ErrDowngradeRejected", err)
		}
		assertQuarantineCount(t, store, 1)
	})

	t.Run("anonymous G2G unsupported without persisting payload", func(t *testing.T) {
		store := openTestStore(t)
		provider := &testProvider{suite: cryptocore.SuiteV2HybridPQC}
		processor := newTestProcessor(t, store, provider, cryptocore.Policy{})
		envelope := validEnvelope("77777777-7777-4777-8777-777777777777", 1, nil)
		envelope.Track = framing.TrackPrivateRelay
		err := processor.ProcessBroadcast(
			context.Background(),
			envelope,
			cryptocore.BroadcastSignature{CipherSuiteID: envelopeSuite(envelope)},
			[]byte("must not be persisted"),
		)
		if !errors.Is(err, appcore.ErrUnsupportedTrack) {
			t.Fatalf("ProcessBroadcast() error = %v, want ErrUnsupportedTrack", err)
		}
		if provider.verifyCalls != 0 {
			t.Fatalf("VerifyBroadcast calls = %d, want 0", provider.verifyCalls)
		}
		assertQuarantineCount(t, store, 0)
	})
}

type testProvider struct {
	suite           cryptocore.CipherSuiteID
	verifyErr       error
	verifyCalls     int
	verifiedMessage []byte
}

func (p *testProvider) CipherSuite() cryptocore.CipherSuiteID {
	return p.suite
}

func (p *testProvider) SealG2G(cryptocore.Fingerprint, []byte) ([]byte, error) {
	return nil, errors.New("not used in processor test")
}

func (p *testProvider) OpenG2G([]byte) ([]byte, error) {
	return nil, errors.New("not used in processor test")
}

func (p *testProvider) SignBroadcast([]byte) (cryptocore.BroadcastSignature, error) {
	return cryptocore.BroadcastSignature{}, errors.New("not used in processor test")
}

func (p *testProvider) VerifyBroadcast(message []byte, _ cryptocore.BroadcastSignature) error {
	p.verifyCalls++
	p.verifiedMessage = append([]byte(nil), message...)
	return p.verifyErr
}

func openTestStore(t *testing.T) *storage.Store {
	t.Helper()
	store, err := storage.Open(context.Background(), filepath.Join(t.TempDir(), "processor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	return store
}

func newTestProcessor(
	t *testing.T,
	store *storage.Store,
	provider *testProvider,
	policy cryptocore.Policy,
) *appcore.Processor {
	t.Helper()
	processor, err := appcore.NewProcessor(store, map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider{
		provider.suite: provider,
	}, policy)
	if err != nil {
		t.Fatal(err)
	}
	return processor
}

func validEnvelope(id framing.UUID, seq uint64, supersedes *framing.UUID) framing.Envelope {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return framing.Envelope{
		MsgID:         id,
		ThreadID:      "broadcast-thread",
		Track:         framing.TrackPublicBroadcast,
		CipherSuiteID: framing.CipherSuiteV2HybridPQC,
		Seq:           seq,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
		Supersedes:    supersedes,
		SenderID:      "test-authority",
		Body:          []byte("synthetic signed broadcast"),
	}
}

func envelopeSuite(envelope framing.Envelope) cryptocore.CipherSuiteID {
	return cryptocore.CipherSuiteID(envelope.CipherSuiteID)
}

func assertQuarantine(t *testing.T, store *storage.Store, wantRaw []byte) {
	t.Helper()
	records, err := store.ListQuarantine(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || string(records[0].RawData) != string(wantRaw) {
		t.Fatalf("quarantine records = %+v, want raw data %q", records, wantRaw)
	}
}

func assertQuarantineCount(t *testing.T, store *storage.Store, want int) {
	t.Helper()
	records, err := store.ListQuarantine(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != want {
		t.Fatalf("quarantine count = %d, want %d", len(records), want)
	}
}
