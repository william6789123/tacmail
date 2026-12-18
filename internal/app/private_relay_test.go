package app_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	appcore "github.com/william6789123/tacmail/internal/app"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/mixnet"
	"github.com/william6789123/tacmail/internal/relay"
	"github.com/william6789123/tacmail/internal/storage"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

func TestPrivateRelaySealTrialDecryptAndCommit(t *testing.T) {
	sender, recipient, recipientFingerprint := privateRelayProviders(t)
	store := openPrivateRelayStore(t)
	processor := newPrivateRelayProcessor(t, store, recipient)
	envelope := privateEnvelope("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 1)

	packet, err := appcore.SealPrivateRelay(sender, recipientFingerprint, envelope)
	if err != nil {
		t.Fatalf("SealPrivateRelay() error = %v", err)
	}
	if len(packet) > 8192 {
		t.Fatalf("encrypted private relay payload size = %d, exceeds fixed onion payload", len(packet))
	}
	hops := make([]mixnet.Hop, 3)
	relayKeys := make([]*ecdh.PrivateKey, 3)
	replayGuards := make([]*mixnet.OnionReplayGuard, 3)
	for i := range hops {
		relayKeys[i], err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		hops[i] = mixnet.Hop{
			Address:   fmt.Sprintf("relay-%d.example:465", i+1),
			PublicKey: relayKeys[i].PublicKey().Bytes(),
		}
		replayGuards[i], err = mixnet.NewOnionReplayGuard(64, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
	}
	const deadDropEndpoint = "smtps://drop.example"
	onion, err := mixnet.WrapOnion(hops, deadDropEndpoint, packet)
	if err != nil {
		t.Fatalf("WrapOnion() error = %v", err)
	}
	if len(onion) != relay.PacketSize {
		t.Fatalf("onion packet size = %d, want %d", len(onion), relay.PacketSize)
	}
	current := onion
	var padded []byte
	for i := range hops {
		peeled, err := mixnet.PeelLayer(current, relayKeys[i], replayGuards[i])
		if err != nil {
			t.Fatalf("PeelLayer(%d) error = %v", i, err)
		}
		if i < len(hops)-1 {
			if peeled.NextHop != hops[i+1].Address {
				t.Fatalf("hop %d next destination = %q, want %q", i, peeled.NextHop, hops[i+1].Address)
			}
			current = peeled.Packet
			continue
		}
		if peeled.DeadDrop != deadDropEndpoint {
			t.Fatalf("final destination = %q, want %s", peeled.DeadDrop, deadDropEndpoint)
		}
		padded = peeled.Payload
	}
	if len(padded) != relay.PacketSize {
		t.Fatalf("dead drop packet size = %d, want %d", len(padded), relay.PacketSize)
	}
	if _, err := store.StoreDeadDrop(context.Background(), padded, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("StoreDeadDrop() error = %v", err)
	}
	entries, err := store.ListDeadDrop(context.Background(), 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("ListDeadDrop() = (%d entries, %v)", len(entries), err)
	}
	accepted, err := processor.ProcessDeadDrop(context.Background(), entries[0])
	if err != nil || !accepted {
		t.Fatalf("ProcessDeadDrop(target) = (%t, %v), want (true, nil)", accepted, err)
	}
	stored, err := store.GetMessage(context.Background(), envelope.MsgID)
	if err != nil || !bytes.Equal(stored.Envelope.Body, envelope.Body) {
		t.Fatalf("stored private message = (%+v, %v)", stored, err)
	}

	otherStore := openPrivateRelayStore(t)
	otherProcessor := newPrivateRelayProcessor(t, otherStore, sender)
	accepted, err = otherProcessor.ProcessDeadDrop(context.Background(), entries[0])
	if err != nil || accepted {
		t.Fatalf("ProcessDeadDrop(non-target) = (%t, %v), want (false, nil)", accepted, err)
	}
	if count, err := otherStore.CountQuarantine(context.Background()); err != nil || count != 0 {
		t.Fatalf("non-target quarantine count = (%d, %v), want (0, nil)", count, err)
	}
}

func TestDeadDropWorkerDeliversAndDeletesAcceptedEntry(t *testing.T) {
	sender, recipient, recipientFingerprint := privateRelayProviders(t)
	store := openPrivateRelayStore(t)
	processor := newPrivateRelayProcessor(t, store, recipient)
	envelope := privateEnvelope("cccccccc-cccc-4ccc-8ccc-cccccccccccc", 1)
	packet, err := appcore.SealPrivateRelay(sender, recipientFingerprint, envelope)
	if err != nil {
		t.Fatalf("SealPrivateRelay() error = %v", err)
	}
	padded, err := relay.PadDeadDropPayload(packet)
	if err != nil {
		t.Fatalf("PadDeadDropPayload() error = %v", err)
	}
	if _, err := store.StoreDeadDrop(context.Background(), padded, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("StoreDeadDrop() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	workerResult := make(chan error, 1)
	go func() {
		workerResult <- processor.RunDeadDropWorker(ctx, store, 8, time.Millisecond)
	}()
	defer cancel()

	deadline := time.After(5 * time.Second)
	for {
		if _, err := store.GetMessage(context.Background(), envelope.MsgID); err == nil {
			break
		}
		select {
		case err := <-workerResult:
			t.Fatalf("RunDeadDropWorker() stopped early: %v", err)
		case <-deadline:
			t.Fatal("dead drop worker did not deliver the message before timeout")
		case <-time.After(10 * time.Millisecond):
		}
	}
	entries, err := store.ListDeadDrop(context.Background(), 8)
	if err != nil {
		t.Fatalf("ListDeadDrop() error = %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("dead drop entries remaining = %d, want 0", len(entries))
	}
	cancel()
	select {
	case err := <-workerResult:
		if err != nil {
			t.Fatalf("RunDeadDropWorker() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("dead drop worker did not stop after cancellation")
	}
}

func TestDeadDropDrainDiscardsNonRecipientPackets(t *testing.T) {
	sender, _, recipientFingerprint := privateRelayProviders(t)
	store := openPrivateRelayStore(t)
	envelope := privateEnvelope("dddddddd-dddd-4ddd-8ddd-dddddddddddd", 1)
	packet, err := appcore.SealPrivateRelay(sender, recipientFingerprint, envelope)
	if err != nil {
		t.Fatalf("SealPrivateRelay() error = %v", err)
	}
	padded, err := relay.PadDeadDropPayload(packet)
	if err != nil {
		t.Fatalf("PadDeadDropPayload() error = %v", err)
	}
	if _, err := store.StoreDeadDrop(context.Background(), padded, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("StoreDeadDrop() error = %v", err)
	}
	nonRecipient := newPrivateRelayProcessor(t, store, sender)
	processed, err := nonRecipient.DrainDeadDrop(context.Background(), store, 8)
	if err != nil || processed != 1 {
		t.Fatalf("DrainDeadDrop(non-recipient) = (%d, %v), want silent discard", processed, err)
	}
	entries, err := store.ListDeadDrop(context.Background(), 8)
	if err != nil || len(entries) != 0 {
		t.Fatalf("ListDeadDrop() after discard = (%d entries, %v), want empty", len(entries), err)
	}
	if count, err := store.CountQuarantine(context.Background()); err != nil || count != 0 {
		t.Fatalf("non-recipient quarantine count = (%d, %v), want 0", count, err)
	}
}

func TestPrivateRelayQuarantinesInvalidSignatureAndMalformedPacket(t *testing.T) {
	sender, recipient, recipientFingerprint := privateRelayProviders(t)
	store := openPrivateRelayStore(t)
	processor := newPrivateRelayProcessor(t, store, recipient)
	envelope := privateEnvelope("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 1)
	signingBytes, err := appcore.PrivateRelaySigningBytes(envelope)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sender.SignG2G(signingBytes)
	if err != nil {
		t.Fatal(err)
	}
	signature.MLDSASignature = append([]byte(nil), signature.MLDSASignature...)
	signature.MLDSASignature[0] ^= 1
	plaintext, err := appcore.MarshalPrivateRelayPayload(appcore.PrivateRelayPayload{
		Envelope:  envelope,
		Signature: signature,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plaintext)
	encrypted, err := sender.SealG2G(recipientFingerprint, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := processor.ProcessPrivateRelay(context.Background(), encrypted, encrypted)
	if accepted || !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("invalid signature result = (%t, %v), want quarantine of tampering", accepted, err)
	}

	malformed := []byte("not an encrypted packet")
	accepted, err = processor.ProcessPrivateRelay(context.Background(), malformed, malformed)
	if accepted || err == nil {
		t.Fatalf("malformed packet result = (%t, %v), want quarantine", accepted, err)
	}
	records, err := store.ListQuarantine(context.Background(), 10)
	if err != nil || len(records) != 2 {
		t.Fatalf("quarantine records = (%d, %v), want two", len(records), err)
	}
	if !bytes.Equal(records[0].RawData, encrypted) || !bytes.Equal(records[1].RawData, malformed) {
		t.Fatal("quarantine did not preserve the received raw packets")
	}
}

func privateRelayProviders(
	t *testing.T,
) (*cryptocore.HybridProvider, *cryptocore.HybridProvider, cryptocore.Fingerprint) {
	t.Helper()
	chain, err := testpki.GenerateChain(testpki.Options{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	pki, err := cryptocore.LoadOfflinePKI(
		chain.RootPEM(),
		chain.IntermediatePEM(),
		chain.CRLPEM(),
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := cryptocore.NewTrustStore(pki)
	if err != nil {
		t.Fatal(err)
	}
	senderKeys, err := testpki.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	recipientKeys, err := testpki.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trust.AddHybridKey(senderKeys.Public, chain.LeafCertificate); err != nil {
		t.Fatal(err)
	}
	recipientFingerprint, err := trust.AddHybridKey(recipientKeys.Public, chain.LeafCertificate)
	if err != nil {
		t.Fatal(err)
	}
	policy := cryptocore.Policy{RequireHybridPQC: true}
	sender, err := cryptocore.NewHybridProvider(senderKeys, chain.ClassicalIdentity(), trust, policy)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := cryptocore.NewHybridProvider(recipientKeys, chain.ClassicalIdentity(), trust, policy)
	if err != nil {
		t.Fatal(err)
	}
	return sender, recipient, recipientFingerprint
}

func openPrivateRelayStore(t *testing.T) *storage.Store {
	t.Helper()
	store, err := storage.Open(context.Background(), filepath.Join(t.TempDir(), "private-relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close private relay store: %v", err)
		}
	})
	return store
}

func newPrivateRelayProcessor(
	t *testing.T,
	store *storage.Store,
	provider *cryptocore.HybridProvider,
) *appcore.Processor {
	t.Helper()
	processor, err := appcore.NewProcessor(
		store,
		map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider{
			cryptocore.SuiteV2HybridPQC: provider,
		},
		cryptocore.Policy{RequireHybridPQC: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	return processor
}

func privateEnvelope(id framing.UUID, seq uint64) framing.Envelope {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return framing.Envelope{
		MsgID:         id,
		ThreadID:      "private-thread",
		Track:         framing.TrackPrivateRelay,
		CipherSuiteID: framing.CipherSuiteV2HybridPQC,
		Seq:           seq,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
		SenderID:      "private-sender",
		Body:          []byte("synthetic private message"),
	}
}
