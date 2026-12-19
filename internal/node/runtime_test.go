package node

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/provisioning"
	"github.com/william6789123/tacmail/internal/relay"
	"github.com/william6789123/tacmail/internal/storage"
	testbundle "github.com/william6789123/tacmail/internal/testutil/bundle"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

func TestProvisionedRuntimeQueuesAndDeliversFixedSizeOnionPacket(t *testing.T) {
	bundle := makeRuntimeBundle(t)
	store, err := storage.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	forwarder := &recordingForwarder{sent: make(chan forwardedPacket, 1)}
	runtime, err := NewRuntime(bundle, RuntimeConfig{
		Store:              store,
		Forwarder:          forwarder,
		BatchCapacity:      1,
		BatchMeanWait:      time.Millisecond,
		BatchPollInterval:  time.Millisecond,
		DeadDropTTL:        time.Hour,
		OutboxPollInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRuntime() error = %v", err)
	}
	clientTLS, err := outboundTLSConfig(
		[]byte(bundle.Classical.CABundlePEM),
		"relay.invalid",
		runtime.offlinePKI,
		[]byte(bundle.Classical.UserCertPEM),
		[]byte(bundle.Classical.UserKeyPEM),
	)
	if err != nil || len(clientTLS.Certificates) != 1 || clientTLS.InsecureSkipVerify {
		t.Fatalf("outbound TLS client identity is not configured for verified mTLS: %v", err)
	}
	if got := runtime.Recipients(); len(got) != 1 || got[0] != "gov-02" {
		t.Fatalf("Recipients() = %v, want [gov-02]", got)
	}
	messageID, err := runtime.QueueG2G(context.Background(), "gov-02", []byte("runtime payload"))
	if err != nil {
		t.Fatalf("QueueG2G() error = %v", err)
	}
	if _, err := runtime.QueueG2G(context.Background(), "unknown", []byte("payload")); err != ErrInvalidRecipient {
		t.Fatalf("QueueG2G(unknown recipient) error = %v, want %v", err, ErrInvalidRecipient)
	}
	items, err := store.ListOutbox(context.Background(), 8)
	if err != nil || len(items) != 1 || string(items[0].MsgID) != messageID ||
		items[0].Track != framing.TrackPrivateRelay {
		t.Fatalf("queued outbox items = (%+v, %v), want the returned private message ID", items, err)
	}
	if count, err := store.CountOutbox(context.Background()); err != nil || count != 1 {
		t.Fatalf("CountOutbox() = (%d, %v), want (1, nil)", count, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runResult := make(chan error, 1)
	go func() { runResult <- runtime.Run(ctx) }()
	defer cancel()
	select {
	case sent := <-forwarder.sent:
		if len(sent.packet) != relay.PacketSize {
			t.Fatalf("onion packet length = %d, want %d", len(sent.packet), relay.PacketSize)
		}
		if sent.destination == "" || sent.destination == "gov-01.invalid:465" {
			t.Fatalf("first-hop route = %q, want a provisioned remote node", sent.destination)
		}
	case err := <-runResult:
		t.Fatalf("runtime stopped before delivery: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("runtime did not deliver the queued onion packet")
	}
	deliveryDeadline := time.Now().Add(2 * time.Second)
	for {
		count, err := store.CountOutbox(context.Background())
		if err != nil {
			t.Fatalf("CountOutbox() after delivery error = %v", err)
		}
		if count == 0 {
			break
		}
		if time.Now().After(deliveryDeadline) {
			t.Fatalf("outbox count after delivery = %d, want 0", count)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-runResult:
		if err != nil {
			t.Fatalf("Runtime.Run() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runtime did not stop after cancellation")
	}
}

func TestRuntimeRejectsSMTPIngressOutsideTLSPorts(t *testing.T) {
	bundle := makeRuntimeBundle(t)
	store, err := storage.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	_, err = NewRuntime(bundle, RuntimeConfig{
		Store:             store,
		SMTPListenAddress: ":25",
		SMTPServerTLS:     &tls.Config{},
	})
	if err == nil {
		t.Fatal("NewRuntime() accepted an SMTP ingress port outside 465/587")
	}
}

type forwardedPacket struct {
	destination string
	packet      []byte
}

type recordingForwarder struct {
	sent chan forwardedPacket
}

func (f *recordingForwarder) SendToNextHop(_ context.Context, destination string, packet []byte) error {
	f.sent <- forwardedPacket{destination: destination, packet: append([]byte(nil), packet...)}
	return nil
}

func makeRuntimeBundle(t *testing.T) provisioning.BundleV2 {
	t.Helper()
	bundle, err := testbundle.Runtime(testpki.Options{})
	if err != nil {
		t.Fatalf("create runtime test bundle: %v", err)
	}
	return bundle
}
