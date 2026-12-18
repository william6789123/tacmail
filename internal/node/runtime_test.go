package node

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"testing"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/provisioning"
	"github.com/william6789123/tacmail/internal/relay"
	"github.com/william6789123/tacmail/internal/storage"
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
	chain, err := testpki.GenerateChain(testpki.Options{})
	if err != nil {
		t.Fatalf("GenerateChain() error = %v", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(chain.LeafPrivateKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey() error = %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.LeafCertificate.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	caBundle := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.RootCertificate.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.IntermediateCertificate.Raw})...,
	)
	identity, publicKey, fingerprint, err := provisioning.GeneratePQCIdentity()
	if err != nil {
		t.Fatalf("GeneratePQCIdentity() error = %v", err)
	}
	mixnetPrivate, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	nodes := []provisioning.MixNode{
		{
			NodeID: "gov-01", Address: "gov-01.invalid:465", Recipient: "relay-gov-01@routes.invalid",
			X25519PublicB64: base64.StdEncoding.EncodeToString(mixnetPrivate.PublicKey().Bytes()),
		},
	}
	for index := 1; index <= 3; index++ {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey() error = %v", err)
		}
		nodes = append(nodes, provisioning.MixNode{
			NodeID: fmt.Sprintf("mix-%d", index), Address: fmt.Sprintf("mix-%d.invalid:465", index),
			Recipient:       fmt.Sprintf("relay-mix-%d@routes.invalid", index),
			X25519PublicB64: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		})
	}
	return provisioning.BundleV2{
		Version: provisioning.BundleVersion,
		NodeID:  "gov-01",
		Classical: provisioning.ClassicalBundle{
			UserCertPEM: string(certPEM), UserKeyPEM: string(keyPEM),
			CABundlePEM: string(caBundle), InitialCRLPEM: string(chain.CRLPEM()),
		},
		PQCIdentity:      identity,
		MixnetPrivateB64: base64.StdEncoding.EncodeToString(mixnetPrivate.Bytes()),
		TrustStore: []provisioning.TrustEntry{{
			NodeID: "gov-02", Fingerprint: fingerprint, PublicKey: publicKey,
			SignerCertPEM: string(certPEM),
		}},
		MixnetDirectory: provisioning.MixnetDirectory{
			Nodes: nodes,
			DeadDrops: []provisioning.Endpoint{
				{NodeID: "gov-01", URL: "smtps://gov-01.invalid:465/dead-drop", Recipient: "gov-01-drop@routes.invalid"},
				{NodeID: "gov-02", URL: "smtps://gov-02.invalid:465/dead-drop", Recipient: "gov-02-drop@routes.invalid"},
			},
		},
		Policy: provisioning.BundlePolicy{
			MinCipherSuite: string(cryptocore.SuiteV2HybridPQC),
			AllowedSuites: []string{
				string(cryptocore.SuiteV1ClassicalSMIME), string(cryptocore.SuiteV2HybridPQC),
			},
			ClockSkewSeconds: 120, DefaultCoverTrafficMode: "standard",
		},
		Uplinks: []provisioning.Uplink{{
			ID: "primary", Address: "relay.invalid:465", Transport: "smtps-465",
			RouteDomain: "routes.invalid",
		}},
	}
}
