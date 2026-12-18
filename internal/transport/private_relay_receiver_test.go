package transport

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/mixnet"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

func TestDecodePrivateRelayMIMEFromSender(t *testing.T) {
	packet := make([]byte, mixnet.PacketSize)
	for index := range packet {
		packet[index] = byte(index)
	}
	sender, err := NewPrivateRelaySMTPSender(PrivateRelaySMTPConfig{
		RelayAddress:    "relay.example.test:465",
		TLSMode:         TLSImplicit,
		RouteDomain:     "routes.example.test",
		Recipient:       "relay@routes.example.test",
		DialTimeout:     time.Second,
		WriteTimeout:    time.Second,
		MaxMessageBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("NewPrivateRelaySMTPSender() error = %v", err)
	}
	message, _, err := sender.BuildMessage(packet)
	if err != nil {
		t.Fatalf("BuildMessage() error = %v", err)
	}
	decoded, err := decodePrivateRelayMIME(message)
	if err != nil {
		t.Fatalf("decodePrivateRelayMIME() error = %v", err)
	}
	if !bytes.Equal(decoded, packet) {
		t.Fatal("decoded relay packet differs from the original packet")
	}
}

func TestDeadDropSMTPSenderIsStoredByPrivateRelayReceiver(t *testing.T) {
	packet := make([]byte, mixnet.PacketSize)
	for index := range packet {
		packet[index] = byte(index)
	}
	sender, err := NewDeadDropSMTPSender(PrivateRelaySMTPConfig{
		RelayAddress:    "relay.example.test:465",
		TLSMode:         TLSImplicit,
		RouteDomain:     "routes.example.test",
		Recipient:       "drop@routes.example.test",
		DialTimeout:     time.Second,
		WriteTimeout:    time.Second,
		MaxMessageBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("NewDeadDropSMTPSender() error = %v", err)
	}
	message, fromAddress, err := sender.sender.buildMessage(packet, "application/vnd.resil.dead-drop-packet")
	if err != nil {
		t.Fatalf("build Dead Drop message error = %v", err)
	}
	if strings.Contains(string(message), "To:") || strings.Contains(string(message), "Received:") {
		t.Fatal("Dead Drop SMTP message contains a recipient or Received header")
	}
	if !strings.HasPrefix(fromAddress, "route-") {
		t.Fatalf("Dead Drop SMTP sender address = %q, want opaque route address", fromAddress)
	}
	store := &recordingDeadDropStore{}
	session := privateRelaySession{
		recipient:         "relay@routes.example.test",
		deadDropRecipient: "drop@routes.example.test",
		deadDrops:         store,
		maxMessageBytes:   1 << 20,
		quarantine:        testReceiverProcessor{},
		rcpt:              "drop@routes.example.test",
	}
	if err := session.Data(bytes.NewReader(message)); err != nil {
		t.Fatalf("Dead Drop SMTP Data() error = %v", err)
	}
	if !bytes.Equal(store.packet, packet) || !store.expiresAt.After(time.Now()) {
		t.Fatal("Dead Drop receiver did not store the fixed-size packet with a future expiry")
	}
}

func TestDecodePrivateRelayMIMERejectsMalformedInputs(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{
			name: "unsupported content type",
			raw:  "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n" + strings.Repeat("A", 16),
		},
		{
			name: "missing transfer encoding",
			raw:  "Content-Type: application/vnd.resil.onion-packet\r\n\r\n" + strings.Repeat("A", 16),
		},
		{
			name: "invalid base64",
			raw:  "Content-Type: application/vnd.resil.onion-packet\r\nContent-Transfer-Encoding: base64\r\n\r\nnot base64",
		},
		{
			name: "wrong packet size",
			raw:  "Content-Type: application/vnd.resil.onion-packet\r\nContent-Transfer-Encoding: base64\r\n\r\nAQID",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := decodePrivateRelayMIME([]byte(test.raw)); err == nil {
				t.Fatal("decodePrivateRelayMIME() error = nil, want rejection")
			}
		})
	}
}

func TestPrivateRelaySMTPServerRequiresOfflineValidatedMTLS(t *testing.T) {
	chain, err := testpki.GenerateChain(testpki.Options{})
	if err != nil {
		t.Fatalf("GenerateChain() error = %v", err)
	}
	clientPKI, err := cryptocore.LoadOfflinePKI(
		chain.RootPEM(),
		chain.IntermediatePEM(),
		chain.CRLPEM(),
		0,
	)
	if err != nil {
		t.Fatalf("LoadOfflinePKI() error = %v", err)
	}
	serverCert, _ := newLocalTLSCertificate(t)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	guard, err := mixnet.NewOnionReplayGuard(10, time.Minute)
	if err != nil {
		t.Fatalf("NewOnionReplayGuard() error = %v", err)
	}
	pool, err := mixnet.NewBatchPool(1, time.Second)
	if err != nil {
		t.Fatalf("NewBatchPool() error = %v", err)
	}
	node, err := mixnet.NewMixNode(mixnet.MixNodeConfig{
		PrivateKey:        key,
		AllowedDeadDrops:  []string{"smtps://drop.example.test:465/pull"},
		ReplayGuard:       guard,
		BatchPool:         pool,
		BatchPollInterval: time.Millisecond,
		Forwarder:         testRelayForwarder{},
		Quarantine:        testRelayQuarantine{},
	})
	if err != nil {
		t.Fatalf("NewMixNode() error = %v", err)
	}
	processor := testReceiverProcessor{}
	config := PrivateRelayReceiverConfig{
		Domain:          "localhost",
		Recipient:       "relay@routes.example.test",
		TLSMode:         TLSImplicit,
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{serverCert}},
		ClientPKI:       clientPKI,
		MaxMessageBytes: 1 << 20,
		ReadTimeout:     time.Second,
		WriteTimeout:    time.Second,
		Processor:       node,
		Quarantine:      processor,
	}
	server, err := NewPrivateRelaySMTPServer(config)
	if err != nil {
		t.Fatalf("NewPrivateRelaySMTPServer() error = %v", err)
	}
	if server.TLSConfig.ClientAuth != tls.RequireAnyClientCert || server.TLSConfig.VerifyConnection == nil {
		t.Fatal("SMTP server did not enforce an offline-validated client certificate")
	}
	validClientChain := tls.ConnectionState{PeerCertificates: []*x509.Certificate{
		chain.LeafCertificate, chain.IntermediateCertificate,
	}}
	if err := server.TLSConfig.VerifyConnection(validClientChain); err != nil {
		t.Fatalf("offline verifier rejected a valid client chain: %v", err)
	}
	revokedChain, err := testpki.GenerateRevokedChain(time.Now())
	if err != nil {
		t.Fatalf("GenerateRevokedChain() error = %v", err)
	}
	revokedPKI, err := cryptocore.LoadOfflinePKI(
		revokedChain.RootPEM(),
		revokedChain.IntermediatePEM(),
		revokedChain.CRLPEM(),
		0,
	)
	if err != nil {
		t.Fatalf("LoadOfflinePKI(revoked) error = %v", err)
	}
	config.ClientPKI = revokedPKI
	revokedServer, err := NewPrivateRelaySMTPServer(config)
	if err != nil {
		t.Fatalf("NewPrivateRelaySMTPServer(revoked PKI) error = %v", err)
	}
	revokedClientChain := tls.ConnectionState{PeerCertificates: []*x509.Certificate{
		revokedChain.LeafCertificate, revokedChain.IntermediateCertificate,
	}}
	if err := revokedServer.TLSConfig.VerifyConnection(revokedClientChain); !errors.Is(err, cryptocore.ErrRevokedCertificate) {
		t.Fatalf("offline verifier error = %v, want revoked certificate rejection", err)
	}
	config.ClientPKI = nil
	if _, err := NewPrivateRelaySMTPServer(config); err == nil {
		t.Fatal("NewPrivateRelaySMTPServer() accepted a missing offline PKI verifier")
	}
}

type recordingDeadDropStore struct {
	packet    []byte
	expiresAt time.Time
}

func (s *recordingDeadDropStore) StoreDeadDrop(_ context.Context, packet []byte, expiresAt time.Time) (int64, error) {
	s.packet = append([]byte(nil), packet...)
	s.expiresAt = expiresAt
	return 1, nil
}

type testRelayForwarder struct{}

func (testRelayForwarder) SendToNextHop(context.Context, string, []byte) error {
	return nil
}

type testRelayQuarantine struct{}

func (testRelayQuarantine) QuarantineRelay(context.Context, []byte, error) error {
	return nil
}

type testReceiverProcessor struct{}

func (testReceiverProcessor) ProcessBroadcast(context.Context, framing.Envelope, cryptocore.BroadcastSignature, []byte) error {
	return errors.New("unexpected broadcast processing")
}

func (testReceiverProcessor) QuarantineBroadcast(context.Context, []byte, error) error {
	return nil
}
