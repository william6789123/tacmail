package transport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/mail"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-smtp"
	appcore "github.com/william6789123/tacmail/internal/app"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/storage"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

func TestBroadcastSenderBuildsDKIMAndClearSignedMessage(t *testing.T) {
	provider := newClassicalTestProvider(t)
	envelope, signature := signedTestEnvelope(t, provider, "88888888-8888-4888-8888-888888888888", 1, nil)
	dkimPublic, dkimPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sender := newTestSender(t, provider, "127.0.0.1:587", TLSStartTLS, nil, dkimPrivate)

	message, err := sender.BuildMessage(envelope, signature)
	if err != nil {
		t.Fatal(err)
	}
	parsedMessage, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	for _, header := range []string{"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "DKIM-Signature"} {
		if parsedMessage.Header.Get(header) == "" {
			t.Errorf("missing RFC 5322 header %q", header)
		}
	}
	contentType := parsedMessage.Header.Get("Content-Type")
	body, err := io.ReadAll(parsedMessage.Body)
	if err != nil {
		t.Fatal(err)
	}
	signedContent, parsedSignature, err := cryptocore.ParseBroadcastMIME(contentType, body)
	if err != nil {
		t.Fatalf("ParseBroadcastMIME() error = %v", err)
	}
	expectedContent, err := envelope.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signedContent, expectedContent) || parsedSignature.CipherSuiteID != signature.CipherSuiteID {
		t.Fatal("message does not contain the signed envelope and S/MIME signature")
	}
	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(message), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) {
			if name != "test._domainkey.example.test" {
				return nil, fmt.Errorf("unexpected DKIM lookup %q", name)
			}
			return []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(dkimPublic)}, nil
		},
	})
	if err != nil {
		t.Fatalf("VerifyWithOptions() error = %v", err)
	}
	if len(verifications) != 1 || verifications[0].Err != nil {
		t.Fatalf("DKIM verifications = %+v, want one valid signature", verifications)
	}
}

func TestSingleRelaySMTPDeliveryOverStartTLS(t *testing.T) {
	provider := newClassicalTestProvider(t)
	store, err := storage.Open(context.Background(), filepath.Join(t.TempDir(), "transport.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	processor, err := appcore.NewProcessor(
		store,
		map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider{provider.CipherSuite(): provider},
		cryptocore.Policy{},
	)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, roots := newLocalTLSCertificate(t)
	server, err := NewBroadcastSMTPServer(BroadcastReceiverConfig{
		Domain:          "localhost",
		Recipient:       "announcements@example.test",
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{serverCert}},
		MaxMessageBytes: 1 << 20,
		ReadTimeout:     3 * time.Second,
		WriteTimeout:    3 * time.Second,
		Processor:       processor,
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.Serve(listener)
	}()
	defer func() {
		_ = server.Close()
		if err := <-serverErr; err != nil {
			t.Errorf("SMTP server: %v", err)
		}
	}()

	_, dkimPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sender := &BroadcastSender{
		config: testSenderConfig(
			listener.Addr().String(),
			TLSStartTLS,
			&tls.Config{RootCAs: roots, ServerName: "localhost"},
			dkimPrivate,
		),
		provider: provider,
	}
	envelope, signature := signedTestEnvelope(t, provider, "99999999-9999-4999-8999-999999999999", 1, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sender.Send(ctx, envelope, signature); err != nil {
		t.Fatalf("Send() error = %v", err)
	}
	stored, err := store.GetMessage(ctx, envelope.MsgID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Envelope.MsgID != envelope.MsgID {
		t.Fatalf("stored message ID = %s, want %s", stored.Envelope.MsgID, envelope.MsgID)
	}
}

func TestReceiverEnforcesSizeAndTLSConfiguration(t *testing.T) {
	session := &broadcastSession{maxMessageBytes: 4}
	err := session.Data(strings.NewReader("message"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 552 {
		t.Fatalf("Data(oversized) error = %v, want SMTP 552", err)
	}
	err = session.Data(errorReader{err: smtp.ErrDataTooLarge})
	if !errors.As(err, &smtpErr) || smtpErr.Code != 552 {
		t.Fatalf("Data(transport size limit) error = %v, want SMTP 552", err)
	}
	if _, err := NewBroadcastSMTPServer(BroadcastReceiverConfig{
		Recipient:       "announcements@example.test",
		MaxMessageBytes: 1024,
		ReadTimeout:     time.Second,
		WriteTimeout:    time.Second,
		Processor:       &recordingProcessor{},
	}); err == nil {
		t.Fatal("NewBroadcastSMTPServer() accepted a receiver without TLS")
	}
}

func TestSenderRejectsPlaintextPortAndUnverifiedTLS(t *testing.T) {
	provider := newClassicalTestProvider(t)
	_, dkimPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := testSenderConfig("relay.example.test:25", TLSStartTLS, nil, dkimPrivate)
	if _, err := NewBroadcastSender(config, provider); err == nil {
		t.Fatal("NewBroadcastSender() accepted port 25")
	}
	config = testSenderConfig(
		"relay.example.test:587",
		TLSStartTLS,
		&tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- verify the constructor rejects this configuration.
		dkimPrivate,
	)
	if _, err := NewBroadcastSender(config, provider); err == nil {
		t.Fatal("NewBroadcastSender() accepted disabled TLS certificate verification")
	}
	config = testSenderConfig("relay.example.test:587", TLSStartTLS, nil, dkimPrivate)
	config.LocalAddr = "not-an-ip"
	if _, err := NewBroadcastSender(config, provider); err == nil {
		t.Fatal("NewBroadcastSender() accepted a non-IP local bind address")
	}
}

type recordingProcessor struct{}

func (*recordingProcessor) ProcessBroadcast(context.Context, framing.Envelope, cryptocore.BroadcastSignature, []byte) error {
	return nil
}

func (*recordingProcessor) QuarantineBroadcast(context.Context, []byte, error) error {
	return &appcore.QuarantinedError{Cause: errors.New("quarantined")}
}

type errorReader struct {
	err error
}

func (r errorReader) Read([]byte) (int, error) {
	return 0, r.err
}

func newTestSender(
	t *testing.T,
	provider cryptocore.CryptoProvider,
	address string,
	mode TLSMode,
	tlsConfig *tls.Config,
	dkimSigner crypto.Signer,
) *BroadcastSender {
	t.Helper()
	sender, err := NewBroadcastSender(testSenderConfig(address, mode, tlsConfig, dkimSigner), provider)
	if err != nil {
		t.Fatal(err)
	}
	return sender
}

func testSenderConfig(
	address string,
	mode TLSMode,
	tlsConfig *tls.Config,
	dkimSigner crypto.Signer,
) BroadcastSMTPConfig {
	return BroadcastSMTPConfig{
		RelayAddress:    address,
		TLSMode:         mode,
		TLSConfig:       tlsConfig,
		ClientName:      "localhost",
		From:            "policy@example.test",
		Recipient:       "announcements@example.test",
		Subject:         "Policy announcement",
		MessageIDDomain: "example.test",
		DKIMDomain:      "example.test",
		DKIMSelector:    "test",
		DKIMSigner:      dkimSigner,
		DialTimeout:     2 * time.Second,
		WriteTimeout:    2 * time.Second,
		MaxMessageBytes: 1 << 20,
	}
}

func newClassicalTestProvider(t *testing.T) *cryptocore.ClassicalProvider {
	t.Helper()
	chain, err := testpki.GenerateChain(testpki.Options{Now: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	pki, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots:         []*x509.Certificate{chain.RootCertificate},
		Intermediates: []*x509.Certificate{chain.IntermediateCertificate},
		CRLs:          []*x509.RevocationList{chain.RootCRL, chain.IntermediateCRL},
	})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := cryptocore.NewTrustStore(pki)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := cryptocore.NewClassicalProvider(chain.ClassicalIdentity(), trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func signedTestEnvelope(
	t *testing.T,
	provider *cryptocore.ClassicalProvider,
	id framing.UUID,
	seq uint64,
	supersedes *framing.UUID,
) (framing.Envelope, cryptocore.BroadcastSignature) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	envelope := framing.Envelope{
		MsgID:         id,
		ThreadID:      "public-policy-thread",
		Track:         framing.TrackPublicBroadcast,
		CipherSuiteID: framing.CipherSuiteV1ClassicalSMIME,
		Seq:           seq,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
		Supersedes:    supersedes,
		SenderID:      "public-authority",
		Body:          []byte("public policy content"),
	}
	signedBytes, err := envelope.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := provider.SignBroadcast(signedBytes)
	if err != nil {
		t.Fatal(err)
	}
	return envelope, signature
}

func newLocalTLSCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certificate := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privateKey,
		Leaf:        parsed,
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return certificate, roots
}
