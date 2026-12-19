package integration

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/william6789123/tacmail/internal/app"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/mailclient"
	"github.com/william6789123/tacmail/internal/node"
	"github.com/william6789123/tacmail/internal/provisioning"
	"github.com/william6789123/tacmail/internal/storage"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

func TestMailboxSMTPFailoverAndIMAPProcessorEndToEnd(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	chain, err := testpki.GenerateChain(testpki.Options{})
	if err != nil {
		t.Fatalf("GenerateChain() error = %v", err)
	}
	offlinePKI, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots:              []*x509.Certificate{chain.RootCertificate},
		Intermediates:      []*x509.Certificate{chain.IntermediateCertificate},
		CRLs:               []*x509.RevocationList{chain.RootCRL, chain.IntermediateCRL},
		ClockSkewTolerance: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewOfflinePKI() error = %v", err)
	}
	keyPair, err := cryptocore.GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("GenerateHybridKeyPair() error = %v", err)
	}
	trust, err := cryptocore.NewTrustStore(offlinePKI)
	if err != nil {
		t.Fatalf("NewTrustStore() error = %v", err)
	}
	recipient, err := trust.AddHybridKey(keyPair.Public, chain.LeafCertificate)
	if err != nil {
		t.Fatalf("AddHybridKey() error = %v", err)
	}
	provider, err := cryptocore.NewHybridProvider(
		keyPair,
		chain.ClassicalIdentity(),
		trust,
		cryptocore.Policy{RequireHybridPQC: true},
	)
	if err != nil {
		t.Fatalf("NewHybridProvider() error = %v", err)
	}
	processor, err := app.NewProcessor(
		store,
		map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider{
			cryptocore.SuiteV2HybridPQC: provider,
		},
		cryptocore.Policy{RequireHybridPQC: true},
	)
	if err != nil {
		t.Fatalf("NewProcessor() error = %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	privateEnvelope := framing.Envelope{
		MsgID:         "11111111-1111-4111-8111-111111111111",
		ThreadID:      "private-thread",
		Track:         framing.TrackPrivateRelay,
		CipherSuiteID: framing.CipherSuiteV2HybridPQC,
		Seq:           1,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
		SenderID:      "node-a",
		Body:          []byte("private tunnel payload"),
	}
	privatePacket, err := app.SealPrivateRelay(provider, recipient, privateEnvelope)
	if err != nil {
		t.Fatalf("SealPrivateRelay() error = %v", err)
	}
	cms, err := mailclient.EncryptPrivateTunnelCMS(
		privatePacket,
		[]*x509.Certificate{chain.LeafCertificate},
		offlinePKI,
	)
	clear(privatePacket)
	if err != nil {
		t.Fatalf("EncryptPrivateTunnelCMS() error = %v", err)
	}
	privateMessage := rawSMIMEMessage(
		"node-a@example.test",
		"node-b@example.test",
		`application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"`,
		"base64",
		[]byte(base64.StdEncoding.EncodeToString(cms)),
	)
	clear(cms)

	publicEnvelope := framing.Envelope{
		MsgID:         "22222222-2222-4222-8222-222222222222",
		ThreadID:      "policy-thread",
		Track:         framing.TrackPublicBroadcast,
		CipherSuiteID: framing.CipherSuiteV2HybridPQC,
		Seq:           1,
		CreatedAt:     now,
		ExpiresAt:     now.Add(24 * time.Hour),
		SenderID:      "authority-a",
		Body:          []byte("verified public policy"),
	}
	signingBytes, err := app.BroadcastSigningBytes(publicEnvelope)
	if err != nil {
		t.Fatalf("BroadcastSigningBytes() error = %v", err)
	}
	publicSignature, err := provider.SignBroadcast(signingBytes)
	if err != nil {
		t.Fatalf("SignBroadcast() error = %v", err)
	}
	serializedEnvelope, err := publicEnvelope.Marshal()
	if err != nil {
		t.Fatalf("Envelope.Marshal() error = %v", err)
	}
	contentType, signedBody, err := cryptocore.BuildBroadcastMIME(serializedEnvelope, publicSignature)
	if err != nil {
		t.Fatalf("BuildBroadcastMIME() error = %v", err)
	}
	publicMessage := rawSMIMEMessage(
		"authority-a@example.test",
		"node-b@example.test",
		contentType,
		"",
		signedBody,
	)

	mailboxServer, err := newMemoryMailboxServer(t)
	if err != nil {
		t.Fatalf("newMemoryMailboxServer() error = %v", err)
	}
	defer mailboxServer.close()
	mailboxServer.addLogin("node-b-user", "imap-app-password")
	mailboxServer.append("Shared/Procurement", []byte(
		"From: person@example.test\r\nTo: node-b@example.test\r\n"+
			"Subject: ordinary mail\r\nContent-Type: text/plain\r\n\r\nnot a channel message\r\n",
	))

	smtpTransport := &memorySMTPTransport{
		server: mailboxServer,
		fail:   map[string]bool{"primary_gmail": true},
	}
	accounts := []mailclient.Account{
		testMailboxAccount("primary_gmail", "node-a@example.test", "smtp-a.invalid:465", mailclient.TLSImplicit),
		testMailboxAccount("backup_outlook", "node-a@example.test", "smtp-b.invalid:587", mailclient.TLSStartTLS),
	}
	manager, err := mailclient.NewMultiAccountManager(accounts, smtpTransport, mailclient.ManagerOptions{
		CircuitOpenFor:     time.Hour,
		AllowPrivateTunnel: true,
		DailyQuotaStore:    store,
	})
	if err != nil {
		t.Fatalf("NewMultiAccountManager() error = %v", err)
	}

	if _, err := store.EnqueueMail(ctx,
		privateEnvelope.MsgID,
		framing.TrackPrivateRelay,
		privateMessage,
		now,
	); err != nil {
		t.Fatalf("EnqueueMail(private tunnel) error = %v", err)
	}
	if _, err := store.EnqueueMail(ctx,
		publicEnvelope.MsgID,
		framing.TrackPublicBroadcast,
		publicMessage,
		now,
	); err != nil {
		t.Fatalf("EnqueueMail(public broadcast) error = %v", err)
	}
	sender, err := mailclient.NewSender(store, manager, mailclient.SenderConfig{
		PollInterval: time.Millisecond,
		BatchSize:    8,
	})
	if err != nil {
		t.Fatalf("NewSender() error = %v", err)
	}
	if err := sender.ProcessDue(ctx); err != nil {
		t.Fatalf("Sender.ProcessDue() error = %v", err)
	}
	if smtpTransport.attempts["primary_gmail"] != 1 ||
		smtpTransport.attempts["backup_outlook"] != 2 {
		t.Fatalf("SMTP account attempts = %#v, want primary once and backup twice", smtpTransport.attempts)
	}
	if smtpTransport.fullMessages != 2 {
		t.Fatalf("messages accepted by memory SMTP = %d, want 2", smtpTransport.fullMessages)
	}

	decryptor, err := mailclient.NewPKCS7Decryptor(
		chain.LeafCertificate,
		chain.LeafPrivateKey,
		offlinePKI,
	)
	if err != nil {
		t.Fatalf("NewPKCS7Decryptor() error = %v", err)
	}
	handler := &mailclient.ProcessorMailHandler{
		Processor:    processor,
		CMSDecryptor: decryptor,
	}
	receiverAccount := testMailboxAccount(
		"agency_shared_mailbox",
		"node-b@example.test",
		"agency-smtp.invalid:465",
		mailclient.TLSImplicit,
	)
	receiverAccount.Username = "node-b-user"
	receiverAccount.Password = "imap-app-password"
	receiverAccount.IMAPMailbox = "Shared/Procurement"
	receiverAccount.IMAPHostPort = mailboxServer.address
	receiverAccount.IMAPTLSConfig = mailboxServer.clientTLS
	poller, err := mailclient.NewIMAPPoller(
		[]mailclient.Account{receiverAccount},
		store,
		handler,
		mailclient.IMAPPollerOptions{PollInterval: time.Millisecond},
	)
	if err != nil {
		t.Fatalf("NewIMAPPoller() error = %v", err)
	}
	if err := poller.PollOnce(ctx); err != nil {
		t.Fatalf("IMAPPoller.PollOnce() error = %v", err)
	}

	for _, check := range []struct {
		id   framing.UUID
		body string
	}{
		{privateEnvelope.MsgID, "private tunnel payload"},
		{publicEnvelope.MsgID, "verified public policy"},
	} {
		message, err := store.GetMessage(ctx, check.id)
		if err != nil {
			t.Fatalf("GetMessage(%s) error = %v", check.id, err)
		}
		if string(message.Envelope.Body) != check.body {
			t.Fatalf("message %s body = %q, want %q", check.id, message.Envelope.Body, check.body)
		}
	}
	lastUID, err := store.GetIMAPLastUID(ctx, receiverAccount.ID, receiverAccount.IMAPMailbox)
	if err != nil || lastUID != 3 {
		t.Fatalf("GetIMAPLastUID() = (%d, %v), want (3, nil)", lastUID, err)
	}
	if mailboxServer.fullFetches[1] != 0 || mailboxServer.fullFetches[2] == 0 || mailboxServer.fullFetches[3] == 0 {
		t.Fatalf("IMAP full-body fetches = %#v, ordinary mail should not be downloaded", mailboxServer.fullFetches)
	}
	if err := poller.PollOnce(ctx); err != nil {
		t.Fatalf("second IMAPPoller.PollOnce() error = %v", err)
	}
	messages, err := store.ListMessages(ctx, 10)
	if err != nil || len(messages) != 2 {
		t.Fatalf("ListMessages() = (%d, %v), want exactly two verified messages", len(messages), err)
	}
}

func TestNodeRuntimeMailboxSelfTestIsSignedSentAndReceived(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := storage.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mailboxServer, err := newMemoryMailboxServer(t)
	if err != nil {
		t.Fatalf("newMemoryMailboxServer() error = %v", err)
	}
	defer mailboxServer.close()
	mailboxServer.addLogin("primary-user", "primary-app-password")
	mailboxServer.addLogin("backup-user", "backup-app-password")
	mailboxServer.append("INBOX", []byte(
		"From: person@example.test\r\nTo: self@example.test\r\n"+
			"Subject: ordinary mail\r\nContent-Type: text/plain\r\n\r\nnot a channel message\r\n",
	))
	mailboxServer.append("Backup/Inbox", []byte(
		"From: person@example.test\r\nTo: self@example.test\r\n"+
			"Subject: ordinary mail\r\nContent-Type: text/plain\r\n\r\nnot a channel message\r\n",
	))
	mailboxServer.mu.Lock()
	mailboxServer.addressBook["self@example.test"] = "INBOX"
	mailboxServer.mu.Unlock()
	smtpTransport := &memorySMTPTransport{
		server: mailboxServer,
		fail:   map[string]bool{"primary_gmail": true},
	}
	bundle := makeMailboxTestBundle(t)
	runtime, err := node.NewRuntime(bundle, node.RuntimeConfig{
		Store:             store,
		MailSMTPTransport: smtpTransport,
	})
	if err != nil {
		t.Fatalf("node.NewRuntime() error = %v", err)
	}
	accounts := []mailclient.Account{
		testMailboxAccount("primary_gmail", "self@example.test", "smtp-a.invalid:465", mailclient.TLSImplicit),
		testMailboxAccount("backup_outlook", "self@example.test", "smtp-b.invalid:587", mailclient.TLSStartTLS),
	}
	accounts[0].Username = "primary-user"
	accounts[0].Password = "primary-app-password"
	accounts[0].IMAPHostPort = mailboxServer.address
	accounts[0].IMAPMailbox = "INBOX"
	accounts[0].IMAPTLSConfig = mailboxServer.clientTLS
	accounts[1].Username = "backup-user"
	accounts[1].Password = "backup-app-password"
	accounts[1].IMAPHostPort = mailboxServer.address
	accounts[1].IMAPMailbox = "Backup/Inbox"
	accounts[1].IMAPTLSConfig = mailboxServer.clientTLS
	if err := runtime.ConfigureMailboxes(accounts, mailclient.DefaultChannelPolicy()); err != nil {
		t.Fatalf("ConfigureMailboxes() error = %v", err)
	}
	messageID, err := runtime.QueueMailboxTest(ctx, "primary_gmail")
	if err != nil {
		t.Fatalf("QueueMailboxTest() error = %v", err)
	}
	runResult := make(chan error, 1)
	go func() { runResult <- runtime.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-runResult:
			if err != nil {
				t.Errorf("Runtime.Run() error = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("runtime did not stop after cancellation")
		}
	}()

	var sent bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		items, listErr := store.ListOutbox(ctx, 10)
		if listErr != nil {
			t.Fatalf("ListOutbox() error = %v", listErr)
		}
		for _, item := range items {
			if string(item.MsgID) == messageID && item.Status == storage.OutboxSent {
				sent = true
				break
			}
		}
		if sent {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sent {
		t.Fatal("signed mailbox test message was not accepted by SMTP failover")
	}
	if attempts := smtpTransport.attemptCounts(); attempts["primary_gmail"] != 1 ||
		attempts["backup_outlook"] != 1 {
		t.Fatalf("SMTP failover attempts = %#v", attempts)
	}
	if err := runtime.PollMailbox(ctx); err != nil {
		t.Fatalf("PollMailbox() error = %v", err)
	}
	message, err := store.GetMessage(ctx, framing.UUID(messageID))
	if err != nil {
		t.Fatalf("GetMessage(received test) error = %v", err)
	}
	if !strings.HasPrefix(message.Envelope.ThreadID, "mail-test:") ||
		!strings.Contains(string(message.Envelope.Body), "TACMAIL_MAIL_TEST") {
		t.Fatal("received message was not the signed mailbox test envelope")
	}
}

func TestNodeRuntimeG2GMailboxUsesCMSAndHybridVerification(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := storage.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	bundle := makeMailboxTestBundle(t)
	recipientCertificate := parseBundleRecipientCertificate(t, bundle.TrustStore[0].SignerCertPEM)
	recipientAddress := recipientCertificate.EmailAddresses[0]
	mailboxServer, err := newMemoryMailboxServer(t)
	if err != nil {
		t.Fatalf("newMemoryMailboxServer() error = %v", err)
	}
	defer mailboxServer.close()
	mailboxServer.addLogin("primary-user", "primary-app-password")
	mailboxServer.addLogin("backup-user", "backup-app-password")
	mailboxServer.append("INBOX", []byte(
		"From: person@example.test\r\nTo: "+recipientAddress+"\r\n"+
			"Subject: ordinary mail\r\nContent-Type: text/plain\r\n\r\nnot a channel message\r\n",
	))
	mailboxServer.append("Backup/Inbox", []byte(
		"From: person@example.test\r\nTo: "+recipientAddress+"\r\n"+
			"Subject: ordinary mail\r\nContent-Type: text/plain\r\n\r\nnot a channel message\r\n",
	))
	mailboxServer.mu.Lock()
	mailboxServer.addressBook[strings.ToLower(recipientAddress)] = "INBOX"
	mailboxServer.mu.Unlock()
	smtpTransport := &memorySMTPTransport{
		server: mailboxServer,
		fail:   map[string]bool{"primary_gmail": true},
	}
	runtime, err := node.NewRuntime(bundle, node.RuntimeConfig{
		Store:             store,
		MailSMTPTransport: smtpTransport,
	})
	if err != nil {
		t.Fatalf("node.NewRuntime() error = %v", err)
	}
	accounts := []mailclient.Account{
		testMailboxAccount("primary_gmail", "sender@example.test", "smtp-a.invalid:465", mailclient.TLSImplicit),
		testMailboxAccount("backup_outlook", "sender@example.test", "smtp-b.invalid:587", mailclient.TLSStartTLS),
	}
	accounts[0].Username = "primary-user"
	accounts[0].Password = "primary-app-password"
	accounts[0].IMAPHostPort = mailboxServer.address
	accounts[0].IMAPMailbox = "INBOX"
	accounts[0].IMAPTLSConfig = mailboxServer.clientTLS
	accounts[1].Username = "backup-user"
	accounts[1].Password = "backup-app-password"
	accounts[1].IMAPHostPort = mailboxServer.address
	accounts[1].IMAPMailbox = "Backup/Inbox"
	accounts[1].IMAPTLSConfig = mailboxServer.clientTLS
	policy := mailclient.ChannelPolicy{
		G2GDelivery:    mailclient.G2GDeliveryMailbox,
		G2GProtection:  mailclient.PrivateTunnelCMS,
		BroadcastSMIME: mailclient.BroadcastHybridClearSigned,
	}
	if err := runtime.ConfigureMailboxes(accounts, policy); err != nil {
		t.Fatalf("ConfigureMailboxes() error = %v", err)
	}
	messageID, err := runtime.QueueG2GMail(
		ctx,
		"gov-02",
		[]byte("private tunnel integration payload"),
		mailclient.PrivateTunnelCMS,
	)
	if err != nil {
		t.Fatalf("QueueG2GMail() error = %v", err)
	}
	runResult := make(chan error, 1)
	go func() { runResult <- runtime.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-runResult:
			if err != nil {
				t.Errorf("Runtime.Run() error = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("runtime did not stop after cancellation")
		}
	}()

	waitForMailOutboxStatus(t, ctx, store, messageID, storage.OutboxSent)
	if attempts := smtpTransport.attemptCounts(); attempts["primary_gmail"] != 1 ||
		attempts["backup_outlook"] != 1 {
		t.Fatalf("SMTP failover attempts = %#v", attempts)
	}
	if err := runtime.PollMailbox(ctx); err != nil {
		t.Fatalf("PollMailbox() error = %v", err)
	}
	message, err := store.GetMessage(ctx, framing.UUID(messageID))
	if err != nil {
		t.Fatalf("GetMessage(received G2G) error = %v", err)
	}
	if message.Envelope.Track != framing.TrackPrivateRelay ||
		string(message.Envelope.Body) != "private tunnel integration payload" {
		t.Fatalf("received private envelope = (%q, %q)", message.Envelope.Track, message.Envelope.Body)
	}
}

func TestPrivateTunnelMailboxDeliveryRequiresMetadataExposureOptIn(t *testing.T) {
	account := testMailboxAccount("primary", "node-a@example.test", "smtp.invalid:465", mailclient.TLSImplicit)
	manager, err := mailclient.NewMultiAccountManager(
		[]mailclient.Account{account},
		mailclient.SMTPTransportFunc(func(context.Context, mailclient.Account, string, []string, []byte) error {
			t.Fatal("SMTP transport must not be called without explicit private tunnel opt-in")
			return nil
		}),
		mailclient.ManagerOptions{},
	)
	if err != nil {
		t.Fatalf("NewMultiAccountManager() error = %v", err)
	}
	err = manager.SendMail(context.Background(), framing.TrackPrivateRelay, []byte("not sent"))
	if !errors.Is(err, mailclient.ErrPrivateTunnelDisabled) {
		t.Fatalf("SendMail(private tunnel) error = %v, want explicit metadata-exposure opt-in error", err)
	}
}

func TestIMAPPollerQuarantinesOversizedChannelWithoutFetchingBody(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	server, err := newMemoryMailboxServer(t)
	if err != nil {
		t.Fatalf("newMemoryMailboxServer() error = %v", err)
	}
	defer server.close()
	server.addLogin("receiver-user", "receiver-app-password")
	server.append("Shared/Inbox", []byte(
		"From: sender@example.test\r\nTo: receiver@example.test\r\n"+
			"X-Resil-Channel: 1\r\nX-Resil-Track: public_broadcast\r\n"+
			"Content-Type: multipart/signed; boundary=example\r\n\r\n"+
			strings.Repeat("x", 4096),
	))
	account := testMailboxAccount("shared-mailbox", "receiver@example.test", "smtp.test:465", mailclient.TLSImplicit)
	account.Username = "receiver-user"
	account.Password = "receiver-app-password"
	account.IMAPHostPort = server.address
	account.IMAPMailbox = "Shared/Inbox"
	account.IMAPTLSConfig = server.clientTLS
	handler := &recordingMailProcessor{}
	poller, err := mailclient.NewIMAPPoller(
		[]mailclient.Account{account},
		store,
		handler,
		mailclient.IMAPPollerOptions{MaxMessageBytes: 1024, MaxHeaderBytes: 4096},
	)
	if err != nil {
		t.Fatalf("NewIMAPPoller() error = %v", err)
	}
	if err := poller.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce() error = %v", err)
	}
	if handler.quarantined != 1 || handler.processed != 0 {
		t.Fatalf("handler calls = (processed %d, quarantined %d), want (0, 1)", handler.processed, handler.quarantined)
	}
	if server.fullFetches[1] != 0 {
		t.Fatalf("oversized message full fetch count = %d, want 0", server.fullFetches[1])
	}
	if lastUID, err := store.GetIMAPLastUID(ctx, account.ID, account.IMAPMailbox); err != nil || lastUID != 1 {
		t.Fatalf("GetIMAPLastUID() = (%d, %v), want (1, nil)", lastUID, err)
	}
}

type memorySMTPTransport struct {
	server       *memoryMailboxServer
	fail         map[string]bool
	attempts     map[string]int
	fullMessages int
	mu           sync.Mutex
}

func (s *memorySMTPTransport) attemptCounts() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make(map[string]int, len(s.attempts))
	for accountID, attempts := range s.attempts {
		result[accountID] = attempts
	}
	return result
}

func waitForMailOutboxStatus(
	t *testing.T,
	ctx context.Context,
	store *storage.Store,
	messageID string,
	want storage.OutboxStatus,
) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		items, err := store.ListOutbox(ctx, 10)
		if err != nil {
			t.Fatalf("ListOutbox() error = %v", err)
		}
		for _, item := range items {
			if string(item.MsgID) == messageID && item.Status == want {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("outbox item %s did not reach status %s", messageID, want)
}

func parseBundleRecipientCertificate(t *testing.T, encoded string) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("bundle trust entry does not contain one certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate() error = %v", err)
	}
	if len(certificate.EmailAddresses) == 0 {
		t.Fatal("bundle recipient certificate has no email address")
	}
	return certificate
}

type recordingMailProcessor struct {
	processed   int
	quarantined int
}

func (p *recordingMailProcessor) ProcessMail(context.Context, string, string, []byte) error {
	p.processed++
	return nil
}

func (p *recordingMailProcessor) QuarantineMail(context.Context, string, string, []byte, error) error {
	p.quarantined++
	return nil
}

func (s *memorySMTPTransport) Send(
	ctx context.Context,
	account mailclient.Account,
	_ string,
	recipients []string,
	message []byte,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.attempts == nil {
		s.attempts = make(map[string]int)
	}
	s.attempts[account.ID]++
	if s.fail[account.ID] {
		s.mu.Unlock()
		return errors.New("mock SMTP connection failure")
	}
	s.fullMessages++
	s.mu.Unlock()
	for _, recipient := range recipients {
		s.server.appendToAddress(recipient, message)
	}
	return nil
}

func testMailboxAccount(
	id string,
	email string,
	smtpHostPort string,
	mode mailclient.TLSMode,
) mailclient.Account {
	return mailclient.Account{
		ID:              id,
		EmailAddress:    email,
		SMTPHostPort:    smtpHostPort,
		SMTPMode:        mode,
		IMAPHostPort:    "imap.invalid:993",
		Username:        id + "-user",
		Password:        "test-app-password",
		DialTimeout:     3 * time.Second,
		DailyQuotaLimit: 10,
	}
}

func makeMailboxTestBundle(t *testing.T) provisioning.BundleV2 {
	t.Helper()
	chain, err := testpki.GenerateChain(testpki.Options{
		LeafEmailAddresses: []string{"gov-02@example.test"},
	})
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
	localMixnetKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Generate local mixnet key: %v", err)
	}
	nodes := []provisioning.MixNode{{
		NodeID:          "gov-01",
		Address:         "gov-01.invalid:465",
		Recipient:       "relay-gov-01@routes.invalid",
		X25519PublicB64: base64.StdEncoding.EncodeToString(localMixnetKey.PublicKey().Bytes()),
	}}
	for index := 1; index <= 3; index++ {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("Generate remote mixnet key: %v", err)
		}
		nodes = append(nodes, provisioning.MixNode{
			NodeID:          fmt.Sprintf("mix-%d", index),
			Address:         fmt.Sprintf("mix-%d.invalid:465", index),
			Recipient:       fmt.Sprintf("relay-mix-%d@routes.invalid", index),
			X25519PublicB64: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		})
	}
	return provisioning.BundleV2{
		Version: provisioning.BundleVersion,
		NodeID:  "gov-01",
		Classical: provisioning.ClassicalBundle{
			UserCertPEM:   string(certPEM),
			UserKeyPEM:    string(keyPEM),
			CABundlePEM:   string(caBundle),
			InitialCRLPEM: string(chain.CRLPEM()),
		},
		PQCIdentity:      identity,
		MixnetPrivateB64: base64.StdEncoding.EncodeToString(localMixnetKey.Bytes()),
		TrustStore: []provisioning.TrustEntry{{
			NodeID:        "gov-02",
			Fingerprint:   fingerprint,
			PublicKey:     publicKey,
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
			MinCipherSuite:          string(cryptocore.SuiteV2HybridPQC),
			AllowedSuites:           []string{string(cryptocore.SuiteV2HybridPQC)},
			ClockSkewSeconds:        120,
			DefaultCoverTrafficMode: "standard",
		},
		Uplinks: []provisioning.Uplink{{
			ID: "primary", Address: "relay.invalid:465", Transport: "smtps-465", RouteDomain: "routes.invalid",
		}},
	}
}

func rawSMIMEMessage(from, to, contentType, transferEncoding string, body []byte) []byte {
	var message bytes.Buffer
	fmt.Fprintf(&message, "From: <%s>\r\n", from)
	fmt.Fprintf(&message, "To: <%s>\r\n", to)
	message.WriteString("Subject: TACMAIL test message\r\n")
	message.WriteString("MIME-Version: 1.0\r\n")
	fmt.Fprintf(&message, "Content-Type: %s\r\n", contentType)
	if transferEncoding != "" {
		fmt.Fprintf(&message, "Content-Transfer-Encoding: %s\r\n", transferEncoding)
	}
	message.WriteString("\r\n")
	message.Write(body)
	if len(body) == 0 || body[len(body)-1] != '\n' {
		message.WriteString("\r\n")
	}
	return message.Bytes()
}

type memoryIMAPMessage struct {
	uid imap.UID
	raw []byte
}

type memoryMailboxServer struct {
	address     string
	clientTLS   *tls.Config
	server      *imapserver.Server
	listener    net.Listener
	mu          sync.Mutex
	logins      map[string]string
	mailboxes   map[string][]memoryIMAPMessage
	addressBook map[string]string
	fullFetches map[imap.UID]int
	nextUID     imap.UID
}

func newMemoryMailboxServer(t *testing.T) (*memoryMailboxServer, error) {
	t.Helper()
	certificate, rootPool, err := makeMailboxTLSCertificate()
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	server := &memoryMailboxServer{
		address:     listener.Addr().String(),
		clientTLS:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: rootPool, ServerName: "localhost"},
		listener:    tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}),
		logins:      make(map[string]string),
		mailboxes:   make(map[string][]memoryIMAPMessage),
		addressBook: map[string]string{"node-b@example.test": "Shared/Procurement"},
		fullFetches: make(map[imap.UID]int),
		nextUID:     1,
	}
	server.server = imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return &memoryIMAPSession{server: server}, nil, nil
		},
	})
	go func() { _ = server.server.Serve(server.listener) }()
	return server, nil
}

func (s *memoryMailboxServer) close() {
	if s.server != nil {
		_ = s.server.Close()
	}
}

func (s *memoryMailboxServer) addLogin(username, password string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logins[username] = password
}

func (s *memoryMailboxServer) appendToAddress(address string, raw []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mailbox := s.addressBook[strings.ToLower(address)]
	s.appendLocked(mailbox, raw)
}

func (s *memoryMailboxServer) append(mailbox string, raw []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendLocked(mailbox, raw)
}

func (s *memoryMailboxServer) appendLocked(mailbox string, raw []byte) {
	s.mailboxes[mailbox] = append(s.mailboxes[mailbox], memoryIMAPMessage{
		uid: s.nextUID,
		raw: append([]byte(nil), raw...),
	})
	s.nextUID++
}

type memoryIMAPSession struct {
	server   *memoryMailboxServer
	username string
	mailbox  string
}

func (s *memoryIMAPSession) Close() error { return nil }

func (s *memoryIMAPSession) Login(username, password string) error {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	if s.server.logins[username] != password {
		return imapserver.ErrAuthFailed
	}
	s.username = username
	return nil
}

func (s *memoryIMAPSession) Select(mailbox string, _ *imap.SelectOptions) (*imap.SelectData, error) {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	messages, ok := s.server.mailboxes[mailbox]
	if !ok {
		return nil, errors.New("mailbox not found")
	}
	s.mailbox = mailbox
	return &imap.SelectData{
		NumMessages: uint32(len(messages)),
		UIDValidity: 1,
		UIDNext:     s.server.nextUID,
		ReadOnly:    true,
	}, nil
}

func (*memoryIMAPSession) Create(string, *imap.CreateOptions) error { return errors.New("unsupported") }
func (*memoryIMAPSession) Delete(string) error                      { return errors.New("unsupported") }
func (*memoryIMAPSession) Rename(string, string, *imap.RenameOptions) error {
	return errors.New("unsupported")
}
func (*memoryIMAPSession) Subscribe(string) error   { return nil }
func (*memoryIMAPSession) Unsubscribe(string) error { return nil }
func (*memoryIMAPSession) List(*imapserver.ListWriter, string, []string, *imap.ListOptions) error {
	return nil
}
func (*memoryIMAPSession) Status(mailbox string, _ *imap.StatusOptions) (*imap.StatusData, error) {
	return &imap.StatusData{Mailbox: mailbox}, nil
}
func (*memoryIMAPSession) Append(string, imap.LiteralReader, *imap.AppendOptions) (*imap.AppendData, error) {
	return nil, errors.New("unsupported")
}
func (*memoryIMAPSession) Poll(*imapserver.UpdateWriter, bool) error { return nil }
func (*memoryIMAPSession) Idle(_ *imapserver.UpdateWriter, stop <-chan struct{}) error {
	<-stop
	return nil
}
func (*memoryIMAPSession) Unselect() error { return nil }
func (*memoryIMAPSession) Expunge(*imapserver.ExpungeWriter, *imap.UIDSet) error {
	return errors.New("unsupported")
}
func (s *memoryIMAPSession) Search(
	kind imapserver.NumKind,
	criteria *imap.SearchCriteria,
	_ *imap.SearchOptions,
) (*imap.SearchData, error) {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	messages := s.server.mailboxes[s.mailbox]
	var sequences []uint32
	var uids []imap.UID
	for index, message := range messages {
		if criteria != nil && len(criteria.UID) > 0 {
			matches := false
			for _, set := range criteria.UID {
				if set.Contains(message.uid) {
					matches = true
					break
				}
			}
			if !matches {
				continue
			}
		}
		sequences = append(sequences, uint32(index+1))
		uids = append(uids, message.uid)
	}
	if kind == imapserver.NumKindUID {
		return &imap.SearchData{All: imap.UIDSetNum(uids...)}, nil
	}
	return &imap.SearchData{All: imap.SeqSetNum(sequences...)}, nil
}

func (s *memoryIMAPSession) Fetch(
	writer *imapserver.FetchWriter,
	numSet imap.NumSet,
	options *imap.FetchOptions,
) error {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	messages := s.server.mailboxes[s.mailbox]
	uidSet, isUID := numSet.(imap.UIDSet)
	seqSet, isSeq := numSet.(imap.SeqSet)
	if !isUID && !isSeq {
		return errors.New("unsupported number set")
	}
	for index, message := range messages {
		if (isUID && !uidSet.Contains(message.uid)) ||
			(isSeq && !seqSet.Contains(uint32(index+1))) {
			continue
		}
		response := writer.CreateMessage(uint32(index + 1))
		if options.UID {
			response.WriteUID(message.uid)
		}
		if options.RFC822Size {
			response.WriteRFC822Size(int64(len(message.raw)))
		}
		for _, section := range options.BodySection {
			body := message.raw
			if section.Specifier == imap.PartSpecifierHeader && len(section.HeaderFields) > 0 {
				var err error
				body, err = selectedHeaders(message.raw, section.HeaderFields)
				if err != nil {
					return err
				}
			}
			if section.Specifier == "" {
				s.server.fullFetches[message.uid]++
			}
			part := response.WriteBodySection(section, int64(len(body)))
			if _, err := part.Write(body); err != nil {
				return err
			}
			if err := part.Close(); err != nil {
				return err
			}
		}
		if err := response.Close(); err != nil {
			return err
		}
	}
	return nil
}

func (*memoryIMAPSession) Store(*imapserver.FetchWriter, imap.NumSet, *imap.StoreFlags, *imap.StoreOptions) error {
	return errors.New("unsupported")
}

func (s *memoryIMAPSession) Copy(imap.NumSet, string) (*imap.CopyData, error) {
	return nil, errors.New("unsupported")
}

var _ imapserver.Session = (*memoryIMAPSession)(nil)

func selectedHeaders(raw []byte, fields []string) ([]byte, error) {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	var result bytes.Buffer
	header := textproto.MIMEHeader(message.Header)
	for _, field := range fields {
		for _, value := range header.Values(field) {
			fmt.Fprintf(&result, "%s: %s\r\n", textproto.CanonicalMIMEHeaderKey(field), value)
		}
	}
	result.WriteString("\r\n")
	return result.Bytes(), nil
}

func makeMailboxTLSCertificate() (tls.Certificate, *x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pair := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        certificate,
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	return pair, roots, nil
}
