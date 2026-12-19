package node

import (
	"bytes"
	"context"
	"crypto/ecdh"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/mail"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	appcore "github.com/william6789123/tacmail/internal/app"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/mailclient"
	"github.com/william6789123/tacmail/internal/mixnet"
	"github.com/william6789123/tacmail/internal/provisioning"
	"github.com/william6789123/tacmail/internal/relay"
	"github.com/william6789123/tacmail/internal/storage"
	"github.com/william6789123/tacmail/internal/transport"
)

var (
	ErrRuntimeUnavailable = errors.New("node: provisioned runtime is unavailable")
	ErrInvalidRecipient   = errors.New("node: recipient is not in the provisioned trust store")
	ErrInvalidMessage     = errors.New("node: private message is empty or exceeds 2048 bytes")
	ErrRuntimeAlreadySet  = errors.New("node: runtime is already active")
)

const (
	defaultBatchCapacity   = 8
	defaultBatchMeanWait   = 15 * time.Second
	defaultBatchPoll       = 250 * time.Millisecond
	defaultDeadDropTTL     = 24 * time.Hour
	defaultOutboxPoll      = time.Second
	maxPrivateMessageBytes = 2048
	maxOutboxAttempts      = 20
)

type RuntimeConfig struct {
	Store              *storage.Store
	SMTPListenAddress  string
	SMTPServerTLS      *tls.Config
	SMTPIngressTLSMode transport.TLSMode
	RequireSMTPIngress bool
	Forwarder          mixnet.RelayForwarder
	BatchCapacity      int
	BatchMeanWait      time.Duration
	BatchPollInterval  time.Duration
	DeadDropTTL        time.Duration
	OutboxPollInterval time.Duration
	MailSMTPTransport  mailclient.SMTPTransport
}

type Manager struct {
	config RuntimeConfig
	active atomic.Pointer[Runtime]
}

type Runtime struct {
	store              *storage.Store
	nodeID             string
	provider           *cryptocore.HybridProvider
	processor          *appcore.Processor
	mixNode            *mixnet.MixNode
	forwarder          mixnet.RelayForwarder
	outboundRoutes     map[string]struct{}
	recipients         map[string]cryptocore.Fingerprint
	recipientCerts     map[string]*x509.Certificate
	dropEndpoints      map[string]string
	configuredNodes    []provisioning.MixNode
	localAddress       string
	localEndpoint      string
	localDropRecipient string
	offlinePKI         *cryptocore.OfflinePKI
	config             RuntimeConfig
	mailDecryptor      *mailclient.PKCS7Decryptor
	mailConfigMu       sync.Mutex
	mailMu             sync.Mutex
	mailAccounts       []mailclient.Account
	mailSender         *mailclient.Sender
	mailPoller         *mailclient.IMAPPoller
	mailPolicy         mailclient.ChannelPolicy
	mailRunContext     context.Context
	mailCancel         context.CancelFunc
	mailWorkers        sync.WaitGroup
	mailSendFailed     bool
	mailPollFailed     bool
}

type outboxPayload struct {
	Destination string `json:"destination"`
	Packet      []byte `json:"packet"`
}

func NewManager(config RuntimeConfig) (*Manager, error) {
	if config.Store == nil {
		return nil, errors.New("node: storage is required")
	}
	return &Manager{config: config}, nil
}

func (m *Manager) Activate(bundle provisioning.BundleV2) error {
	if m == nil {
		return ErrRuntimeUnavailable
	}
	if m.active.Load() != nil {
		return ErrRuntimeAlreadySet
	}
	runtime, err := NewRuntime(bundle, m.config)
	if err != nil {
		return err
	}
	if !m.active.CompareAndSwap(nil, runtime) {
		return ErrRuntimeAlreadySet
	}
	return nil
}

func (m *Manager) Active() bool {
	return m != nil && m.active.Load() != nil
}

func (m *Manager) Recipients() []string {
	if m == nil {
		return nil
	}
	runtime := m.active.Load()
	if runtime == nil {
		return nil
	}
	return runtime.Recipients()
}

func (m *Manager) ForwardFailures() uint64 {
	if m == nil {
		return 0
	}
	runtime := m.active.Load()
	if runtime == nil {
		return 0
	}
	return runtime.ForwardFailures()
}

func (m *Manager) QueueG2G(ctx context.Context, recipient string, body []byte) (string, error) {
	if m == nil {
		return "", ErrRuntimeUnavailable
	}
	runtime := m.active.Load()
	if runtime == nil {
		return "", ErrRuntimeUnavailable
	}
	return runtime.QueueG2G(ctx, recipient, body)
}

func (m *Manager) QueueG2GMail(
	ctx context.Context,
	recipient string,
	body []byte,
	protection mailclient.PrivateTunnelProtection,
) (string, error) {
	if m == nil {
		return "", ErrRuntimeUnavailable
	}
	runtime := m.active.Load()
	if runtime == nil {
		return "", ErrRuntimeUnavailable
	}
	return runtime.QueueG2GMail(ctx, recipient, body, protection)
}

func (m *Manager) ConfigureMailboxes(
	accounts []mailclient.Account,
	policy mailclient.ChannelPolicy,
) error {
	if m == nil {
		return ErrRuntimeUnavailable
	}
	runtime := m.active.Load()
	if runtime == nil {
		return ErrRuntimeUnavailable
	}
	return runtime.ConfigureMailboxes(accounts, policy)
}

func (m *Manager) QueueMailboxTest(ctx context.Context, accountID string) (string, error) {
	if m == nil {
		return "", ErrRuntimeUnavailable
	}
	runtime := m.active.Load()
	if runtime == nil {
		return "", ErrRuntimeUnavailable
	}
	return runtime.QueueMailboxTest(ctx, accountID)
}

func (m *Manager) PollMailbox(ctx context.Context) error {
	if m == nil {
		return ErrRuntimeUnavailable
	}
	runtime := m.active.Load()
	if runtime == nil {
		return ErrRuntimeUnavailable
	}
	return runtime.PollMailbox(ctx)
}

func (m *Manager) MailboxWorkerStatus() mailclient.WorkerStatus {
	if m == nil {
		return mailclient.WorkerStatus{}
	}
	runtime := m.active.Load()
	if runtime == nil {
		return mailclient.WorkerStatus{}
	}
	return runtime.MailboxWorkerStatus()
}

func (m *Manager) SupportsCMSMail() bool {
	if m == nil {
		return false
	}
	runtime := m.active.Load()
	return runtime != nil && runtime.SupportsCMSMail()
}

func (m *Manager) Run(ctx context.Context) error {
	if m == nil || ctx == nil {
		return ErrRuntimeUnavailable
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if runtime := m.active.Load(); runtime != nil {
			return runtime.Run(ctx)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func NewRuntime(bundle provisioning.BundleV2, config RuntimeConfig) (*Runtime, error) {
	if config.Store == nil {
		return nil, errors.New("node: storage is required")
	}
	if config.RequireSMTPIngress && (config.SMTPListenAddress == "" || config.SMTPServerTLS == nil) {
		return nil, errors.New("node: SMTP ingress requires a bind address and TLS certificate")
	}
	if (config.SMTPListenAddress == "") != (config.SMTPServerTLS == nil) {
		return nil, errors.New("node: SMTP bind address and TLS certificate must be configured together")
	}
	if config.SMTPListenAddress != "" {
		if config.SMTPIngressTLSMode == "" {
			config.SMTPIngressTLSMode = transport.TLSImplicit
		}
		_, port, err := net.SplitHostPort(config.SMTPListenAddress)
		if err != nil ||
			(config.SMTPIngressTLSMode == transport.TLSImplicit && port != "465") ||
			(config.SMTPIngressTLSMode == transport.TLSStartTLS && port != "587") ||
			(config.SMTPIngressTLSMode != transport.TLSImplicit && config.SMTPIngressTLSMode != transport.TLSStartTLS) {
			return nil, errors.New("node: SMTP ingress must use implicit TLS on 465 or STARTTLS on 587")
		}
	}
	if config.BatchCapacity == 0 {
		config.BatchCapacity = defaultBatchCapacity
	}
	if config.BatchMeanWait == 0 {
		config.BatchMeanWait = defaultBatchMeanWait
	}
	if config.BatchPollInterval == 0 {
		config.BatchPollInterval = defaultBatchPoll
	}
	if config.DeadDropTTL == 0 {
		config.DeadDropTTL = defaultDeadDropTTL
	}
	if config.OutboxPollInterval == 0 {
		config.OutboxPollInterval = defaultOutboxPoll
	}

	provider, offlinePKI, identity, err := provisioning.BuildHybridRuntimeWithIdentity(bundle)
	if err != nil {
		return nil, fmt.Errorf("build provisioned cryptographic runtime: %w", err)
	}
	var mailDecryptor *mailclient.PKCS7Decryptor
	if _, ok := identity.Certificate.PublicKey.(*rsa.PublicKey); ok {
		mailDecryptor, err = mailclient.NewPKCS7Decryptor(
			identity.Certificate,
			identity.PrivateKey,
			offlinePKI,
		)
		if err != nil {
			return nil, fmt.Errorf("configure S/MIME mailbox decryption: %w", err)
		}
	}
	processor, err := appcore.NewProcessor(
		config.Store,
		map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider{
			cryptocore.SuiteV2HybridPQC: provider,
		},
		cryptocore.Policy{RequireHybridPQC: true},
	)
	if err != nil {
		return nil, fmt.Errorf("create message processor: %w", err)
	}
	routes, err := buildSMTPRoutes(bundle, offlinePKI)
	if err != nil {
		return nil, err
	}
	privateBytes, err := base64.StdEncoding.Strict().DecodeString(bundle.MixnetPrivateB64)
	if err != nil {
		return nil, provisioning.ErrInvalidBundle
	}
	defer clear(privateBytes)
	privateKey, err := ecdh.X25519().NewPrivateKey(privateBytes)
	if err != nil {
		return nil, provisioning.ErrInvalidBundle
	}
	localAddress, localEndpoint, localDropRecipient := "", "", ""
	allowedNextHops := make([]string, 0, len(bundle.MixnetDirectory.Nodes)-1)
	allowedDeadDrops := make([]string, 0, len(bundle.MixnetDirectory.DeadDrops))
	for _, mixNode := range bundle.MixnetDirectory.Nodes {
		if mixNode.NodeID == bundle.NodeID {
			localAddress = mixNode.Address
		} else {
			allowedNextHops = append(allowedNextHops, mixNode.Address)
		}
	}
	for _, endpoint := range bundle.MixnetDirectory.DeadDrops {
		allowedDeadDrops = append(allowedDeadDrops, endpoint.URL)
		if endpoint.NodeID == bundle.NodeID {
			localEndpoint = endpoint.URL
			localDropRecipient = endpoint.Recipient
		}
	}
	if localAddress == "" || localEndpoint == "" {
		return nil, provisioning.ErrInvalidBundle
	}
	routes.localDropEndpoint = localEndpoint
	routes.localDeadDrops = config.Store
	routes.deadDropTTL = config.DeadDropTTL
	forwarder := mixnet.RelayForwarder(routes)
	if config.Forwarder != nil {
		forwarder = &runtimeForwarder{primary: config.Forwarder, deadDrops: routes}
	}
	guard, err := mixnet.NewOnionReplayGuard(100_000, 24*time.Hour)
	if err != nil {
		return nil, fmt.Errorf("create onion replay guard: %w", err)
	}
	batchPool, err := mixnet.NewBatchPool(config.BatchCapacity, config.BatchMeanWait)
	if err != nil {
		return nil, fmt.Errorf("create relay batch pool: %w", err)
	}
	mixNode, err := mixnet.NewMixNode(mixnet.MixNodeConfig{
		PrivateKey:        privateKey,
		AllowedDeadDrops:  allowedDeadDrops,
		AllowedNextHops:   allowedNextHops,
		ReplayGuard:       guard,
		BatchPool:         batchPool,
		BatchPollInterval: config.BatchPollInterval,
		Forwarder:         forwarder,
		Quarantine:        processor,
	})
	if err != nil {
		return nil, fmt.Errorf("create MixNode: %w", err)
	}
	recipients := make(map[string]cryptocore.Fingerprint, len(bundle.TrustStore))
	recipientCerts := make(map[string]*x509.Certificate, len(bundle.TrustStore))
	for _, entry := range bundle.TrustStore {
		fingerprintBytes, err := hex.DecodeString(entry.Fingerprint)
		if err != nil {
			return nil, provisioning.ErrInvalidBundle
		}
		fingerprint, err := cryptocore.FingerprintFromBytes(fingerprintBytes)
		if err != nil {
			return nil, provisioning.ErrInvalidBundle
		}
		recipients[entry.NodeID] = fingerprint
		certificateBlock, rest := pem.Decode([]byte(entry.SignerCertPEM))
		if certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" ||
			len(bytes.TrimSpace(rest)) != 0 {
			return nil, provisioning.ErrInvalidBundle
		}
		certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
		if err != nil {
			return nil, provisioning.ErrInvalidBundle
		}
		if err := offlinePKI.VerifyCertificate(
			certificate,
			nil,
			[]x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		); err != nil {
			return nil, fmt.Errorf("validate mailbox recipient certificate: %w", err)
		}
		recipientCerts[entry.NodeID] = certificate
	}
	drops := make(map[string]string, len(bundle.MixnetDirectory.DeadDrops))
	for _, endpoint := range bundle.MixnetDirectory.DeadDrops {
		drops[endpoint.NodeID] = endpoint.URL
	}
	return &Runtime{
		store:              config.Store,
		nodeID:             bundle.NodeID,
		provider:           provider,
		processor:          processor,
		mixNode:            mixNode,
		forwarder:          forwarder,
		outboundRoutes:     routes.destinations(),
		recipients:         recipients,
		recipientCerts:     recipientCerts,
		dropEndpoints:      drops,
		configuredNodes:    append([]provisioning.MixNode(nil), bundle.MixnetDirectory.Nodes...),
		localAddress:       localAddress,
		localEndpoint:      localEndpoint,
		localDropRecipient: localDropRecipient,
		offlinePKI:         offlinePKI,
		config:             config,
		mailDecryptor:      mailDecryptor,
	}, nil
}

func (r *Runtime) Recipients() []string {
	if r == nil {
		return nil
	}
	recipients := make([]string, 0, len(r.recipients))
	for nodeID := range r.recipients {
		if _, ok := r.dropEndpoints[nodeID]; ok {
			recipients = append(recipients, nodeID)
		}
	}
	sortStrings(recipients)
	return recipients
}

func (r *Runtime) ForwardFailures() uint64 {
	if r == nil || r.mixNode == nil {
		return 0
	}
	return r.mixNode.ForwardFailures()
}

func (r *Runtime) QueueG2G(ctx context.Context, recipient string, body []byte) (string, error) {
	if r == nil || ctx == nil || r.provider == nil || r.store == nil {
		return "", ErrRuntimeUnavailable
	}
	if len(body) == 0 || len(body) > maxPrivateMessageBytes {
		return "", ErrInvalidMessage
	}
	fingerprint, ok := r.recipients[recipient]
	deadDrop, hasDeadDrop := r.dropEndpoints[recipient]
	if !ok || !hasDeadDrop {
		return "", ErrInvalidRecipient
	}
	msgID, err := newMessageID()
	if err != nil {
		return "", fmt.Errorf("generate private message ID: %w", err)
	}
	now := time.Now().UTC()
	envelope := framing.Envelope{
		MsgID:         msgID,
		ThreadID:      string(msgID),
		Track:         framing.TrackPrivateRelay,
		CipherSuiteID: framing.CipherSuiteV2HybridPQC,
		Seq:           1,
		CreatedAt:     now,
		ExpiresAt:     now.Add(24 * time.Hour),
		SenderID:      r.nodeID,
		Body:          append([]byte(nil), body...),
	}
	defer clear(envelope.Body)
	packet, err := appcore.SealPrivateRelay(r.provider, fingerprint, envelope)
	if err != nil {
		return "", fmt.Errorf("seal private relay message: %w", err)
	}
	hops, err := r.routeFor(deadDrop)
	if err != nil {
		clear(packet)
		return "", err
	}
	onion, err := mixnet.WrapOnion(hops, deadDrop, packet)
	clear(packet)
	if err != nil {
		return "", fmt.Errorf("wrap private relay onion packet: %w", err)
	}
	payload, err := json.Marshal(outboxPayload{
		Destination: hops[0].Address,
		Packet:      onion,
	})
	clear(onion)
	if err != nil {
		return "", fmt.Errorf("encode private relay outbox item: %w", err)
	}
	if _, err := r.store.Enqueue(ctx, msgID, framing.TrackPrivateRelay, payload, now); err != nil {
		clear(payload)
		return "", fmt.Errorf("enqueue private relay message: %w", err)
	}
	clear(payload)
	return string(msgID), nil
}

func (r *Runtime) QueueG2GMail(
	ctx context.Context,
	recipient string,
	body []byte,
	protection mailclient.PrivateTunnelProtection,
) (string, error) {
	if r == nil || ctx == nil || r.provider == nil || r.store == nil {
		return "", ErrRuntimeUnavailable
	}
	if len(body) == 0 || len(body) > maxPrivateMessageBytes {
		return "", ErrInvalidMessage
	}
	fingerprint, trusted := r.recipients[recipient]
	certificate := r.recipientCerts[recipient]
	if !trusted || certificate == nil {
		return "", ErrInvalidRecipient
	}
	recipientEmail := ""
	for _, candidate := range certificate.EmailAddresses {
		address, err := mail.ParseAddress(candidate)
		if err == nil && address.Address == candidate {
			recipientEmail = candidate
			break
		}
	}
	if recipientEmail == "" {
		return "", errors.New("node: recipient certificate has no usable email address")
	}

	r.mailMu.Lock()
	if r.mailPolicy.G2GDelivery != mailclient.G2GDeliveryMailbox ||
		r.mailSender == nil || len(r.mailAccounts) == 0 {
		r.mailMu.Unlock()
		return "", errors.New("node: external mailbox G2G delivery is not selected")
	}
	if r.mailPolicy.G2GProtection != protection {
		r.mailMu.Unlock()
		return "", errors.New("node: requested private-tunnel protection does not match the saved policy")
	}
	fromAddress := r.mailAccounts[0].EmailAddress
	r.mailMu.Unlock()

	if protection == mailclient.PrivateTunnelCMS {
		if _, ok := certificate.PublicKey.(*rsa.PublicKey); !ok {
			return "", errors.New("node: CMS/S/MIME recipient certificate must use RSA")
		}
	}
	msgID, err := newMessageID()
	if err != nil {
		return "", fmt.Errorf("generate private mailbox message ID: %w", err)
	}
	now := time.Now().UTC()
	envelope := framing.Envelope{
		MsgID:         msgID,
		ThreadID:      string(msgID),
		Track:         framing.TrackPrivateRelay,
		CipherSuiteID: framing.CipherSuiteV2HybridPQC,
		Seq:           1,
		CreatedAt:     now,
		ExpiresAt:     now.Add(24 * time.Hour),
		SenderID:      r.nodeID,
		Body:          append([]byte(nil), body...),
	}
	defer clear(envelope.Body)
	packet, err := appcore.SealPrivateRelay(r.provider, fingerprint, envelope)
	if err != nil {
		return "", fmt.Errorf("seal private mailbox message: %w", err)
	}
	var recipients []*x509.Certificate
	var pki *cryptocore.OfflinePKI
	if protection == mailclient.PrivateTunnelCMS {
		recipients = []*x509.Certificate{certificate}
		pki = r.offlinePKI
	}
	message, err := mailclient.BuildPrivateTunnelEmail(
		fromAddress,
		recipientEmail,
		packet,
		protection,
		recipients,
		pki,
	)
	clear(packet)
	if err != nil {
		return "", fmt.Errorf("build private mailbox message: %w", err)
	}
	if _, err := r.store.EnqueueMail(ctx, msgID, framing.TrackPrivateRelay, message, now); err != nil {
		clear(message)
		return "", fmt.Errorf("enqueue private mailbox message: %w", err)
	}
	clear(message)
	return string(msgID), nil
}

func (r *Runtime) ConfigureMailboxes(
	accounts []mailclient.Account,
	policy mailclient.ChannelPolicy,
) error {
	if r == nil || r.store == nil || r.processor == nil || len(accounts) == 0 {
		return ErrRuntimeUnavailable
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	if policy.G2GDelivery == mailclient.G2GDeliveryMailbox &&
		policy.G2GProtection == mailclient.PrivateTunnelCMS &&
		r.mailDecryptor == nil {
		return errors.New("node: CMS/S/MIME mailbox delivery requires an RSA recipient identity")
	}
	manager, err := mailclient.NewMultiAccountManager(accounts, r.config.MailSMTPTransport, mailclient.ManagerOptions{
		AllowPrivateTunnel: policy.G2GDelivery == mailclient.G2GDeliveryMailbox,
		DailyQuotaStore:    r.store,
	})
	if err != nil {
		return err
	}
	sender, err := mailclient.NewSender(r.store, manager, mailclient.SenderConfig{})
	if err != nil {
		return err
	}
	poller, err := mailclient.NewIMAPPoller(
		accounts,
		r.store,
		&mailclient.ProcessorMailHandler{
			Processor:    r.processor,
			CMSDecryptor: r.mailDecryptor,
		},
		mailclient.IMAPPollerOptions{
			OnError: func(error) {
				r.mailMu.Lock()
				r.mailPollFailed = true
				r.mailMu.Unlock()
			},
			OnSuccess: func() {
				r.mailMu.Lock()
				r.mailPollFailed = false
				r.mailMu.Unlock()
			},
		},
	)
	if err != nil {
		return err
	}

	r.mailConfigMu.Lock()
	defer r.mailConfigMu.Unlock()
	r.mailMu.Lock()
	oldCancel := r.mailCancel
	r.mailCancel = nil
	r.mailAccounts = cloneMailAccounts(accounts)
	r.mailSender = sender
	r.mailPoller = poller
	r.mailPolicy = policy
	r.mailSendFailed = false
	r.mailPollFailed = false
	runContext := r.mailRunContext
	r.mailMu.Unlock()
	if oldCancel != nil {
		oldCancel()
		r.mailWorkers.Wait()
	}
	r.mailMu.Lock()
	if runContext != nil && runContext.Err() == nil && r.mailRunContext == runContext {
		r.startMailboxWorkersLocked(runContext)
	}
	r.mailMu.Unlock()
	return nil
}

func (r *Runtime) QueueMailboxTest(ctx context.Context, accountID string) (string, error) {
	if r == nil || ctx == nil || r.provider == nil || r.store == nil {
		return "", ErrRuntimeUnavailable
	}
	r.mailMu.Lock()
	var address string
	for _, account := range r.mailAccounts {
		if account.ID == accountID {
			address = account.EmailAddress
			break
		}
	}
	r.mailMu.Unlock()
	if address == "" {
		return "", errors.New("node: selected mailbox account is not configured")
	}
	msgID, err := newMessageID()
	if err != nil {
		return "", fmt.Errorf("generate mailbox test message ID: %w", err)
	}
	now := time.Now().UTC()
	body := []byte("TACMAIL_MAIL_TEST " + string(msgID))
	envelope := framing.Envelope{
		MsgID:         msgID,
		ThreadID:      "mail-test:" + string(msgID),
		Track:         framing.TrackPublicBroadcast,
		CipherSuiteID: framing.CipherSuiteV2HybridPQC,
		Seq:           1,
		CreatedAt:     now,
		ExpiresAt:     now.Add(24 * time.Hour),
		SenderID:      r.nodeID,
		Body:          body,
	}
	message, err := mailclient.BuildSignedBroadcastEmail(r.provider, envelope, address, address)
	clear(body)
	clear(envelope.Body)
	if err != nil {
		return "", err
	}
	if _, err := r.store.EnqueueMail(ctx, msgID, framing.TrackPublicBroadcast, message, now); err != nil {
		clear(message)
		return "", fmt.Errorf("enqueue mailbox test message: %w", err)
	}
	clear(message)
	return string(msgID), nil
}

func (r *Runtime) PollMailbox(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrRuntimeUnavailable
	}
	r.mailConfigMu.Lock()
	defer r.mailConfigMu.Unlock()
	r.mailMu.Lock()
	poller := r.mailPoller
	r.mailMu.Unlock()
	if poller == nil {
		return errors.New("node: mailbox accounts are not configured")
	}
	if err := poller.PollOnce(ctx); err != nil {
		r.mailMu.Lock()
		r.mailPollFailed = true
		r.mailMu.Unlock()
		return err
	}
	r.mailMu.Lock()
	r.mailPollFailed = false
	r.mailMu.Unlock()
	return nil
}

func (r *Runtime) MailboxWorkerStatus() mailclient.WorkerStatus {
	if r == nil {
		return mailclient.WorkerStatus{}
	}
	r.mailMu.Lock()
	defer r.mailMu.Unlock()
	return mailclient.WorkerStatus{
		AccountCount:   len(r.mailAccounts),
		Running:        r.mailCancel != nil,
		SendFailed:     r.mailSendFailed,
		PollFailed:     r.mailPollFailed,
		PrivateEnabled: r.mailPolicy.G2GDelivery == mailclient.G2GDeliveryMailbox,
	}
}

func (r *Runtime) SupportsCMSMail() bool {
	return r != nil && r.mailDecryptor != nil
}

func cloneMailAccounts(accounts []mailclient.Account) []mailclient.Account {
	copied := make([]mailclient.Account, len(accounts))
	for index, account := range accounts {
		if account.SMTPTLSConfig != nil {
			account.SMTPTLSConfig = account.SMTPTLSConfig.Clone()
		}
		if account.IMAPTLSConfig != nil {
			account.IMAPTLSConfig = account.IMAPTLSConfig.Clone()
		}
		copied[index] = account
	}
	return copied
}

func (r *Runtime) startMailboxWorkersLocked(parent context.Context) {
	mailContext, cancel := context.WithCancel(parent)
	r.mailCancel = cancel
	sender := r.mailSender
	poller := r.mailPoller
	r.mailWorkers.Add(2)
	go func() {
		defer r.mailWorkers.Done()
		for {
			err := sender.Run(mailContext)
			if mailContext.Err() != nil {
				return
			}
			r.mailMu.Lock()
			r.mailSendFailed = err != nil
			r.mailMu.Unlock()
			select {
			case <-mailContext.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()
	go func() {
		defer r.mailWorkers.Done()
		if err := poller.Run(mailContext); err != nil && mailContext.Err() == nil {
			r.mailMu.Lock()
			r.mailPollFailed = true
			r.mailMu.Unlock()
		}
	}()
}

func (r *Runtime) routeFor(deadDrop string) ([]mixnet.Hop, error) {
	var hops []mixnet.Hop
	for _, node := range r.configuredNodes {
		if node.Address == r.localAddress {
			continue
		}
		publicKey, err := base64.StdEncoding.Strict().DecodeString(node.X25519PublicB64)
		if err != nil {
			return nil, provisioning.ErrInvalidBundle
		}
		hops = append(hops, mixnet.Hop{Address: node.Address, PublicKey: publicKey})
	}
	if len(hops) < relay.MinHops || len(hops) > relay.MaxHops {
		return nil, errors.New("node: provisioned directory does not contain 3 to 5 remote MixNodes")
	}
	if err := shuffleHops(hops); err != nil {
		return nil, fmt.Errorf("shuffle private relay route: %w", err)
	}
	if deadDrop == "" {
		return nil, ErrInvalidRecipient
	}
	return hops, nil
}

func (r *Runtime) Run(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrRuntimeUnavailable
	}
	childContext, cancel := context.WithCancel(ctx)
	r.mailConfigMu.Lock()
	r.mailMu.Lock()
	r.mailRunContext = childContext
	if r.mailSender != nil && r.mailPoller != nil {
		r.startMailboxWorkersLocked(childContext)
	}
	r.mailMu.Unlock()
	r.mailConfigMu.Unlock()
	errorsFromWorkers := make(chan error, 4)
	var listener net.Listener
	var server interface {
		Serve(net.Listener) error
		Close() error
	}
	if r.config.SMTPListenAddress != "" {
		var err error
		server, err = transport.NewPrivateRelaySMTPServer(transport.PrivateRelayReceiverConfig{
			Domain:            "localhost",
			Recipient:         r.localSMTPRecipient(),
			TLSMode:           r.config.SMTPIngressTLSMode,
			TLSConfig:         r.config.SMTPServerTLS,
			ClientPKI:         r.offlinePKI,
			MaxMessageBytes:   1 << 20,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			Processor:         r.mixNode,
			DeadDropRecipient: r.localDeadDropRecipient(),
			DeadDrops:         r.store,
			Quarantine:        r.processor,
		})
		if err != nil {
			cancel()
			return err
		}
		listener, err = net.Listen("tcp", r.config.SMTPListenAddress)
		if err != nil {
			cancel()
			return fmt.Errorf("listen for private relay SMTP: %w", err)
		}
	}

	var workers sync.WaitGroup
	startWorker := func(name string, worker func(context.Context) error) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := worker(childContext); err != nil && childContext.Err() == nil {
				errorsFromWorkers <- fmt.Errorf("%s: %w", name, err)
			}
		}()
	}
	startWorker("MixNode", r.mixNode.Run)
	startWorker("Dead Drop processor", func(ctx context.Context) error {
		return r.processor.RunDeadDropWorker(ctx, r.store, 64, time.Second)
	})
	startWorker("outbox worker", r.runOutboxWorker)
	if listener != nil {
		workers.Add(1)
		go func() {
			defer workers.Done()
			serveListener := net.Listener(listener)
			if r.config.SMTPIngressTLSMode == transport.TLSImplicit {
				serveListener = tls.NewListener(listener, r.config.SMTPServerTLS)
			}
			if err := server.Serve(serveListener); err != nil && !errors.Is(err, net.ErrClosed) {
				errorsFromWorkers <- fmt.Errorf("private relay SMTP server: %w", err)
			}
		}()
	}
	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errorsFromWorkers:
	}
	cancel()
	r.mailConfigMu.Lock()
	r.mailMu.Lock()
	r.mailRunContext = nil
	mailCancel := r.mailCancel
	r.mailCancel = nil
	r.mailMu.Unlock()
	if mailCancel != nil {
		mailCancel()
		r.mailWorkers.Wait()
	}
	r.mailConfigMu.Unlock()
	if server != nil {
		if err := server.Close(); err != nil && !errors.Is(err, net.ErrClosed) && runErr == nil {
			runErr = fmt.Errorf("close private relay SMTP server: %w", err)
		}
	} else if listener != nil {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) && runErr == nil {
			runErr = fmt.Errorf("close private relay SMTP listener: %w", err)
		}
	}
	workers.Wait()
	return runErr
}

func (r *Runtime) runOutboxWorker(ctx context.Context) error {
	ticker := time.NewTicker(r.config.OutboxPollInterval)
	defer ticker.Stop()
	for {
		if err := r.deliverDueOutbox(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (r *Runtime) deliverDueOutbox(ctx context.Context) error {
	items, err := r.store.ListPendingRelayOutbox(ctx, 64)
	if err != nil {
		return fmt.Errorf("list private relay outbox: %w", err)
	}
	now := time.Now()
	for _, item := range items {
		if item.DeliveryChannel != "relay" ||
			item.Track != framing.TrackPrivateRelay ||
			(item.Status != storage.OutboxQueued && item.Status != storage.OutboxRetrying) ||
			item.NextRetryAt.After(now) {
			continue
		}
		var payload outboxPayload
		decoder := json.NewDecoder(bytes.NewReader(item.Payload))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&payload); err != nil {
			return fmt.Errorf("decode private relay outbox item: %w", err)
		}
		if err := decoder.Decode(&struct{}{}); err == nil {
			return errors.New("private relay outbox item contains trailing JSON")
		} else if !errors.Is(err, io.EOF) {
			return fmt.Errorf("decode trailing private relay outbox data: %w", err)
		}
		if len(payload.Packet) != relay.PacketSize {
			return errors.New("private relay outbox item has invalid packet size")
		}
		if strings.HasPrefix(payload.Destination, "dead-drop:") {
			return errors.New("private relay outbox item cannot target a Dead Drop directly")
		}
		if _, ok := r.outboundRoutes[payload.Destination]; !ok {
			return errors.New("private relay outbox item has an unknown next hop")
		}
		sendContext, cancel := context.WithTimeout(ctx, 30*time.Second)
		sendErr := r.forwarder.SendToNextHop(sendContext, payload.Destination, payload.Packet)
		cancel()
		clear(payload.Packet)
		if sendErr == nil {
			if err := r.store.DeleteOutbox(ctx, item.ID); err != nil {
				return fmt.Errorf("remove delivered private relay outbox item: %w", err)
			}
			continue
		}
		retryCount := item.RetryCount + 1
		status := storage.OutboxRetrying
		if retryCount >= maxOutboxAttempts {
			status = storage.OutboxFailed
		}
		if err := r.store.UpdateOutbox(
			ctx,
			item.ID,
			retryCount,
			now.Add(outboxBackoff(retryCount)),
			status,
		); err != nil {
			return fmt.Errorf("record private relay retry: %w", err)
		}
	}
	return nil
}

func (r *Runtime) localSMTPRecipient() string {
	for _, node := range r.configuredNodes {
		if node.Address == r.localAddress {
			return node.Recipient
		}
	}
	return ""
}

func (r *Runtime) localDeadDropRecipient() string {
	if r == nil {
		return ""
	}
	return r.localDropRecipient
}

func outboxBackoff(retry int) time.Duration {
	delay := time.Second
	for index := 1; index < retry && delay < time.Hour/2; index++ {
		delay *= 2
	}
	if delay > time.Hour {
		return time.Hour
	}
	return delay
}

type smtpRouteForwarder struct {
	routes            map[string]*transport.MultiPathSender
	localDropEndpoint string
	localDeadDrops    *storage.Store
	deadDropTTL       time.Duration
}

func (f *smtpRouteForwarder) SendToNextHop(ctx context.Context, destination string, packet []byte) error {
	if f == nil {
		return ErrRuntimeUnavailable
	}
	const prefix = "dead-drop:"
	if strings.HasPrefix(destination, prefix) {
		endpoint := strings.TrimPrefix(destination, prefix)
		if endpoint == f.localDropEndpoint {
			_, err := f.localDeadDrops.StoreDeadDrop(ctx, packet, time.Now().Add(f.deadDropTTL))
			return err
		}
	}
	sender, ok := f.routes[destination]
	if !ok {
		return fmt.Errorf("node: no configured SMTP route for next hop")
	}
	return sender.SendPrivateRelay(ctx, packet)
}

func (f *smtpRouteForwarder) destinations() map[string]struct{} {
	destinations := make(map[string]struct{}, len(f.routes))
	for address := range f.routes {
		destinations[address] = struct{}{}
	}
	return destinations
}

func buildSMTPRoutes(bundle provisioning.BundleV2, pki *cryptocore.OfflinePKI) (*smtpRouteForwarder, error) {
	routes := &smtpRouteForwarder{
		routes: make(map[string]*transport.MultiPathSender,
			len(bundle.MixnetDirectory.Nodes)+len(bundle.MixnetDirectory.DeadDrops)),
	}
	for _, node := range bundle.MixnetDirectory.Nodes {
		if node.NodeID == bundle.NodeID {
			continue
		}
		sender, err := buildSMTPMultipath(bundle, pki, node.Recipient, false)
		if err != nil {
			return nil, err
		}
		routes.routes[node.Address] = sender
	}
	for _, endpoint := range bundle.MixnetDirectory.DeadDrops {
		if endpoint.NodeID == bundle.NodeID {
			continue
		}
		sender, err := buildSMTPMultipath(bundle, pki, endpoint.Recipient, true)
		if err != nil {
			return nil, err
		}
		routes.routes[mixnet.DeadDropRoute(endpoint.URL)] = sender
	}
	return routes, nil
}

func buildSMTPMultipath(
	bundle provisioning.BundleV2,
	pki *cryptocore.OfflinePKI,
	recipient string,
	deadDrop bool,
) (*transport.MultiPathSender, error) {
	uplinks := make([]transport.MultiPathUplink, 0, len(bundle.Uplinks))
	for _, uplink := range bundle.Uplinks {
		host, _, err := net.SplitHostPort(uplink.Address)
		if err != nil {
			return nil, provisioning.ErrInvalidBundle
		}
		tlsConfig, err := outboundTLSConfig(
			[]byte(bundle.Classical.CABundlePEM),
			host,
			pki,
			[]byte(bundle.Classical.UserCertPEM),
			[]byte(bundle.Classical.UserKeyPEM),
		)
		if err != nil {
			return nil, err
		}
		mode := transport.TLSImplicit
		if uplink.Transport == "starttls-587" {
			mode = transport.TLSStartTLS
		}
		config := transport.PrivateRelaySMTPConfig{
			RelayAddress:    uplink.Address,
			TLSMode:         mode,
			TLSConfig:       tlsConfig,
			ClientName:      "tacmail.invalid",
			RouteDomain:     uplink.RouteDomain,
			Recipient:       recipient,
			Username:        uplink.Username,
			Password:        uplink.Password,
			DialTimeout:     10 * time.Second,
			WriteTimeout:    30 * time.Second,
			MaxMessageBytes: 1 << 20,
		}
		var sender transport.PrivateRelayUplink
		if deadDrop {
			sender, err = transport.NewDeadDropSMTPSender(config)
		} else {
			sender, err = transport.NewPrivateRelaySMTPSender(config)
		}
		if err != nil {
			return nil, fmt.Errorf("configure SMTP route: %w", err)
		}
		uplinks = append(uplinks, transport.MultiPathUplink{Name: uplink.ID, PrivateRelay: sender})
	}
	sender, err := transport.NewMultiPathSender(uplinks, transport.RetryPolicy{
		MaxAttempts:       1,
		FailureThreshold:  3,
		CircuitOpenPeriod: time.Minute,
		BaseBackoff:       time.Second,
		MaxBackoff:        30 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("configure SMTP multipath route: %w", err)
	}
	return sender, nil
}

type runtimeForwarder struct {
	primary   mixnet.RelayForwarder
	deadDrops mixnet.RelayForwarder
}

func (f *runtimeForwarder) SendToNextHop(ctx context.Context, destination string, packet []byte) error {
	if strings.HasPrefix(destination, "dead-drop:") {
		return f.deadDrops.SendToNextHop(ctx, destination, packet)
	}
	return f.primary.SendToNextHop(ctx, destination, packet)
}

func outboundTLSConfig(
	caBundle []byte,
	serverName string,
	pki *cryptocore.OfflinePKI,
	clientCertPEM []byte,
	clientKeyPEM []byte,
) (*tls.Config, error) {
	clientCertificate, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		return nil, provisioning.ErrInvalidBundle
	}
	roots := x509.NewCertPool()
	for len(bytes.TrimSpace(caBundle)) > 0 {
		block, rest := pem.Decode(caBundle)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, provisioning.ErrInvalidBundle
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, provisioning.ErrInvalidBundle
		}
		if cert.CheckSignatureFrom(cert) == nil {
			roots.AddCert(cert)
		}
		caBundle = rest
	}
	if len(roots.Subjects()) == 0 {
		return nil, provisioning.ErrInvalidBundle
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		Certificates: []tls.Certificate{
			clientCertificate,
		},
		ServerName: serverName,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("node: SMTP relay did not provide a certificate")
			}
			return pki.VerifyCertificate(
				state.PeerCertificates[0],
				state.PeerCertificates[1:],
				[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			)
		},
	}, nil
}

func newMessageID() (framing.UUID, error) {
	var value [16]byte
	if _, err := cryptorand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(value[:])
	return framing.UUID(encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" +
		encoded[16:20] + "-" + encoded[20:]), nil
}

func shuffleHops(hops []mixnet.Hop) error {
	for index := len(hops) - 1; index > 0; index-- {
		choice, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(index+1)))
		if err != nil {
			return err
		}
		other := int(choice.Int64())
		hops[index], hops[other] = hops[other], hops[index]
	}
	return nil
}

func sortStrings(values []string) {
	sort.Strings(values)
}
