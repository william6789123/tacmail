package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/william6789123/tacmail/internal/app"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/mixnet"
	"github.com/william6789123/tacmail/internal/relay"
)

type PrivateRelayReceiverConfig struct {
	Domain            string
	Recipient         string
	DeadDropRecipient string
	TLSMode           TLSMode
	TLSConfig         *tls.Config
	ClientPKI         *cryptocore.OfflinePKI
	MaxMessageBytes   int64
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	Processor         *mixnet.MixNode
	DeadDrops         DeadDropPacketStore
	Quarantine        BroadcastProcessor
}

type DeadDropPacketStore interface {
	StoreDeadDrop(context.Context, []byte, time.Time) (int64, error)
}

func NewPrivateRelaySMTPServer(config PrivateRelayReceiverConfig) (*smtp.Server, error) {
	if config.Processor == nil || config.Quarantine == nil ||
		config.MaxMessageBytes <= 0 || config.ReadTimeout <= 0 || config.WriteTimeout <= 0 {
		return nil, errors.New("transport: private relay processor, quarantine, size limit, and timeouts are required")
	}
	recipient, err := parseMailbox(config.Recipient)
	if err != nil || recipient.Address == "" {
		return nil, errors.New("transport: invalid private relay receiver address")
	}
	deadDropRecipient := ""
	if config.DeadDropRecipient != "" {
		deadDrop, parseErr := parseMailbox(config.DeadDropRecipient)
		if parseErr != nil || deadDrop.Address == "" ||
			strings.EqualFold(deadDrop.Address, recipient.Address) || config.DeadDrops == nil {
			return nil, errors.New("transport: invalid Dead Drop receiver configuration")
		}
		deadDropRecipient = deadDrop.Address
	} else if config.DeadDrops != nil {
		return nil, errors.New("transport: Dead Drop storage requires a receiver address")
	}
	if config.TLSConfig == nil || config.ClientPKI == nil {
		return nil, errors.New("transport: private relay receiver requires offline-validated mTLS")
	}
	if config.TLSMode != TLSImplicit && config.TLSMode != TLSStartTLS {
		return nil, errors.New("transport: private relay receiver requires implicit TLS or STARTTLS")
	}
	tlsConfig := config.TLSConfig.Clone()
	if tlsConfig.MinVersion < tls.VersionTLS12 {
		tlsConfig.MinVersion = tls.VersionTLS12
	}
	if len(tlsConfig.Certificates) == 0 && tlsConfig.GetCertificate == nil {
		return nil, errors.New("transport: SMTP receiver TLS certificate is required")
	}
	if tlsConfig.GetConfigForClient != nil {
		return nil, errors.New("transport: dynamic TLS configs are unsupported for private relay ingress")
	}
	if config.Domain == "" {
		config.Domain = "localhost"
	}
	if strings.ContainsAny(config.Domain, "\r\n ") {
		return nil, errors.New("transport: invalid SMTP receiver domain")
	}
	previousVerify := tlsConfig.VerifyConnection
	tlsConfig.ClientAuth = tls.RequireAnyClientCert
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("transport: SMTP client certificate is required")
		}
		if err := config.ClientPKI.VerifyCertificate(
			state.PeerCertificates[0],
			state.PeerCertificates[1:],
			[]x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		); err != nil {
			return fmt.Errorf("transport: SMTP client certificate failed offline PKI validation: %w", err)
		}
		if previousVerify != nil {
			return previousVerify(state)
		}
		return nil
	}

	server := smtp.NewServer(&privateRelayBackend{
		processor:         config.Processor,
		quarantine:        config.Quarantine,
		recipient:         recipient.Address,
		deadDropRecipient: deadDropRecipient,
		deadDrops:         config.DeadDrops,
		maxMessageBytes:   config.MaxMessageBytes,
	})
	server.Domain = config.Domain
	server.MaxRecipients = 1
	server.MaxMessageBytes = config.MaxMessageBytes
	server.ReadTimeout = config.ReadTimeout
	server.WriteTimeout = config.WriteTimeout
	server.TLSConfig = tlsConfig
	server.AllowInsecureAuth = false
	return server, nil
}

type privateRelayBackend struct {
	processor         *mixnet.MixNode
	quarantine        BroadcastProcessor
	recipient         string
	deadDropRecipient string
	deadDrops         DeadDropPacketStore
	maxMessageBytes   int64
}

func (b *privateRelayBackend) NewSession(conn *smtp.Conn) (smtp.Session, error) {
	return &privateRelaySession{
		processor:         b.processor,
		quarantine:        b.quarantine,
		recipient:         b.recipient,
		deadDropRecipient: b.deadDropRecipient,
		deadDrops:         b.deadDrops,
		maxMessageBytes:   b.maxMessageBytes,
		conn:              conn,
	}, nil
}

type privateRelaySession struct {
	processor         *mixnet.MixNode
	quarantine        BroadcastProcessor
	recipient         string
	deadDropRecipient string
	deadDrops         DeadDropPacketStore
	maxMessageBytes   int64
	conn              *smtp.Conn
	rcpt              string
}

func (s *privateRelaySession) Mail(from string, _ *smtp.MailOptions) error {
	if _, ok := s.conn.TLSConnectionState(); !ok {
		return smtpError(530, "TLS is required")
	}
	address, err := parseMailbox(from)
	if err != nil || address.Address == "" {
		return smtpError(501, "Invalid sender address")
	}
	return nil
}

func (s *privateRelaySession) Rcpt(to string, _ *smtp.RcptOptions) error {
	address, err := parseMailbox(to)
	if err != nil || (!strings.EqualFold(address.Address, s.recipient) &&
		(s.deadDropRecipient == "" || !strings.EqualFold(address.Address, s.deadDropRecipient))) {
		return smtpError(550, "Recipient not accepted")
	}
	s.rcpt = address.Address
	return nil
}

func (s *privateRelaySession) Data(reader io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(reader, s.maxMessageBytes+1))
	if err != nil {
		return smtpError(451, "Temporary message read failure")
	}
	if int64(len(raw)) > s.maxMessageBytes {
		return smtpError(552, "Message exceeds configured size limit")
	}
	mediaType, packet, err := decodePrivatePacketMIME(raw)
	if err != nil {
		return s.quarantineRaw(raw, err)
	}
	defer clear(packet)
	if mediaType == "application/vnd.resil.dead-drop-packet" {
		if s.deadDropRecipient == "" || !strings.EqualFold(s.rcpt, s.deadDropRecipient) {
			return s.quarantineRaw(raw, errors.New("Dead Drop packet sent to an invalid recipient"))
		}
		if _, err := s.deadDrops.StoreDeadDrop(
			context.Background(),
			packet,
			time.Now().Add(24*time.Hour),
		); err != nil {
			return smtpError(451, "Temporary Dead Drop storage failure")
		}
		return nil
	}
	if !strings.EqualFold(s.rcpt, s.recipient) {
		return s.quarantineRaw(raw, errors.New("onion packet sent to an invalid recipient"))
	}
	err = s.processor.ReceivePacket(context.Background(), packet)
	if errors.Is(err, mixnet.ErrRelayQuarantined) {
		return smtpError(550, "Message rejected")
	}
	if err != nil {
		return smtpError(451, "Temporary relay processing failure")
	}
	return nil
}

func decodePrivateRelayMIME(raw []byte) ([]byte, error) {
	mediaType, packet, err := decodePrivatePacketMIME(raw)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(mediaType, "application/vnd.resil.onion-packet") {
		clear(packet)
		return nil, errors.New("private relay message has an unsupported content type")
	}
	return packet, nil
}

func decodePrivatePacketMIME(raw []byte) (string, []byte, error) {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", nil, fmt.Errorf("parse private relay RFC 5322 message: %w", err)
	}
	if len(message.Header["Content-Type"]) != 1 {
		return "", nil, errors.New("private relay message must contain exactly one Content-Type header")
	}
	mediaType, _, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil || (!strings.EqualFold(mediaType, "application/vnd.resil.onion-packet") &&
		!strings.EqualFold(mediaType, "application/vnd.resil.dead-drop-packet")) {
		return "", nil, errors.New("private relay message has an unsupported content type")
	}
	if !strings.EqualFold(strings.TrimSpace(message.Header.Get("Content-Transfer-Encoding")), "base64") {
		return "", nil, errors.New("private relay message must use base64 transfer encoding")
	}
	packet, err := io.ReadAll(io.LimitReader(base64.NewDecoder(base64.StdEncoding, message.Body), relay.PacketSize+1))
	if err != nil {
		return "", nil, fmt.Errorf("decode private relay packet: %w", err)
	}
	if len(packet) != relay.PacketSize {
		clear(packet)
		return "", nil, fmt.Errorf("private relay packet size is %d, want %d", len(packet), relay.PacketSize)
	}
	return strings.ToLower(mediaType), packet, nil
}

func (s *privateRelaySession) Reset() {}

func (s *privateRelaySession) Logout() error { return nil }

func (s *privateRelaySession) quarantineRaw(raw []byte, cause error) error {
	err := s.quarantine.QuarantineBroadcast(context.Background(), raw, cause)
	var quarantined *app.QuarantinedError
	if errors.As(err, &quarantined) {
		return smtpError(550, "Message rejected")
	}
	return smtpError(451, "Temporary quarantine failure")
}
