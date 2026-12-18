package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/william6789123/tacmail/internal/app"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
)

type BroadcastProcessor interface {
	ProcessBroadcast(context.Context, framing.Envelope, cryptocore.BroadcastSignature, []byte) error
	QuarantineBroadcast(context.Context, []byte, error) error
}

type BroadcastReceiverConfig struct {
	Domain          string
	Recipient       string
	TLSConfig       *tls.Config
	MaxMessageBytes int64
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	Processor       BroadcastProcessor
}

func NewBroadcastSMTPServer(config BroadcastReceiverConfig) (*smtp.Server, error) {
	if config.Processor == nil || config.MaxMessageBytes <= 0 ||
		config.ReadTimeout <= 0 || config.WriteTimeout <= 0 {
		return nil, errors.New("transport: processor, size limit, and timeouts are required")
	}
	recipient, err := parseMailbox(config.Recipient)
	if err != nil || recipient.Address == "" {
		return nil, fmt.Errorf("transport: invalid receiver address")
	}
	if config.TLSConfig == nil {
		return nil, errors.New("transport: SMTP receiver requires TLS")
	}
	tlsConfig := config.TLSConfig.Clone()
	if tlsConfig.MinVersion < tls.VersionTLS12 {
		tlsConfig.MinVersion = tls.VersionTLS12
	}
	if len(tlsConfig.Certificates) == 0 && tlsConfig.GetCertificate == nil &&
		tlsConfig.GetConfigForClient == nil {
		return nil, errors.New("transport: SMTP receiver TLS certificate is required")
	}
	if config.Domain == "" {
		config.Domain = "localhost"
	}
	if strings.ContainsAny(config.Domain, "\r\n ") {
		return nil, errors.New("transport: invalid SMTP receiver domain")
	}
	backend := &broadcastBackend{
		processor:       config.Processor,
		recipient:       recipient.Address,
		maxMessageBytes: config.MaxMessageBytes,
	}
	server := smtp.NewServer(backend)
	server.Domain = config.Domain
	server.MaxRecipients = 1
	server.MaxMessageBytes = config.MaxMessageBytes
	server.ReadTimeout = config.ReadTimeout
	server.WriteTimeout = config.WriteTimeout
	server.TLSConfig = tlsConfig
	server.AllowInsecureAuth = false
	return server, nil
}

type broadcastBackend struct {
	processor       BroadcastProcessor
	recipient       string
	maxMessageBytes int64
}

func (b *broadcastBackend) NewSession(conn *smtp.Conn) (smtp.Session, error) {
	return &broadcastSession{
		processor:       b.processor,
		recipient:       b.recipient,
		maxMessageBytes: b.maxMessageBytes,
		conn:            conn,
	}, nil
}

type broadcastSession struct {
	processor       BroadcastProcessor
	recipient       string
	maxMessageBytes int64
	conn            *smtp.Conn
}

func (s *broadcastSession) Mail(from string, _ *smtp.MailOptions) error {
	if _, ok := s.conn.TLSConnectionState(); !ok {
		return smtpError(530, "TLS is required")
	}
	address, err := parseMailbox(from)
	if err != nil || address.Address == "" {
		return smtpError(501, "Invalid sender address")
	}
	return nil
}

func (s *broadcastSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	address, err := parseMailbox(to)
	if err != nil || !strings.EqualFold(address.Address, s.recipient) {
		return smtpError(550, "Recipient not accepted")
	}
	return nil
}

func (s *broadcastSession) Data(reader io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(reader, s.maxMessageBytes+1))
	if err != nil {
		if errors.Is(err, smtp.ErrDataTooLarge) {
			return smtpError(552, "Message exceeds configured size limit")
		}
		return smtpError(451, "Temporary message read failure")
	}
	if int64(len(raw)) > s.maxMessageBytes {
		return smtpError(552, "Message exceeds configured size limit")
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return s.quarantine(raw, fmt.Errorf("parse RFC 5322 message: %w", err))
	}
	body, err := io.ReadAll(io.LimitReader(message.Body, s.maxMessageBytes+1))
	if err != nil {
		return smtpError(451, "Temporary message read failure")
	}
	if int64(len(body)) > s.maxMessageBytes {
		return smtpError(552, "Message exceeds configured size limit")
	}
	if len(message.Header["Content-Type"]) != 1 {
		return s.quarantine(raw, errors.New("message must contain exactly one Content-Type header"))
	}
	serializedEnvelope, signature, err := cryptocore.ParseBroadcastMIME(
		message.Header.Get("Content-Type"),
		body,
	)
	if err != nil {
		return s.quarantine(raw, err)
	}
	var envelope framing.Envelope
	decoder := json.NewDecoder(bytes.NewReader(serializedEnvelope))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return s.quarantine(raw, fmt.Errorf("decode broadcast envelope: %w", err))
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return s.quarantine(raw, errors.New("broadcast envelope contains multiple JSON values"))
		}
		return s.quarantine(raw, fmt.Errorf("decode trailing envelope data: %w", err))
	}
	if envelope.Track == framing.TrackPrivateRelay {
		return smtpError(550, "Unsupported message track")
	}
	err = s.processor.ProcessBroadcast(context.Background(), envelope, signature, raw)
	if err == nil {
		return nil
	}
	var quarantined *app.QuarantinedError
	if errors.As(err, &quarantined) || errors.Is(err, app.ErrUnsupportedTrack) {
		return smtpError(550, "Message rejected")
	}
	return smtpError(451, "Temporary processing failure")
}

func (s *broadcastSession) Reset() {}

func (s *broadcastSession) Logout() error {
	return nil
}

func (s *broadcastSession) quarantine(raw []byte, cause error) error {
	err := s.processor.QuarantineBroadcast(context.Background(), raw, cause)
	var quarantined *app.QuarantinedError
	if errors.As(err, &quarantined) {
		return smtpError(550, "Message rejected")
	}
	return smtpError(451, "Temporary quarantine failure")
}

func smtpError(code int, message string) error {
	return &smtp.SMTPError{Code: code, Message: message}
}
