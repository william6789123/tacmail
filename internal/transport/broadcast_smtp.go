package transport

import (
	"bytes"
	"context"
	"crypto"
	cryptorand "crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/mail"
	"net/textproto"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	sasl "github.com/emersion/go-sasl"
	smtp "github.com/emersion/go-smtp"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
)

type TLSMode string

const (
	TLSImplicit TLSMode = "implicit"
	TLSStartTLS TLSMode = "starttls"
)

type BroadcastSMTPConfig struct {
	RelayAddress    string
	TLSMode         TLSMode
	TLSConfig       *tls.Config
	ClientName      string
	LocalAddr       string
	From            string
	Recipient       string
	Subject         string
	MessageIDDomain string
	DKIMDomain      string
	DKIMSelector    string
	DKIMSigner      crypto.Signer
	Username        string
	Password        string
	DialTimeout     time.Duration
	WriteTimeout    time.Duration
	MaxMessageBytes int64
	Policy          cryptocore.Policy
}

type BroadcastSender struct {
	config   BroadcastSMTPConfig
	provider cryptocore.CryptoProvider
}

func NewBroadcastSender(config BroadcastSMTPConfig, provider cryptocore.CryptoProvider) (*BroadcastSender, error) {
	if provider == nil {
		return nil, errors.New("transport: crypto provider is required")
	}
	if strings.ContainsAny(config.RelayAddress, "\r\n") {
		return nil, errors.New("transport: invalid relay address")
	}
	_, port, err := net.SplitHostPort(config.RelayAddress)
	if err != nil {
		return nil, fmt.Errorf("transport: invalid relay address: %w", err)
	}
	if config.TLSMode != TLSImplicit && config.TLSMode != TLSStartTLS {
		return nil, errors.New("transport: implicit TLS or STARTTLS is required")
	}
	expectedPort := "465"
	if config.TLSMode == TLSStartTLS {
		expectedPort = "587"
	}
	if _, err := strconv.Atoi(port); err != nil || port != expectedPort {
		return nil, fmt.Errorf("transport: %s requires relay port %s", config.TLSMode, expectedPort)
	}
	if config.TLSConfig != nil && config.TLSConfig.InsecureSkipVerify {
		return nil, errors.New("transport: TLS certificate verification cannot be disabled")
	}
	if config.LocalAddr != "" && net.ParseIP(config.LocalAddr) == nil {
		return nil, errors.New("transport: local address must be an IP address")
	}
	if config.DKIMSigner == nil || config.DKIMDomain == "" || config.DKIMSelector == "" {
		return nil, errors.New("transport: DKIM domain, selector, and signer are required")
	}
	if strings.ContainsAny(config.DKIMDomain+config.DKIMSelector, "\r\n") {
		return nil, errors.New("transport: invalid DKIM domain or selector")
	}
	if config.DialTimeout <= 0 || config.WriteTimeout <= 0 || config.MaxMessageBytes <= 0 {
		return nil, errors.New("transport: timeouts and message size limit must be positive")
	}
	from, err := parseMailbox(config.From)
	if err != nil {
		return nil, fmt.Errorf("transport: invalid From address: %w", err)
	}
	recipient, err := parseMailbox(config.Recipient)
	if err != nil {
		return nil, fmt.Errorf("transport: invalid recipient address: %w", err)
	}
	if from.Address == "" || recipient.Address == "" ||
		strings.ContainsAny(config.Subject, "\r\n") ||
		strings.ContainsAny(config.MessageIDDomain, "\r\n <>") {
		return nil, errors.New("transport: invalid RFC 5322 header value")
	}
	if (config.Username == "") != (config.Password == "") {
		return nil, errors.New("transport: SMTP username and password must be configured together")
	}
	if config.ClientName == "" {
		config.ClientName = "localhost"
	}
	if strings.ContainsAny(config.ClientName, "\r\n ") {
		return nil, errors.New("transport: invalid SMTP client name")
	}
	if config.MessageIDDomain == "" {
		config.MessageIDDomain = from.Address[strings.LastIndexByte(from.Address, '@')+1:]
	}
	return &BroadcastSender{config: config, provider: provider}, nil
}

func (s *BroadcastSender) BuildMessage(
	envelope framing.Envelope,
	signature cryptocore.BroadcastSignature,
) ([]byte, error) {
	if s == nil || s.provider == nil {
		return nil, errors.New("transport: sender is not initialized")
	}
	if envelope.Track != framing.TrackPublicBroadcast {
		return nil, errors.New("transport: only public broadcasts can be sent")
	}
	suite := cryptocore.CipherSuiteID(envelope.CipherSuiteID)
	if err := s.config.Policy.ValidateSuite(suite); err != nil {
		return nil, err
	}
	if signature.CipherSuiteID != suite || s.provider.CipherSuite() != suite {
		return nil, cryptocore.ErrProviderMismatch
	}
	signedEnvelope, err := envelope.Marshal()
	if err != nil {
		return nil, fmt.Errorf("transport: invalid broadcast envelope: %w", err)
	}
	if err := s.provider.VerifyBroadcast(signedEnvelope, signature); err != nil {
		return nil, fmt.Errorf("transport: invalid broadcast signature: %w", err)
	}
	contentType, body, err := cryptocore.BuildBroadcastMIME(signedEnvelope, signature)
	if err != nil {
		return nil, fmt.Errorf("transport: build clear-signed MIME: %w", err)
	}
	if _, _, err := cryptocore.ParseBroadcastMIME(contentType, body); err != nil {
		return nil, fmt.Errorf("transport: invalid clear-signed MIME: %w", err)
	}

	from, _ := parseMailbox(s.config.From)
	recipient, _ := parseMailbox(s.config.Recipient)
	headers := make(textproto.MIMEHeader)
	headers.Set("From", from.String())
	headers.Set("To", recipient.String())
	headers.Set("Subject", mime.QEncoding.Encode("utf-8", s.config.Subject))
	headers.Set("Date", time.Now().UTC().Format(time.RFC1123Z))
	messageID, err := randomMessageID()
	if err != nil {
		return nil, fmt.Errorf("transport: generate Message-ID: %w", err)
	}
	headers.Set("Message-ID", fmt.Sprintf("<%x@%s>", messageID, s.config.MessageIDDomain))
	headers.Set("MIME-Version", "1.0")
	headers.Set("Content-Type", contentType)

	var unsigned bytes.Buffer
	if err := writeMIMEHeaders(&unsigned, headers); err != nil {
		return nil, fmt.Errorf("transport: write RFC 5322 headers: %w", err)
	}
	if _, err := unsigned.WriteString("\r\n"); err != nil {
		return nil, fmt.Errorf("transport: write RFC 5322 separator: %w", err)
	}
	if _, err := unsigned.Write(body); err != nil {
		return nil, fmt.Errorf("transport: write clear-signed MIME body: %w", err)
	}
	var signed bytes.Buffer
	err = dkim.Sign(&signed, bytes.NewReader(unsigned.Bytes()), &dkim.SignOptions{
		Domain:                 s.config.DKIMDomain,
		Selector:               s.config.DKIMSelector,
		Signer:                 s.config.DKIMSigner,
		Hash:                   crypto.SHA256,
		HeaderCanonicalization: dkim.CanonicalizationRelaxed,
		BodyCanonicalization:   dkim.CanonicalizationRelaxed,
		HeaderKeys:             []string{"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type"},
	})
	if err != nil {
		return nil, fmt.Errorf("transport: DKIM sign broadcast: %w", err)
	}
	if int64(signed.Len()) > s.config.MaxMessageBytes {
		return nil, fmt.Errorf("transport: signed message exceeds configured size limit")
	}
	return signed.Bytes(), nil
}

func (s *BroadcastSender) Send(
	ctx context.Context,
	envelope framing.Envelope,
	signature cryptocore.BroadcastSignature,
) error {
	if ctx == nil {
		return errors.New("transport: send context is required")
	}
	message, err := s.BuildMessage(envelope, signature)
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(s.config.RelayAddress)
	if err != nil {
		return fmt.Errorf("transport: parse relay address: %w", err)
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.config.TLSConfig != nil {
		tlsConfig = s.config.TLSConfig.Clone()
		if tlsConfig.MinVersion < tls.VersionTLS12 {
			tlsConfig.MinVersion = tls.VersionTLS12
		}
	}
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = host
	}

	dialer := &net.Dialer{Timeout: s.config.DialTimeout}
	if s.config.LocalAddr != "" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(s.config.LocalAddr)}
	}
	var conn net.Conn
	if s.config.TLSMode == TLSImplicit {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsConfig}
		conn, err = tlsDialer.DialContext(ctx, "tcp", s.config.RelayAddress)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", s.config.RelayAddress)
	}
	if err != nil {
		return fmt.Errorf("transport: connect to configured SMTP relay: %w", err)
	}
	conn = &boundedDeadlineConn{Conn: conn, timeout: s.config.WriteTimeout}
	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()
	defer conn.Close()

	var client *smtp.Client
	if s.config.TLSMode == TLSStartTLS {
		client, err = smtp.NewClientStartTLS(conn, tlsConfig)
		if err != nil {
			return fmt.Errorf("transport: SMTP STARTTLS: %w", err)
		}
	} else {
		client = smtp.NewClient(conn)
	}
	client.CommandTimeout = s.config.WriteTimeout
	client.SubmissionTimeout = s.config.WriteTimeout
	defer client.Close()

	if err := client.Hello(s.config.ClientName); err != nil {
		return fmt.Errorf("transport: SMTP greeting: %w", err)
	}
	if s.config.Username != "" {
		if err := client.Auth(sasl.NewPlainClient("", s.config.Username, s.config.Password)); err != nil {
			return fmt.Errorf("transport: SMTP authentication failed: %w", err)
		}
	}
	from, _ := parseMailbox(s.config.From)
	recipient, _ := parseMailbox(s.config.Recipient)
	if err := client.Mail(from.Address, nil); err != nil {
		return fmt.Errorf("transport: SMTP MAIL FROM: %w", err)
	}
	if err := client.Rcpt(recipient.Address, nil); err != nil {
		return fmt.Errorf("transport: SMTP RCPT TO: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("transport: SMTP DATA: %w", err)
	}
	if _, err := io.Copy(writer, bytes.NewReader(message)); err != nil {
		_ = writer.Close()
		return fmt.Errorf("transport: write SMTP message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("transport: finish SMTP message: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("transport: close SMTP session: %w", err)
	}
	return nil
}

func parseMailbox(value string) (*mail.Address, error) {
	if strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("address contains a line break")
	}
	return mail.ParseAddress(value)
}

type boundedDeadlineConn struct {
	net.Conn
	timeout time.Duration
}

func (c *boundedDeadlineConn) SetDeadline(deadline time.Time) error {
	return c.Conn.SetDeadline(c.clamp(deadline))
}

func (c *boundedDeadlineConn) SetReadDeadline(deadline time.Time) error {
	return c.Conn.SetReadDeadline(c.clamp(deadline))
}

func (c *boundedDeadlineConn) SetWriteDeadline(deadline time.Time) error {
	return c.Conn.SetWriteDeadline(c.clamp(deadline))
}

func (c *boundedDeadlineConn) clamp(deadline time.Time) time.Time {
	maximum := time.Now().Add(c.timeout)
	if deadline.IsZero() || maximum.Before(deadline) {
		return maximum
	}
	return deadline
}

func writeMIMEHeaders(w io.Writer, headers textproto.MIMEHeader) error {
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range headers[key] {
			if _, err := fmt.Fprintf(w, "%s: %s\r\n", key, value); err != nil {
				return err
			}
		}
	}
	return nil
}

func randomMessageID() ([16]byte, error) {
	var id [16]byte
	_, err := cryptorand.Read(id[:])
	return id, err
}
