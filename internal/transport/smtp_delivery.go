package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	sasl "github.com/emersion/go-sasl"
	smtp "github.com/emersion/go-smtp"
)

var ErrSMTPAuthentication = errors.New("transport: SMTP authentication failed")

type smtpDeliveryConfig struct {
	RelayAddress string
	TLSMode      TLSMode
	TLSConfig    *tls.Config
	ClientName   string
	LocalAddr    string
	Username     string
	Password     string
	DialTimeout  time.Duration
	WriteTimeout time.Duration
}

type SMTPSubmissionConfig struct {
	RelayAddress string
	TLSMode      TLSMode
	TLSConfig    *tls.Config
	ClientName   string
	LocalAddr    string
	Username     string
	Password     string
	DialTimeout  time.Duration
	WriteTimeout time.Duration
}

func (SMTPSubmissionConfig) String() string {
	return "SMTPSubmissionConfig{credentials:redacted}"
}

func (SMTPSubmissionConfig) GoString() string {
	return "SMTPSubmissionConfig{credentials:redacted}"
}

func SendSMTPMessage(
	ctx context.Context,
	config SMTPSubmissionConfig,
	from string,
	recipients []string,
	message []byte,
) error {
	if ctx == nil || len(recipients) == 0 || len(message) == 0 ||
		config.DialTimeout <= 0 || config.WriteTimeout <= 0 ||
		(config.TLSMode != TLSImplicit && config.TLSMode != TLSStartTLS) {
		return errors.New("transport: invalid SMTP submission")
	}
	if config.TLSConfig != nil && config.TLSConfig.InsecureSkipVerify {
		return errors.New("transport: TLS certificate verification cannot be disabled")
	}
	if (config.Username == "") != (config.Password == "") {
		return errors.New("transport: SMTP username and password must be configured together")
	}
	if config.LocalAddr != "" && net.ParseIP(config.LocalAddr) == nil {
		return errors.New("transport: local address must be an IP address")
	}
	if config.ClientName == "" {
		config.ClientName = "localhost"
	}
	if strings.ContainsAny(config.ClientName, "\r\n ") {
		return errors.New("transport: invalid SMTP client name")
	}
	_, port, err := net.SplitHostPort(config.RelayAddress)
	if err != nil {
		return errors.New("transport: invalid SMTP relay address")
	}
	expectedPort := "465"
	if config.TLSMode == TLSStartTLS {
		expectedPort = "587"
	}
	if port != expectedPort {
		return fmt.Errorf("transport: %s requires relay port %s", config.TLSMode, expectedPort)
	}
	fromAddress, err := parseMailbox(from)
	if err != nil || fromAddress.Address == "" {
		return errors.New("transport: invalid SMTP sender address")
	}
	cleanRecipients := make([]string, len(recipients))
	for index, recipient := range recipients {
		address, err := parseMailbox(recipient)
		if err != nil || address.Address == "" {
			return errors.New("transport: invalid SMTP recipient address")
		}
		cleanRecipients[index] = address.Address
	}
	return sendSMTPMessageTo(ctx, smtpDeliveryConfig{
		RelayAddress: config.RelayAddress,
		TLSMode:      config.TLSMode,
		TLSConfig:    config.TLSConfig,
		ClientName:   config.ClientName,
		LocalAddr:    config.LocalAddr,
		Username:     config.Username,
		Password:     config.Password,
		DialTimeout:  config.DialTimeout,
		WriteTimeout: config.WriteTimeout,
	}, fromAddress.Address, cleanRecipients, message)
}

func sendSMTPMessage(
	ctx context.Context,
	config smtpDeliveryConfig,
	from string,
	recipient string,
	message []byte,
) error {
	return sendSMTPMessageTo(ctx, config, from, []string{recipient}, message)
}

func sendSMTPMessageTo(
	ctx context.Context,
	config smtpDeliveryConfig,
	from string,
	recipients []string,
	message []byte,
) error {
	if ctx == nil {
		return errors.New("transport: send context is required")
	}
	if len(recipients) == 0 {
		return errors.New("transport: at least one SMTP recipient is required")
	}
	host, _, err := net.SplitHostPort(config.RelayAddress)
	if err != nil {
		return fmt.Errorf("transport: parse relay address: %w", err)
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if config.TLSConfig != nil {
		tlsConfig = config.TLSConfig.Clone()
		if tlsConfig.MinVersion < tls.VersionTLS12 {
			tlsConfig.MinVersion = tls.VersionTLS12
		}
	}
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = host
	}

	dialer := &net.Dialer{Timeout: config.DialTimeout}
	if config.LocalAddr != "" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(config.LocalAddr)}
	}
	var conn net.Conn
	if config.TLSMode == TLSImplicit {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(
			ctx,
			"tcp",
			config.RelayAddress,
		)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", config.RelayAddress)
	}
	if err != nil {
		return fmt.Errorf("transport: connect to configured SMTP relay: %w", err)
	}
	conn = &boundedDeadlineConn{Conn: conn, timeout: config.WriteTimeout}
	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()
	defer conn.Close()

	var client *smtp.Client
	if config.TLSMode == TLSStartTLS {
		client, err = smtp.NewClientStartTLS(conn, tlsConfig)
		if err != nil {
			return fmt.Errorf("transport: SMTP STARTTLS: %w", err)
		}
	} else {
		client = smtp.NewClient(conn)
	}
	client.CommandTimeout = config.WriteTimeout
	client.SubmissionTimeout = config.WriteTimeout
	defer client.Close()

	if err := client.Hello(config.ClientName); err != nil {
		return fmt.Errorf("transport: SMTP greeting: %w", err)
	}
	if config.Username != "" {
		if err := client.Auth(sasl.NewPlainClient("", config.Username, config.Password)); err != nil {
			return fmt.Errorf("%w: %v", ErrSMTPAuthentication, err)
		}
	}
	if err := client.Mail(from, nil); err != nil {
		return fmt.Errorf("transport: SMTP MAIL FROM: %w", err)
	}
	for _, recipient := range recipients {
		if strings.ContainsAny(recipient, "\r\n") {
			return errors.New("transport: invalid SMTP recipient")
		}
		if err := client.Rcpt(recipient, nil); err != nil {
			return fmt.Errorf("transport: SMTP RCPT TO: %w", err)
		}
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
	// DATA has been accepted; a QUIT failure must not trigger failover and duplicate delivery.
	_ = client.Quit()
	return nil
}
