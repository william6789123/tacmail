package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	sasl "github.com/emersion/go-sasl"
	smtp "github.com/emersion/go-smtp"
)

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

func sendSMTPMessage(
	ctx context.Context,
	config smtpDeliveryConfig,
	from string,
	recipient string,
	message []byte,
) error {
	if ctx == nil {
		return errors.New("transport: send context is required")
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
			return fmt.Errorf("transport: SMTP authentication failed: %w", err)
		}
	}
	if err := client.Mail(from, nil); err != nil {
		return fmt.Errorf("transport: SMTP MAIL FROM: %w", err)
	}
	if err := client.Rcpt(recipient, nil); err != nil {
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
