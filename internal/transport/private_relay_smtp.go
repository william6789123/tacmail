package transport

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/william6789123/tacmail/internal/relay"
)

type PrivateRelaySMTPConfig struct {
	RelayAddress    string
	TLSMode         TLSMode
	TLSConfig       *tls.Config
	ClientName      string
	RouteDomain     string
	Recipient       string
	LocalAddr       string
	Username        string
	Password        string
	DialTimeout     time.Duration
	WriteTimeout    time.Duration
	MaxMessageBytes int64
}

type PrivateRelaySMTPSender struct {
	config PrivateRelaySMTPConfig
}

func NewPrivateRelaySMTPSender(config PrivateRelaySMTPConfig) (*PrivateRelaySMTPSender, error) {
	if strings.ContainsAny(config.RelayAddress, "\r\n") {
		return nil, errors.New("transport: invalid private relay address")
	}
	host, port, err := net.SplitHostPort(config.RelayAddress)
	if err != nil || host == "" {
		return nil, errors.New("transport: invalid private relay address")
	}
	expectedPort := "465"
	if config.TLSMode == TLSStartTLS {
		expectedPort = "587"
	} else if config.TLSMode != TLSImplicit {
		return nil, errors.New("transport: implicit TLS or STARTTLS is required")
	}
	if _, err := strconv.Atoi(port); err != nil || port != expectedPort {
		return nil, fmt.Errorf("transport: %s requires relay port %s", config.TLSMode, expectedPort)
	}
	if config.TLSConfig != nil && config.TLSConfig.InsecureSkipVerify {
		return nil, errors.New("transport: TLS certificate verification cannot be disabled")
	}
	if strings.TrimSpace(config.RouteDomain) != config.RouteDomain ||
		config.RouteDomain == "" || strings.ContainsAny(config.RouteDomain, "\r\n <>") {
		return nil, errors.New("transport: invalid private relay route domain")
	}
	routeAddress, err := parseMailbox("route@" + config.RouteDomain)
	if err != nil || routeAddress.Address != "route@"+config.RouteDomain {
		return nil, errors.New("transport: invalid private relay route domain")
	}
	recipient, err := parseMailbox(config.Recipient)
	if err != nil || recipient.Address == "" {
		return nil, errors.New("transport: invalid private relay route recipient")
	}
	if (config.Username == "") != (config.Password == "") {
		return nil, errors.New("transport: SMTP username and password must be configured together")
	}
	if config.LocalAddr != "" && net.ParseIP(config.LocalAddr) == nil {
		return nil, errors.New("transport: local address must be an IP address")
	}
	if config.DialTimeout <= 0 || config.WriteTimeout <= 0 || config.MaxMessageBytes <= 0 {
		return nil, errors.New("transport: timeouts and message size limit must be positive")
	}
	if config.ClientName == "" {
		config.ClientName = "localhost"
	}
	if strings.ContainsAny(config.ClientName, "\r\n ") {
		return nil, errors.New("transport: invalid SMTP client name")
	}
	return &PrivateRelaySMTPSender{config: config}, nil
}

func (s *PrivateRelaySMTPSender) SendPrivateRelay(ctx context.Context, packet []byte) error {
	if s == nil {
		return errors.New("transport: private relay sender is not initialized")
	}
	if ctx == nil {
		return errors.New("transport: send context is required")
	}
	message, fromAddress, err := s.BuildMessage(packet)
	if err != nil {
		return err
	}
	recipient, _ := parseMailbox(s.config.Recipient)
	return sendSMTPMessage(ctx, smtpDeliveryConfig{
		RelayAddress: s.config.RelayAddress,
		TLSMode:      s.config.TLSMode,
		TLSConfig:    s.config.TLSConfig,
		ClientName:   s.config.ClientName,
		LocalAddr:    s.config.LocalAddr,
		Username:     s.config.Username,
		Password:     s.config.Password,
		DialTimeout:  s.config.DialTimeout,
		WriteTimeout: s.config.WriteTimeout,
	}, fromAddress, recipient.Address, message)
}

func (s *PrivateRelaySMTPSender) BuildMessage(packet []byte) ([]byte, string, error) {
	if s == nil {
		return nil, "", errors.New("transport: private relay sender is not initialized")
	}
	if len(packet) != relay.PacketSize {
		return nil, "", fmt.Errorf("transport: private relay packet must be exactly %d bytes", relay.PacketSize)
	}
	var routeCode [16]byte
	if _, err := cryptorand.Read(routeCode[:]); err != nil {
		return nil, "", fmt.Errorf("transport: generate private route code: %w", err)
	}
	var messageID [16]byte
	if _, err := cryptorand.Read(messageID[:]); err != nil {
		return nil, "", fmt.Errorf("transport: generate private relay Message-ID: %w", err)
	}
	fromAddress := fmt.Sprintf("route-%x@%s", routeCode, s.config.RouteDomain)
	headers := make(textproto.MIMEHeader)
	headers.Set("Content-Transfer-Encoding", "base64")
	headers.Set("Content-Type", `application/vnd.resil.onion-packet; name="packet.bin"`)
	headers.Set("From", "<"+fromAddress+">")
	headers.Set("Message-ID", fmt.Sprintf("<%x@%s>", messageID, s.config.RouteDomain))
	headers.Set("MIME-Version", "1.0")

	var message bytes.Buffer
	if err := writeMIMEHeaders(&message, headers); err != nil {
		return nil, "", fmt.Errorf("transport: write private relay headers: %w", err)
	}
	if _, err := message.WriteString("\r\n"); err != nil {
		return nil, "", fmt.Errorf("transport: write private relay header separator: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(packet)
	for len(encoded) > 0 {
		lineLength := min(76, len(encoded))
		if _, err := message.WriteString(encoded[:lineLength] + "\r\n"); err != nil {
			return nil, "", fmt.Errorf("transport: encode private relay packet: %w", err)
		}
		encoded = encoded[lineLength:]
	}
	if int64(message.Len()) > s.config.MaxMessageBytes {
		return nil, "", errors.New("transport: private relay SMTP message exceeds configured size limit")
	}
	return message.Bytes(), fromAddress, nil
}
