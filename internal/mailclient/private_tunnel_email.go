package mailclient

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/relay"
)

func BuildPrivateTunnelEmail(
	fromAddress, toAddress string,
	packet []byte,
	protection PrivateTunnelProtection,
	recipientCertificates []*x509.Certificate,
	pki *cryptocore.OfflinePKI,
) ([]byte, error) {
	if len(packet) == 0 || len(packet) > relay.PacketSize {
		return nil, errors.New("mailclient: private tunnel packet has invalid size")
	}
	from, err := parseExactMailbox(fromAddress)
	if err != nil {
		return nil, errors.New("mailclient: invalid private tunnel sender address")
	}
	to, err := parseExactMailbox(toAddress)
	if err != nil {
		return nil, errors.New("mailclient: invalid private tunnel recipient address")
	}

	protected := packet
	contentType := PrivateTunnelType
	switch protection {
	case PrivateTunnelHybridOnly:
		if len(recipientCertificates) != 0 || pki != nil {
			return nil, errors.New("mailclient: hybrid-only tunnel does not accept CMS parameters")
		}
	case PrivateTunnelCMS:
		protected, err = EncryptPrivateTunnelCMS(packet, recipientCertificates, pki)
		if err != nil {
			return nil, err
		}
		contentType = mime.FormatMediaType("application/pkcs7-mime", map[string]string{
			"smime-type": "enveloped-data",
			"name":       "smime.p7m",
		})
	default:
		return nil, fmt.Errorf("%w: unsupported private tunnel protection", ErrInvalidChannelPolicy)
	}
	if protection == PrivateTunnelCMS {
		defer clear(protected)
	}

	messageID := make([]byte, 16)
	if _, err := rand.Read(messageID); err != nil {
		clear(messageID)
		return nil, fmt.Errorf("mailclient: generate private tunnel Message-ID: %w", err)
	}
	defer clear(messageID)
	headers := make(textproto.MIMEHeader)
	headers.Set("From", from.String())
	headers.Set("To", to.String())
	headers.Set("Subject", "TACMAIL private tunnel")
	headers.Set("Date", time.Now().UTC().Format(time.RFC1123Z))
	headers.Set("Message-ID", fmt.Sprintf("<%x@resil.invalid>", messageID))
	headers.Set("MIME-Version", "1.0")
	headers.Set("Content-Type", contentType)
	headers.Set("Content-Transfer-Encoding", "base64")

	var message bytes.Buffer
	if err := writeHeaders(&message, headers); err != nil {
		return nil, fmt.Errorf("mailclient: write private tunnel headers: %w", err)
	}
	message.WriteString("\r\n")
	if err := writeBase64Body(&message, protected); err != nil {
		return nil, fmt.Errorf("mailclient: encode private tunnel MIME body: %w", err)
	}
	if message.Len() > 20<<20 {
		return nil, errors.New("mailclient: private tunnel email exceeds size limit")
	}
	return message.Bytes(), nil
}

func parseExactMailbox(value string) (*mail.Address, error) {
	if strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("mailbox contains a line break")
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value {
		return nil, errors.New("invalid mailbox")
	}
	return address, nil
}

func writeBase64Body(writer io.Writer, body []byte) error {
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(body)))
	base64.StdEncoding.Encode(encoded, body)
	for start := 0; start < len(encoded); start += 76 {
		if start > 0 {
			if _, err := io.WriteString(writer, "\r\n"); err != nil {
				return err
			}
		}
		end := start + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		if _, err := writer.Write(encoded[start:end]); err != nil {
			return err
		}
	}
	_, err := io.WriteString(writer, "\r\n")
	return err
}
