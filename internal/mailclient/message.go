package mailclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"net/textproto"
	"sort"
	"strings"
	"time"

	"github.com/william6789123/tacmail/internal/framing"
)

const (
	ChannelHeader     = "X-Resil-Channel"
	TrackHeader       = "X-Resil-Track"
	PrivateTunnelType = "application/vnd.resil.private-tunnel"
)

var ErrInvalidMail = errors.New("mailclient: invalid S/MIME channel message")

func mailTrack(track framing.Track) (string, bool) {
	switch track {
	case framing.TrackPrivateRelay:
		return "private_tunnel", true
	case framing.TrackPublicBroadcast:
		return "public_broadcast", true
	default:
		return "", false
	}
}

func prepareMessage(
	account Account,
	track framing.Track,
	raw []byte,
	now time.Time,
	maxBytes int64,
) ([]byte, string, []string, error) {
	expectedTrack, ok := mailTrack(track)
	if !ok || int64(len(raw)) > maxBytes {
		return nil, "", nil, ErrInvalidMail
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, "", nil, fmt.Errorf("%w: malformed RFC 5322 message", ErrInvalidMail)
	}
	contentTypes := mailHeaderValues(message.Header, "Content-Type")
	if len(contentTypes) != 1 {
		return nil, "", nil, fmt.Errorf("%w: exactly one Content-Type is required", ErrInvalidMail)
	}
	mediaType, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || !validContentType(expectedTrack, mediaType, params) {
		return nil, "", nil, fmt.Errorf("%w: unsupported MIME type", ErrInvalidMail)
	}
	if values := mailHeaderValues(message.Header, TrackHeader); len(values) > 1 {
		return nil, "", nil, fmt.Errorf("%w: duplicate track header", ErrInvalidMail)
	} else if len(values) == 1 && values[0] != expectedTrack {
		return nil, "", nil, fmt.Errorf("%w: track header does not match outbox track", ErrInvalidMail)
	}
	if values := mailHeaderValues(message.Header, ChannelHeader); len(values) > 1 {
		return nil, "", nil, fmt.Errorf("%w: duplicate channel header", ErrInvalidMail)
	} else if len(values) == 1 && values[0] != "1" {
		return nil, "", nil, fmt.Errorf("%w: unsupported channel marker", ErrInvalidMail)
	}

	recipients, err := mailRecipients(message.Header)
	if err != nil {
		return nil, "", nil, err
	}
	body, err := io.ReadAll(io.LimitReader(message.Body, maxBytes+1))
	if err != nil || int64(len(body)) > maxBytes {
		clear(body)
		return nil, "", nil, fmt.Errorf("%w: oversized MIME body", ErrInvalidMail)
	}

	headers := make(textproto.MIMEHeader, len(message.Header)+4)
	for key, values := range message.Header {
		headers[key] = append([]string(nil), values...)
	}
	headers.Set("From", (&mail.Address{Address: account.EmailAddress}).String())
	headers.Set(ChannelHeader, "1")
	headers.Set(TrackHeader, expectedTrack)
	headers.Set("MIME-Version", "1.0")
	if len(headers.Values("Date")) == 0 {
		headers.Set("Date", now.UTC().Format(time.RFC1123Z))
	} else if len(headers.Values("Date")) != 1 {
		clear(body)
		return nil, "", nil, fmt.Errorf("%w: duplicate Date header", ErrInvalidMail)
	} else if _, err := mail.ParseDate(headers.Get("Date")); err != nil {
		clear(body)
		return nil, "", nil, fmt.Errorf("%w: invalid Date header", ErrInvalidMail)
	}
	if len(headers.Values("Message-ID")) == 0 {
		id := sha256.Sum256(raw)
		headers.Set("Message-ID", "<"+hex.EncodeToString(id[:16])+"@resil.invalid>")
	} else if len(headers.Values("Message-ID")) != 1 || !validMessageID(headers.Get("Message-ID")) {
		clear(body)
		return nil, "", nil, fmt.Errorf("%w: invalid Message-ID header", ErrInvalidMail)
	}
	headers.Del("Bcc")
	headers.Del("DKIM-Signature")

	var output bytes.Buffer
	if err := writeHeaders(&output, headers); err != nil {
		clear(body)
		return nil, "", nil, fmt.Errorf("%w: invalid RFC 5322 header", ErrInvalidMail)
	}
	output.WriteString("\r\n")
	output.Write(body)
	clear(body)
	if int64(output.Len()) > maxBytes {
		return nil, "", nil, fmt.Errorf("%w: message exceeds configured size limit", ErrInvalidMail)
	}
	return output.Bytes(), account.EmailAddress, recipients, nil
}

func validMessageID(value string) bool {
	if len(value) < 3 || value[0] != '<' || value[len(value)-1] != '>' {
		return false
	}
	inner := value[1 : len(value)-1]
	return inner != "" && !strings.ContainsAny(inner, "\r\n <>")
}

func mailRecipients(header mail.Header) ([]string, error) {
	var recipients []string
	seen := make(map[string]struct{})
	for _, field := range []string{"To", "Cc", "Bcc"} {
		for _, value := range mailHeaderValues(header, field) {
			addresses, err := mail.ParseAddressList(value)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid %s header", ErrInvalidMail, field)
			}
			for _, address := range addresses {
				key := strings.ToLower(address.Address)
				if _, exists := seen[key]; exists {
					continue
				}
				seen[key] = struct{}{}
				recipients = append(recipients, address.Address)
			}
		}
	}
	if len(recipients) == 0 {
		return nil, fmt.Errorf("%w: no recipient address", ErrInvalidMail)
	}
	return recipients, nil
}

func validContentType(track, mediaType string, params map[string]string) bool {
	switch track {
	case "private_tunnel":
		return strings.EqualFold(mediaType, PrivateTunnelType) ||
			((strings.EqualFold(mediaType, "application/pkcs7-mime") ||
				strings.EqualFold(mediaType, "application/x-pkcs7-mime")) &&
				strings.EqualFold(params["smime-type"], "enveloped-data"))
	case "public_broadcast":
		return strings.EqualFold(mediaType, "multipart/signed") ||
			strings.EqualFold(mediaType, "multipart/mixed")
	default:
		return false
	}
}

func IsChannelMessage(header mail.Header) bool {
	if len(mailHeaderValues(header, ChannelHeader)) > 0 {
		return true
	}
	contentTypes := mailHeaderValues(header, "Content-Type")
	if len(contentTypes) != 1 {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(contentTypes[0])
	if err != nil {
		return false
	}
	switch strings.ToLower(mediaType) {
	case "multipart/signed", "application/pkcs7-mime", "application/x-pkcs7-mime":
		return true
	default:
		return false
	}
}

func mailHeaderValues(header mail.Header, key string) []string {
	return textproto.MIMEHeader(header).Values(key)
}

func writeHeaders(w io.Writer, headers textproto.MIMEHeader) error {
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range headers[key] {
			if strings.ContainsAny(key+value, "\r\n") || strings.Contains(key, ":") {
				return ErrInvalidMail
			}
			if _, err := fmt.Fprintf(w, "%s: %s\r\n", key, value); err != nil {
				return err
			}
		}
	}
	return nil
}
