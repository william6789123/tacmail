package mailclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"strings"

	"github.com/william6789123/tacmail/internal/app"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
)

const maxMailBodyBytes int64 = 20 << 20

type MailProcessor interface {
	ProcessMail(context.Context, string, string, []byte) error
	QuarantineMail(context.Context, string, string, []byte, error) error
}

type ProcessorMailHandler struct {
	Processor    *app.Processor
	CMSDecryptor CMSDecryptor
}

func (h *ProcessorMailHandler) QuarantineMail(
	ctx context.Context,
	_ string,
	_ string,
	raw []byte,
	cause error,
) error {
	if h == nil || h.Processor == nil || ctx == nil || cause == nil {
		return errors.New("mailclient: ProcessorMailHandler is not initialized")
	}
	return h.quarantine(ctx, raw, cause)
}

func (h *ProcessorMailHandler) ProcessMail(
	ctx context.Context,
	_ string,
	_ string,
	raw []byte,
) error {
	if h == nil || h.Processor == nil || ctx == nil {
		return errors.New("mailclient: ProcessorMailHandler is not initialized")
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return h.quarantine(ctx, raw, fmt.Errorf("parse RFC 5322 message: %w", err))
	}
	if !IsChannelMessage(message.Header) {
		return h.quarantine(ctx, raw, errors.New("message has no TACMAIL channel marker or S/MIME type"))
	}
	channelValues := mailHeaderValues(message.Header, ChannelHeader)
	if len(channelValues) > 1 || (len(channelValues) == 1 && channelValues[0] != "1") {
		return h.quarantine(ctx, raw, errors.New("message has an invalid TACMAIL channel marker"))
	}
	trackValues := mailHeaderValues(message.Header, TrackHeader)
	if len(trackValues) != 1 {
		return h.quarantine(ctx, raw, errors.New("message must contain exactly one TACMAIL track"))
	}
	contentTypes := mailHeaderValues(message.Header, "Content-Type")
	if len(contentTypes) != 1 {
		return h.quarantine(ctx, raw, errors.New("message must contain exactly one Content-Type"))
	}
	mediaType, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil {
		return h.quarantine(ctx, raw, errors.New("message has an invalid Content-Type"))
	}
	body, err := io.ReadAll(io.LimitReader(message.Body, maxMailBodyBytes+1))
	if err != nil || int64(len(body)) > maxMailBodyBytes {
		clear(body)
		return h.quarantine(ctx, raw, errors.New("message body is unreadable or oversized"))
	}
	defer clear(body)

	switch trackValues[0] {
	case "private_tunnel":
		return h.processPrivateTunnel(ctx, raw, mediaType, params, message.Header.Get("Content-Transfer-Encoding"), body)
	case "public_broadcast":
		return h.processPublicBroadcast(ctx, raw, contentTypes[0], body)
	default:
		return h.quarantine(ctx, raw, errors.New("unsupported TACMAIL mail track"))
	}
}

func (h *ProcessorMailHandler) processPrivateTunnel(
	ctx context.Context,
	raw []byte,
	mediaType string,
	params map[string]string,
	transferEncoding string,
	body []byte,
) error {
	var encrypted []byte
	switch {
	case strings.EqualFold(mediaType, PrivateTunnelType):
		decoded, err := decodeBase64Body(transferEncoding, body)
		if err != nil {
			return h.quarantine(ctx, raw, err)
		}
		encrypted = decoded
	case (strings.EqualFold(mediaType, "application/pkcs7-mime") ||
		strings.EqualFold(mediaType, "application/x-pkcs7-mime")) &&
		strings.EqualFold(params["smime-type"], "enveloped-data"):
		if !strings.EqualFold(strings.TrimSpace(transferEncoding), "base64") || h.CMSDecryptor == nil {
			return h.quarantine(ctx, raw, errors.New("private tunnel S/MIME envelope cannot be processed"))
		}
		encoded, err := decodeBase64Body(transferEncoding, body)
		if err != nil {
			return h.quarantine(ctx, raw, err)
		}
		decrypted, err := h.CMSDecryptor.Decrypt(encoded)
		clear(encoded)
		if err != nil {
			return h.quarantine(ctx, raw, err)
		}
		encrypted = decrypted
	default:
		return h.quarantine(ctx, raw, errors.New("private tunnel message has an unsupported MIME type"))
	}
	defer clear(encrypted)
	_, err := h.Processor.ProcessPrivateRelay(ctx, encrypted, raw)
	if isStoredQuarantine(err) {
		return nil
	}
	return err
}

func (h *ProcessorMailHandler) processPublicBroadcast(
	ctx context.Context,
	raw []byte,
	contentType string,
	body []byte,
) error {
	serializedEnvelope, signature, err := cryptocore.ParseBroadcastMIME(contentType, body)
	if err != nil {
		return h.quarantine(ctx, raw, err)
	}
	envelope, err := framing.Unmarshal(serializedEnvelope)
	if err != nil {
		return h.quarantine(ctx, raw, err)
	}
	if envelope.Track != framing.TrackPublicBroadcast {
		return h.quarantine(ctx, raw, app.ErrUnsupportedTrack)
	}
	if err := h.Processor.ProcessBroadcast(ctx, envelope, signature, raw); err != nil {
		if isStoredQuarantine(err) {
			return nil
		}
		return err
	}
	return nil
}

func (h *ProcessorMailHandler) quarantine(ctx context.Context, raw []byte, cause error) error {
	err := h.Processor.QuarantineBroadcast(ctx, raw, cause)
	if isStoredQuarantine(err) {
		return nil
	}
	return err
}

func isStoredQuarantine(err error) bool {
	var quarantined *app.QuarantinedError
	return errors.As(err, &quarantined)
}

func decodeBase64Body(encoding string, body []byte) ([]byte, error) {
	if !strings.EqualFold(strings.TrimSpace(encoding), "base64") {
		return nil, errors.New("mailclient: S/MIME content must use base64 transfer encoding")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(string(body))
	if err != nil || len(decoded) == 0 || int64(len(decoded)) > maxMailBodyBytes {
		clear(decoded)
		return nil, errors.New("mailclient: malformed or oversized base64 content")
	}
	return decoded, nil
}
