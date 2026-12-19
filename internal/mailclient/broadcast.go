package mailclient

import (
	"bytes"
	"errors"
	"fmt"
	"net/mail"
	"net/textproto"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
)

func BuildSignedBroadcastEmail(
	provider cryptocore.CryptoProvider,
	envelope framing.Envelope,
	fromAddress, toAddress string,
) ([]byte, error) {
	if provider == nil || envelope.Track != framing.TrackPublicBroadcast ||
		envelope.CipherSuiteID != framing.CipherSuiteV2HybridPQC ||
		provider.CipherSuite() != cryptocore.SuiteV2HybridPQC {
		return nil, errors.New("mailclient: signed broadcast email requires a v2 provider and envelope")
	}
	if err := envelope.Validate(); err != nil {
		return nil, fmt.Errorf("mailclient: invalid broadcast envelope: %w", err)
	}
	from, err := mail.ParseAddress(fromAddress)
	if err != nil || from.Address != fromAddress {
		return nil, errors.New("mailclient: invalid broadcast sender address")
	}
	to, err := mail.ParseAddress(toAddress)
	if err != nil || to.Address != toAddress {
		return nil, errors.New("mailclient: invalid broadcast recipient address")
	}
	signingBytes, err := envelope.Marshal()
	if err != nil {
		return nil, err
	}
	signature, err := provider.SignBroadcast(signingBytes)
	if err != nil {
		return nil, fmt.Errorf("mailclient: sign broadcast test message: %w", err)
	}
	if err := provider.VerifyBroadcast(signingBytes, signature); err != nil {
		return nil, fmt.Errorf("mailclient: verify locally signed broadcast: %w", err)
	}
	contentType, body, err := cryptocore.BuildBroadcastMIME(signingBytes, signature)
	if err != nil {
		return nil, fmt.Errorf("mailclient: build signed broadcast MIME: %w", err)
	}
	headers := make(textproto.MIMEHeader)
	headers.Set("From", from.String())
	headers.Set("To", to.String())
	headers.Set("Subject", "TACMAIL signed mailbox test")
	headers.Set("Date", time.Now().UTC().Format(time.RFC1123Z))
	headers.Set("Message-ID", fmt.Sprintf("<%s@resil.invalid>", envelope.MsgID))
	headers.Set("MIME-Version", "1.0")
	headers.Set("Content-Type", contentType)
	var message bytes.Buffer
	if err := writeHeaders(&message, headers); err != nil {
		return nil, fmt.Errorf("mailclient: write signed broadcast headers: %w", err)
	}
	message.WriteString("\r\n")
	message.Write(body)
	return message.Bytes(), nil
}
