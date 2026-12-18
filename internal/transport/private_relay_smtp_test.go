package transport_test

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/william6789123/tacmail/internal/transport"
)

func TestPrivateRelaySMTPBuildsScrubbedFixedPacketMessage(t *testing.T) {
	sender, err := transport.NewPrivateRelaySMTPSender(transport.PrivateRelaySMTPConfig{
		RelayAddress:    "relay.example:465",
		TLSMode:         transport.TLSImplicit,
		RouteDomain:     "routes.example",
		Recipient:       "relay-inbox@routes.example",
		DialTimeout:     time.Second,
		WriteTimeout:    time.Second,
		MaxMessageBytes: 16 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	packet := bytes.Repeat([]byte{0x5C}, 8192)
	raw, fromAddress, err := sender.BuildMessage(packet)
	if err != nil {
		t.Fatalf("BuildMessage() error = %v", err)
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ReadMessage() error = %v", err)
	}
	for _, header := range []string{
		"Content-Transfer-Encoding",
		"Content-Type",
		"From",
		"Message-Id",
		"MIME-Version",
	} {
		if message.Header.Get(header) == "" {
			t.Fatalf("header %s is missing", header)
		}
	}
	for _, forbidden := range []string{
		"Received",
		"X-Originating-IP",
		"Sender",
		"Reply-To",
		"Subject",
		"To",
		"relay-inbox@routes.example",
	} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("scrubbed message contains %s header", forbidden)
		}
	}
	if !strings.HasPrefix(fromAddress, "route-") || strings.Contains(fromAddress, "sender") {
		t.Fatalf("MAIL FROM address is not an opaque route: %q", fromAddress)
	}
	encoded, err := io.ReadAll(message.Body)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(encoded)), ""))
	if err != nil || !bytes.Equal(decoded, packet) {
		t.Fatalf("decoded SMTP attachment length = %d, error = %v", len(decoded), err)
	}
}

func TestPrivateRelaySMTPRejectsInvalidTLSRouteAndPacket(t *testing.T) {
	config := transport.PrivateRelaySMTPConfig{
		RelayAddress:    "relay.example:25",
		TLSMode:         transport.TLSImplicit,
		RouteDomain:     "routes.example",
		Recipient:       "relay-inbox@routes.example",
		DialTimeout:     time.Second,
		WriteTimeout:    time.Second,
		MaxMessageBytes: 16 << 10,
	}
	if _, err := transport.NewPrivateRelaySMTPSender(config); err == nil {
		t.Fatal("NewPrivateRelaySMTPSender accepted port 25")
	}
	config.RelayAddress = "relay.example:465"
	config.TLSConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- constructor must reject this setting.
	if _, err := transport.NewPrivateRelaySMTPSender(config); err == nil {
		t.Fatal("NewPrivateRelaySMTPSender accepted disabled TLS verification")
	}
	config.TLSConfig = nil
	sender, err := transport.NewPrivateRelaySMTPSender(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sender.BuildMessage([]byte("short")); err == nil {
		t.Fatal("BuildMessage accepted a non-fixed-size packet")
	}
}
