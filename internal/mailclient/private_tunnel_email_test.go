package mailclient

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"io"
	"mime"
	"net/mail"
	"strings"
	"testing"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

func TestBuildPrivateTunnelEmailOffersHybridAndCMSFormats(t *testing.T) {
	chain, err := testpki.GenerateChain(testpki.Options{})
	if err != nil {
		t.Fatalf("GenerateChain() error = %v", err)
	}
	pki, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots:              []*x509.Certificate{chain.RootCertificate},
		Intermediates:      []*x509.Certificate{chain.IntermediateCertificate},
		CRLs:               []*x509.RevocationList{chain.RootCRL, chain.IntermediateCRL},
		ClockSkewTolerance: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewOfflinePKI() error = %v", err)
	}
	packet := []byte("hybrid encrypted packet")
	tests := []struct {
		name       string
		protection PrivateTunnelProtection
		recipients []*x509.Certificate
		pki        *cryptocore.OfflinePKI
		wantType   string
		wantSMIME  string
	}{
		{
			name:       "hybrid only",
			protection: PrivateTunnelHybridOnly,
			wantType:   PrivateTunnelType,
		},
		{
			name:       "CMS S/MIME",
			protection: PrivateTunnelCMS,
			recipients: []*x509.Certificate{chain.LeafCertificate},
			pki:        pki,
			wantType:   "application/pkcs7-mime",
			wantSMIME:  "enveloped-data",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raw, err := BuildPrivateTunnelEmail(
				"sender@example.test",
				"receiver@example.test",
				packet,
				test.protection,
				test.recipients,
				test.pki,
			)
			if err != nil {
				t.Fatalf("BuildPrivateTunnelEmail() error = %v", err)
			}
			message, err := mail.ReadMessage(strings.NewReader(string(raw)))
			if err != nil {
				t.Fatalf("mail.ReadMessage() error = %v", err)
			}
			mediaType, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
			if err != nil || mediaType != test.wantType || params["smime-type"] != test.wantSMIME {
				t.Fatalf("Content-Type = (%q, %#v, %v)", mediaType, params, err)
			}
			if message.Header.Get(ChannelHeader) != "" {
				t.Fatal("builder unexpectedly sets a channel header before sender normalization")
			}
			encoded, err := io.ReadAll(message.Body)
			if err != nil {
				t.Fatalf("read email body: %v", err)
			}
			protected, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
			if err != nil {
				t.Fatalf("decode MIME body: %v", err)
			}
			if test.protection == PrivateTunnelCMS {
				decryptor, err := NewPKCS7Decryptor(chain.LeafCertificate, chain.LeafPrivateKey, pki)
				if err != nil {
					t.Fatalf("NewPKCS7Decryptor() error = %v", err)
				}
				protected, err = decryptor.Decrypt(protected)
				if err != nil {
					t.Fatalf("Decrypt() error = %v", err)
				}
			}
			if !bytes.Equal(protected, packet) {
				t.Fatalf("decoded packet = %q, want %q", protected, packet)
			}
		})
	}
}
