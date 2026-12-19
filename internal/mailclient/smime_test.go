package mailclient

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

func TestCMSRecipientMustPassOfflineCRLValidation(t *testing.T) {
	chain, err := testpki.GenerateRevokedChain(time.Now())
	if err != nil {
		t.Fatalf("GenerateRevokedChain() error = %v", err)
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
	if _, err := EncryptPrivateTunnelCMS([]byte("ciphertext"), []*x509.Certificate{chain.LeafCertificate}, pki); !errors.Is(err, cryptocore.ErrRevokedCertificate) {
		t.Fatalf("EncryptPrivateTunnelCMS(revoked recipient) error = %v, want CRL rejection", err)
	}
	if _, err := NewPKCS7Decryptor(chain.LeafCertificate, chain.LeafPrivateKey, pki); err == nil {
		t.Fatal("NewPKCS7Decryptor() accepted a CRL-revoked recipient certificate")
	}
}
