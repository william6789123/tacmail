package mailclient

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/smallstep/pkcs7"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/relay"
)

type CMSDecryptor interface {
	Decrypt([]byte) ([]byte, error)
}

type PKCS7Decryptor struct {
	certificate *x509.Certificate
	privateKey  *rsa.PrivateKey
}

func init() {
	// Override the dependency's legacy DES and RSA PKCS#1 v1.5 defaults.
	pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES256GCM
	pkcs7.KeyEncryptionAlgorithm = pkcs7.OIDEncryptionAlgorithmRSAESOAEP
	pkcs7.KeyEncryptionHash = crypto.SHA256
}

func EncryptPrivateTunnelCMS(
	packet []byte,
	recipients []*x509.Certificate,
	pki *cryptocore.OfflinePKI,
) ([]byte, error) {
	if len(packet) == 0 || len(packet) > relay.PacketSize || len(recipients) == 0 || pki == nil {
		return nil, errors.New("mailclient: invalid private tunnel CMS input")
	}
	for _, certificate := range recipients {
		if certificate == nil {
			return nil, errors.New("mailclient: private tunnel recipient certificate is required")
		}
		if err := pki.VerifyCertificate(
			certificate,
			nil,
			[]x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		); err != nil {
			return nil, fmt.Errorf("mailclient: private tunnel recipient failed offline PKI validation: %w", err)
		}
		if _, ok := certificate.PublicKey.(*rsa.PublicKey); !ok {
			return nil, errors.New("mailclient: CMS recipients must use RSA certificates")
		}
	}
	encrypted, err := pkcs7.Encrypt(packet, recipients)
	if err != nil {
		return nil, fmt.Errorf("mailclient: encrypt private tunnel as CMS: %w", err)
	}
	return encrypted, nil
}

func NewPKCS7Decryptor(
	certificate *x509.Certificate,
	privateKey crypto.PrivateKey,
	pki *cryptocore.OfflinePKI,
) (*PKCS7Decryptor, error) {
	if certificate == nil || privateKey == nil || pki == nil {
		return nil, errors.New("mailclient: certificate, private key, and offline PKI are required")
	}
	if err := pki.VerifyCertificate(
		certificate,
		nil,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	); err != nil {
		return nil, fmt.Errorf("mailclient: recipient certificate failed offline PKI validation: %w", err)
	}
	rsaKey, ok := privateKey.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("mailclient: CMS recipient private key must be RSA")
	}
	certificatePublic, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return nil, errors.New("mailclient: invalid recipient certificate public key")
	}
	privatePublic, err := x509.MarshalPKIXPublicKey(rsaKey.Public())
	if err != nil || !bytes.Equal(certificatePublic, privatePublic) {
		return nil, errors.New("mailclient: recipient certificate and private key do not match")
	}
	return &PKCS7Decryptor{certificate: certificate, privateKey: rsaKey}, nil
}

func (d *PKCS7Decryptor) Decrypt(encoded []byte) ([]byte, error) {
	if d == nil || d.certificate == nil || d.privateKey == nil ||
		len(encoded) == 0 || len(encoded) > 16<<20 {
		return nil, errors.New("mailclient: invalid encrypted S/MIME content")
	}
	message, err := pkcs7.Parse(encoded)
	if err != nil {
		return nil, errors.New("mailclient: invalid CMS envelope")
	}
	plaintext, err := message.Decrypt(d.certificate, d.privateKey)
	if err != nil {
		return nil, errors.New("mailclient: CMS decryption failed")
	}
	if len(plaintext) == 0 || len(plaintext) > relay.PacketSize {
		clear(plaintext)
		return nil, errors.New("mailclient: decrypted private tunnel payload has invalid size")
	}
	return plaintext, nil
}
