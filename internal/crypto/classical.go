package crypto

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/smallstep/pkcs7"
)

type ClassicalProvider struct {
	identity ClassicalIdentity
	trust    *TrustStore
	policy   Policy
}

func NewClassicalProvider(identity ClassicalIdentity, trust *TrustStore, policy Policy) (*ClassicalProvider, error) {
	if policy.RequireHybridPQC {
		return nil, ErrDowngradeRejected
	}
	if trust == nil {
		return nil, errors.New("crypto: trust store is required")
	}
	identity, err := cloneClassicalIdentity(identity)
	if err != nil {
		return nil, err
	}
	if err := validateClassicalIdentity(identity, trust.offlinePKI()); err != nil {
		return nil, err
	}
	return &ClassicalProvider{identity: identity, trust: trust, policy: policy}, nil
}

func (p *ClassicalProvider) CipherSuite() CipherSuiteID {
	return SuiteV1ClassicalSMIME
}

func (p *ClassicalProvider) SealG2G(recipient Fingerprint, plaintext []byte) ([]byte, error) {
	if err := p.policy.ValidateSuite(p.CipherSuite()); err != nil {
		return nil, err
	}
	cert, ok := p.trust.LookupCertificate(recipient)
	if !ok {
		return nil, ErrUnknownKey
	}
	if err := validateRecipientCertificate(cert, p.trust.offlinePKI()); err != nil {
		return nil, err
	}
	encoded, err := encryptPKCS7(plaintext, cert)
	if err != nil {
		return nil, fmt.Errorf("%w: PKCS#7 encryption failed", ErrTamperedContent)
	}
	prefix, _ := packetPrefix(p.CipherSuite())
	return append(prefix, encoded...), nil
}

func (p *ClassicalProvider) OpenG2G(packet []byte) ([]byte, error) {
	suite, err := readPacketSuite(packet, p.policy)
	if err != nil {
		return nil, err
	}
	if suite != p.CipherSuite() {
		return nil, ErrProviderMismatch
	}
	if err := validateClassicalIdentity(p.identity, p.trust.offlinePKI()); err != nil {
		return nil, err
	}
	if err := validateEncryptedPKCS7(packet[4:], p.identity.Certificate); err != nil {
		return nil, err
	}
	parsed, err := pkcs7.Parse(packet[4:])
	if err != nil {
		return nil, fmt.Errorf("%w: parse PKCS#7 envelope", ErrTamperedContent)
	}
	plaintext, err := parsed.Decrypt(p.identity.Certificate, p.identity.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("%w: PKCS#7 decryption failed", ErrTamperedContent)
	}
	return plaintext, nil
}

func (p *ClassicalProvider) SignBroadcast(message []byte) (BroadcastSignature, error) {
	if err := validateBroadcastMessage(message); err != nil {
		return BroadcastSignature{}, err
	}
	if err := p.policy.ValidateSuite(p.CipherSuite()); err != nil {
		return BroadcastSignature{}, err
	}
	if err := validateClassicalIdentity(p.identity, p.trust.offlinePKI()); err != nil {
		return BroadcastSignature{}, err
	}
	encoded, err := signPKCS7(classicalSignedEntity(message), p.identity)
	if err != nil {
		return BroadcastSignature{}, err
	}
	fingerprint, err := CertificateFingerprint(p.identity.Certificate)
	if err != nil {
		return BroadcastSignature{}, err
	}
	return BroadcastSignature{
		CipherSuiteID:     p.CipherSuite(),
		SignerFingerprint: fingerprint,
		PKCS7Signature:    encoded,
	}, nil
}

func (p *ClassicalProvider) VerifyBroadcast(message []byte, signature BroadcastSignature) error {
	if err := validateBroadcastMessage(message); err != nil {
		return err
	}
	if err := p.policy.ValidateSuite(signature.CipherSuiteID); err != nil {
		return err
	}
	if signature.CipherSuiteID != p.CipherSuite() {
		return ErrProviderMismatch
	}
	signer, err := verifyPKCS7(
		classicalSignedEntity(message),
		signature.PKCS7Signature,
		p.trust.offlinePKI(),
	)
	if err != nil {
		return err
	}
	fingerprint, err := CertificateFingerprint(signer)
	if err != nil {
		return err
	}
	if !bytes.Equal(fingerprint[:], signature.SignerFingerprint[:]) {
		return ErrTamperedContent
	}
	return nil
}
