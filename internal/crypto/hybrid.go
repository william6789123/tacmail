package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	hybridBroadcastDomain = "resil/v2/broadcast\x00"
	hybridG2GDomain       = "resil/v2/private-relay\x00"
)

type HybridProvider struct {
	keyPair  *HybridKeyPair
	identity ClassicalIdentity
	trust    *TrustStore
	policy   Policy
}

func NewHybridProvider(
	keyPair *HybridKeyPair,
	identity ClassicalIdentity,
	trust *TrustStore,
	policy Policy,
) (*HybridProvider, error) {
	if trust == nil {
		return nil, errors.New("crypto: trust store is required")
	}
	if err := keyPair.validate(); err != nil {
		return nil, err
	}
	identity, err := cloneClassicalIdentity(identity)
	if err != nil {
		return nil, err
	}
	if err := validateClassicalIdentity(identity, trust.offlinePKI()); err != nil {
		return nil, err
	}
	return &HybridProvider{
		keyPair:  keyPair,
		identity: identity,
		trust:    trust,
		policy:   policy,
	}, nil
}

func (p *HybridProvider) CipherSuite() CipherSuiteID {
	return SuiteV2HybridPQC
}

func (p *HybridProvider) SealG2G(recipient Fingerprint, plaintext []byte) ([]byte, error) {
	if err := p.policy.ValidateSuite(p.CipherSuite()); err != nil {
		return nil, err
	}
	recipientKey, recipientCertificate, _, ok := p.trust.LookupHybridKey(recipient)
	if !ok {
		return nil, ErrUnknownKey
	}
	if err := p.trust.offlinePKI().VerifyCertificate(
		recipientCertificate,
		nil,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	); err != nil {
		return nil, err
	}
	return sealHybridPacket(recipientKey, plaintext)
}

func (p *HybridProvider) OpenG2G(packet []byte) ([]byte, error) {
	suite, err := readPacketSuite(packet, p.policy)
	if err != nil {
		return nil, err
	}
	if suite != p.CipherSuite() {
		return nil, ErrProviderMismatch
	}
	header, err := parseHybridPacket(packet)
	if err != nil {
		return nil, err
	}
	return openHybridPacket(p.keyPair, packet, header)
}

func (p *HybridProvider) SignG2G(message []byte) (G2GSignature, error) {
	if err := validateBroadcastMessage(message); err != nil {
		return G2GSignature{}, err
	}
	if err := p.policy.ValidateSuite(p.CipherSuite()); err != nil {
		return G2GSignature{}, err
	}
	if err := p.keyPair.validate(); err != nil {
		return G2GSignature{}, err
	}
	if err := validateClassicalIdentity(p.identity, p.trust.offlinePKI()); err != nil {
		return G2GSignature{}, err
	}
	classicalSignature, err := signPKCS7(classicalSignedEntity(message), p.identity)
	if err != nil {
		return G2GSignature{}, err
	}
	digest := hybridG2GDigest(message)
	ed25519Signature := ed25519.Sign(p.keyPair.ed25519Private, digest[:])
	mldsaSignature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(
		p.keyPair.mldsaPrivate,
		digest[:],
		[]byte(hybridG2GDomain),
		true,
		mldsaSignature,
	); err != nil {
		return G2GSignature{}, fmt.Errorf("sign ML-DSA-65 private relay message: %w", err)
	}
	return G2GSignature{
		CipherSuiteID:     p.CipherSuite(),
		SignerFingerprint: p.keyPair.Public.Fingerprint(),
		PKCS7Signature:    classicalSignature,
		Ed25519Signature:  ed25519Signature,
		MLDSASignature:    mldsaSignature,
	}, nil
}

func (p *HybridProvider) VerifyG2G(message []byte, signature G2GSignature) error {
	if err := validateBroadcastMessage(message); err != nil {
		return err
	}
	if err := p.policy.ValidateSuite(signature.CipherSuiteID); err != nil {
		return err
	}
	if signature.CipherSuiteID != p.CipherSuite() {
		return ErrProviderMismatch
	}
	classicalSigner, err := verifyPKCS7(
		classicalSignedEntity(message),
		signature.PKCS7Signature,
		p.trust.offlinePKI(),
	)
	if err != nil {
		return err
	}
	key, _, expectedCertificateFingerprint, ok := p.trust.LookupHybridKey(signature.SignerFingerprint)
	if !ok {
		return ErrUnknownKey
	}
	classicalFingerprint, err := CertificateFingerprint(classicalSigner)
	if err != nil {
		return err
	}
	if !bytes.Equal(classicalFingerprint[:], expectedCertificateFingerprint[:]) {
		return fmt.Errorf("%w: classical and hybrid signer identities differ", ErrTamperedContent)
	}
	if len(signature.Ed25519Signature) != ed25519.SignatureSize ||
		len(signature.MLDSASignature) != mldsa65.SignatureSize {
		return ErrTamperedContent
	}
	digest := hybridG2GDigest(message)
	ed25519Valid := ed25519.Verify(key.Ed25519, digest[:], signature.Ed25519Signature)
	var mldsaPublicKey mldsa65.PublicKey
	if err := mldsaPublicKey.UnmarshalBinary(key.MLDSA); err != nil {
		return ErrUnknownKey
	}
	mldsaValid := mldsa65.Verify(
		&mldsaPublicKey,
		digest[:],
		[]byte(hybridG2GDomain),
		signature.MLDSASignature,
	)
	if !ed25519Valid || !mldsaValid {
		return ErrTamperedContent
	}
	return nil
}

func (p *HybridProvider) SignBroadcast(message []byte) (BroadcastSignature, error) {
	if err := validateBroadcastMessage(message); err != nil {
		return BroadcastSignature{}, err
	}
	if err := p.policy.ValidateSuite(p.CipherSuite()); err != nil {
		return BroadcastSignature{}, err
	}
	if err := p.keyPair.validate(); err != nil {
		return BroadcastSignature{}, err
	}
	if err := validateClassicalIdentity(p.identity, p.trust.offlinePKI()); err != nil {
		return BroadcastSignature{}, err
	}
	classicalSignature, err := signPKCS7(classicalSignedEntity(message), p.identity)
	if err != nil {
		return BroadcastSignature{}, err
	}

	canonicalMessage := canonicalBroadcastMessage(message)
	digest := hybridBroadcastDigest(canonicalMessage)
	ed25519Signature := ed25519.Sign(p.keyPair.ed25519Private, digest[:])
	mldsaSignature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(
		p.keyPair.mldsaPrivate,
		digest[:],
		[]byte(hybridBroadcastDomain),
		true,
		mldsaSignature,
	); err != nil {
		return BroadcastSignature{}, fmt.Errorf("sign ML-DSA-65 broadcast: %w", err)
	}
	return BroadcastSignature{
		CipherSuiteID:     p.CipherSuite(),
		SignerFingerprint: p.keyPair.Public.Fingerprint(),
		PKCS7Signature:    classicalSignature,
		Ed25519Signature:  ed25519Signature,
		MLDSASignature:    mldsaSignature,
	}, nil
}

func (p *HybridProvider) VerifyBroadcast(message []byte, signature BroadcastSignature) error {
	if err := validateBroadcastMessage(message); err != nil {
		return err
	}
	if err := p.policy.ValidateSuite(signature.CipherSuiteID); err != nil {
		return err
	}
	if signature.CipherSuiteID != p.CipherSuite() {
		return ErrProviderMismatch
	}
	classicalSigner, err := verifyPKCS7(
		classicalSignedEntity(message),
		signature.PKCS7Signature,
		p.trust.offlinePKI(),
	)
	if err != nil {
		return err
	}
	key, _, expectedCertificateFingerprint, ok := p.trust.LookupHybridKey(signature.SignerFingerprint)
	if !ok {
		return ErrUnknownKey
	}
	classicalFingerprint, err := CertificateFingerprint(classicalSigner)
	if err != nil {
		return err
	}
	if !bytes.Equal(classicalFingerprint[:], expectedCertificateFingerprint[:]) {
		return fmt.Errorf("%w: classical and hybrid signer identities differ", ErrTamperedContent)
	}
	if len(signature.Ed25519Signature) != ed25519.SignatureSize ||
		len(signature.MLDSASignature) != mldsa65.SignatureSize {
		return ErrTamperedContent
	}

	digest := hybridBroadcastDigest(canonicalBroadcastMessage(message))
	ed25519Valid := ed25519.Verify(key.Ed25519, digest[:], signature.Ed25519Signature)
	var mldsaPublicKey mldsa65.PublicKey
	if err := mldsaPublicKey.UnmarshalBinary(key.MLDSA); err != nil {
		return ErrUnknownKey
	}
	mldsaValid := mldsa65.Verify(
		&mldsaPublicKey,
		digest[:],
		[]byte(hybridBroadcastDomain),
		signature.MLDSASignature,
	)
	if !ed25519Valid || !mldsaValid {
		return ErrTamperedContent
	}
	return nil
}

func hybridG2GDigest(message []byte) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte(hybridG2GDomain))
	_, _ = hash.Write(message)
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func hybridBroadcastDigest(message []byte) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte(hybridBroadcastDomain))
	_, _ = hash.Write(message)
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}
