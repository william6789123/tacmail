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

type hybridSignature struct {
	cipherSuiteID     CipherSuiteID
	signerFingerprint Fingerprint
	pkcs7Signature    []byte
	ed25519Signature  []byte
	mldsaSignature    []byte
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
	digest := hybridG2GDigest(message)
	signature, err := p.signHybridSignature(message, digest, []byte(hybridG2GDomain))
	if err != nil {
		return G2GSignature{}, err
	}
	return G2GSignature{
		CipherSuiteID:     signature.cipherSuiteID,
		SignerFingerprint: signature.signerFingerprint,
		PKCS7Signature:    signature.pkcs7Signature,
		Ed25519Signature:  signature.ed25519Signature,
		MLDSASignature:    signature.mldsaSignature,
	}, nil
}

func (p *HybridProvider) VerifyG2G(message []byte, signature G2GSignature) error {
	digest := hybridG2GDigest(message)
	return p.verifyHybridSignature(message, hybridSignature{
		cipherSuiteID:     signature.CipherSuiteID,
		signerFingerprint: signature.SignerFingerprint,
		pkcs7Signature:    signature.PKCS7Signature,
		ed25519Signature:  signature.Ed25519Signature,
		mldsaSignature:    signature.MLDSASignature,
	}, digest, []byte(hybridG2GDomain))
}

func (p *HybridProvider) SignBroadcast(message []byte) (BroadcastSignature, error) {
	digest := hybridBroadcastDigest(canonicalBroadcastMessage(message))
	signature, err := p.signHybridSignature(message, digest, []byte(hybridBroadcastDomain))
	if err != nil {
		return BroadcastSignature{}, err
	}
	return BroadcastSignature{
		CipherSuiteID:     signature.cipherSuiteID,
		SignerFingerprint: signature.signerFingerprint,
		PKCS7Signature:    signature.pkcs7Signature,
		Ed25519Signature:  signature.ed25519Signature,
		MLDSASignature:    signature.mldsaSignature,
	}, nil
}

func (p *HybridProvider) VerifyBroadcast(message []byte, signature BroadcastSignature) error {
	digest := hybridBroadcastDigest(canonicalBroadcastMessage(message))
	return p.verifyHybridSignature(message, hybridSignature{
		cipherSuiteID:     signature.CipherSuiteID,
		signerFingerprint: signature.SignerFingerprint,
		pkcs7Signature:    signature.PKCS7Signature,
		ed25519Signature:  signature.Ed25519Signature,
		mldsaSignature:    signature.MLDSASignature,
	}, digest, []byte(hybridBroadcastDomain))
}

func (p *HybridProvider) signHybridSignature(
	message []byte,
	digest [sha256.Size]byte,
	domain []byte,
) (hybridSignature, error) {
	if err := validateBroadcastMessage(message); err != nil {
		return hybridSignature{}, err
	}
	if err := p.policy.ValidateSuite(p.CipherSuite()); err != nil {
		return hybridSignature{}, err
	}
	if err := p.keyPair.validate(); err != nil {
		return hybridSignature{}, err
	}
	if err := validateClassicalIdentity(p.identity, p.trust.offlinePKI()); err != nil {
		return hybridSignature{}, err
	}
	classicalSignature, err := signPKCS7(classicalSignedEntity(message), p.identity)
	if err != nil {
		return hybridSignature{}, err
	}
	ed25519Signature := ed25519.Sign(p.keyPair.ed25519Private, digest[:])
	mldsaSignature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(
		p.keyPair.mldsaPrivate,
		digest[:],
		domain,
		true,
		mldsaSignature,
	); err != nil {
		return hybridSignature{}, fmt.Errorf("sign ML-DSA-65: %w", err)
	}
	return hybridSignature{
		cipherSuiteID:     p.CipherSuite(),
		signerFingerprint: p.keyPair.Public.Fingerprint(),
		pkcs7Signature:    classicalSignature,
		ed25519Signature:  ed25519Signature,
		mldsaSignature:    mldsaSignature,
	}, nil
}

func (p *HybridProvider) verifyHybridSignature(
	message []byte,
	signature hybridSignature,
	digest [sha256.Size]byte,
	domain []byte,
) error {
	if err := validateBroadcastMessage(message); err != nil {
		return err
	}
	if err := p.policy.ValidateSuite(signature.cipherSuiteID); err != nil {
		return err
	}
	if signature.cipherSuiteID != p.CipherSuite() {
		return ErrProviderMismatch
	}
	classicalSigner, err := verifyPKCS7(
		classicalSignedEntity(message),
		signature.pkcs7Signature,
		p.trust.offlinePKI(),
	)
	if err != nil {
		return err
	}
	key, _, expectedCertificateFingerprint, ok := p.trust.LookupHybridKey(signature.signerFingerprint)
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
	if len(signature.ed25519Signature) != ed25519.SignatureSize ||
		len(signature.mldsaSignature) != mldsa65.SignatureSize {
		return ErrTamperedContent
	}
	ed25519Valid := ed25519.Verify(key.Ed25519, digest[:], signature.ed25519Signature)
	var mldsaPublicKey mldsa65.PublicKey
	if err := mldsaPublicKey.UnmarshalBinary(key.MLDSA); err != nil {
		return ErrUnknownKey
	}
	mldsaValid := mldsa65.Verify(
		&mldsaPublicKey,
		digest[:],
		domain,
		signature.mldsaSignature,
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
