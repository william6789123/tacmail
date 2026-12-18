package crypto

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

type CipherSuiteID string

const (
	SuiteV1ClassicalSMIME CipherSuiteID = "v1-classical-smime"
	SuiteV2HybridPQC      CipherSuiteID = "v2-hybrid-pqc"
)

var (
	ErrDowngradeRejected  = errors.New("crypto: downgrade rejected")
	ErrTamperedContent    = errors.New("crypto: tampered content")
	ErrNotRecipient       = errors.New("crypto: packet is not addressed to this recipient")
	ErrPlaintextRejected  = errors.New("crypto: plaintext input rejected")
	ErrUnknownSuite       = errors.New("crypto: unknown cipher suite")
	ErrProviderMismatch   = errors.New("crypto: provider does not match cipher suite")
	ErrUntrustedCA        = errors.New("crypto: certificate chain is not trusted")
	ErrExpiredCertificate = errors.New("crypto: certificate is expired or not yet valid")
	ErrRevokedCertificate = errors.New("crypto: certificate is revoked")
	ErrInvalidCRL         = errors.New("crypto: missing, invalid, or stale CRL")
	ErrInvalidCertificate = errors.New("crypto: invalid certificate")
	ErrUnknownKey         = errors.New("crypto: public key is not in the local trust store")
	ErrInvalidKey         = errors.New("crypto: invalid key")
	ErrInvalidSignature   = errors.New("crypto: invalid signature")
	ErrInvalidMessage     = errors.New("crypto: invalid broadcast message")
)

type Fingerprint [sha256.Size]byte

func (f Fingerprint) String() string {
	return hex.EncodeToString(f[:])
}

func FingerprintFromBytes(data []byte) (Fingerprint, error) {
	var fingerprint Fingerprint
	if len(data) != len(fingerprint) {
		return fingerprint, fmt.Errorf("fingerprint must be %d bytes", len(fingerprint))
	}
	copy(fingerprint[:], data)
	return fingerprint, nil
}

func CertificateFingerprint(cert *x509.Certificate) (Fingerprint, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return Fingerprint{}, ErrInvalidCertificate
	}
	return sha256.Sum256(cert.Raw), nil
}

type BroadcastSignature struct {
	CipherSuiteID     CipherSuiteID
	SignerFingerprint Fingerprint
	PKCS7Signature    []byte
	Ed25519Signature  []byte
	MLDSASignature    []byte
}

type G2GSignature struct {
	CipherSuiteID     CipherSuiteID
	SignerFingerprint Fingerprint
	PKCS7Signature    []byte
	Ed25519Signature  []byte
	MLDSASignature    []byte
}

type G2GSigner interface {
	SignG2G([]byte) (G2GSignature, error)
}

type G2GVerifier interface {
	VerifyG2G([]byte, G2GSignature) error
}

type CryptoProvider interface {
	CipherSuite() CipherSuiteID
	SealG2G(recipient Fingerprint, plaintext []byte) ([]byte, error)
	OpenG2G(packet []byte) ([]byte, error)
	SignBroadcast(message []byte) (BroadcastSignature, error)
	VerifyBroadcast(message []byte, signature BroadcastSignature) error
}

type Policy struct {
	RequireHybridPQC bool
}

func (p Policy) ValidateSuite(suite CipherSuiteID) error {
	if p.RequireHybridPQC && suite != SuiteV2HybridPQC {
		return fmt.Errorf("%w: received %q", ErrDowngradeRejected, suite)
	}
	switch suite {
	case SuiteV1ClassicalSMIME, SuiteV2HybridPQC:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrUnknownSuite, suite)
	}
}

func SelectProvider(
	suite CipherSuiteID,
	policy Policy,
	providers map[CipherSuiteID]CryptoProvider,
) (CryptoProvider, error) {
	if err := policy.ValidateSuite(suite); err != nil {
		return nil, err
	}
	provider, ok := providers[suite]
	if !ok || provider == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownSuite, suite)
	}
	if provider.CipherSuite() != suite {
		return nil, ErrProviderMismatch
	}
	return provider, nil
}

// PacketSuite reads and policy-checks the cryptographic suite code.
func PacketSuite(packet []byte, policy Policy) (CipherSuiteID, error) {
	return readPacketSuite(packet, policy)
}

type ClassicalIdentity struct {
	Certificate *x509.Certificate
	PrivateKey  crypto.PrivateKey
	Chain       []*x509.Certificate
}

type TrustStore struct {
	mu           sync.RWMutex
	pki          *OfflinePKI
	certificates map[Fingerprint]*x509.Certificate
	hybridKeys   map[Fingerprint]trustedHybridKey
}

type trustedHybridKey struct {
	publicKey              HybridPublicKey
	certificate            *x509.Certificate
	certificateFingerprint Fingerprint
}

func NewTrustStore(pki *OfflinePKI) (*TrustStore, error) {
	if pki == nil {
		return nil, errors.New("crypto: offline PKI is required")
	}
	return &TrustStore{
		pki:          pki,
		certificates: make(map[Fingerprint]*x509.Certificate),
		hybridKeys:   make(map[Fingerprint]trustedHybridKey),
	}, nil
}

func (s *TrustStore) AddCertificate(cert *x509.Certificate) (Fingerprint, error) {
	fingerprint, err := CertificateFingerprint(cert)
	if err != nil {
		return Fingerprint{}, err
	}
	cloned, err := cloneCertificate(cert)
	if err != nil {
		return Fingerprint{}, err
	}
	s.mu.Lock()
	s.certificates[fingerprint] = cloned
	s.mu.Unlock()
	return fingerprint, nil
}

func (s *TrustStore) AddHybridKey(key HybridPublicKey, signerCertificate *x509.Certificate) (Fingerprint, error) {
	if err := key.Validate(); err != nil {
		return Fingerprint{}, err
	}
	certificateFingerprint, err := CertificateFingerprint(signerCertificate)
	if err != nil {
		return Fingerprint{}, err
	}
	clonedCertificate, err := cloneCertificate(signerCertificate)
	if err != nil {
		return Fingerprint{}, err
	}
	if err := s.pki.VerifyCertificate(
		clonedCertificate,
		nil,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	); err != nil {
		return Fingerprint{}, err
	}
	fingerprint := key.Fingerprint()
	s.mu.Lock()
	s.hybridKeys[fingerprint] = trustedHybridKey{
		publicKey:              key.clone(),
		certificate:            clonedCertificate,
		certificateFingerprint: certificateFingerprint,
	}
	s.mu.Unlock()
	return fingerprint, nil
}

func (s *TrustStore) LookupCertificate(fingerprint Fingerprint) (*x509.Certificate, bool) {
	s.mu.RLock()
	cert, ok := s.certificates[fingerprint]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	cloned, err := cloneCertificate(cert)
	if err != nil {
		return nil, false
	}
	return cloned, true
}

func (s *TrustStore) LookupHybridKey(fingerprint Fingerprint) (HybridPublicKey, *x509.Certificate, Fingerprint, bool) {
	s.mu.RLock()
	entry, ok := s.hybridKeys[fingerprint]
	s.mu.RUnlock()
	if !ok {
		return HybridPublicKey{}, nil, Fingerprint{}, false
	}
	cert, err := cloneCertificate(entry.certificate)
	if err != nil {
		return HybridPublicKey{}, nil, Fingerprint{}, false
	}
	return entry.publicKey.clone(), cert, entry.certificateFingerprint, true
}

func (s *TrustStore) offlinePKI() *OfflinePKI {
	return s.pki
}
