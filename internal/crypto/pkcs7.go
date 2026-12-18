package crypto

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"sync"

	"github.com/smallstep/pkcs7"
)

var pkcs7EncryptionMu sync.Mutex

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type cmsEnvelopedData struct {
	Version              int
	RecipientInfos       []cmsRecipientInfo `asn1:"set"`
	EncryptedContentInfo cmsEncryptedContentInfo
}

type cmsRecipientInfo struct {
	Version                int
	IssuerAndSerial        cmsIssuerAndSerial
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedKey           []byte
}

type cmsIssuerAndSerial struct {
	IssuerName   asn1.RawValue
	SerialNumber *big.Int
}

type cmsEncryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           asn1.RawValue `asn1:"tag:0,optional"`
}

func encryptPKCS7(content []byte, recipient *x509.Certificate) ([]byte, error) {
	pkcs7EncryptionMu.Lock()
	defer pkcs7EncryptionMu.Unlock()

	oldContentAlgorithm := pkcs7.ContentEncryptionAlgorithm
	oldKeyAlgorithm := append(asn1.ObjectIdentifier(nil), pkcs7.KeyEncryptionAlgorithm...)
	oldKeyHash := pkcs7.KeyEncryptionHash
	pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES256GCM
	pkcs7.KeyEncryptionAlgorithm = append(asn1.ObjectIdentifier(nil), pkcs7.OIDEncryptionAlgorithmRSAESOAEP...)
	pkcs7.KeyEncryptionHash = crypto.SHA256
	defer func() {
		pkcs7.ContentEncryptionAlgorithm = oldContentAlgorithm
		pkcs7.KeyEncryptionAlgorithm = oldKeyAlgorithm
		pkcs7.KeyEncryptionHash = oldKeyHash
	}()

	return pkcs7.Encrypt(content, []*x509.Certificate{recipient})
}

func validateEncryptedPKCS7(encoded []byte, recipient *x509.Certificate) error {
	var contentInfo cmsContentInfo
	rest, err := asn1.Unmarshal(encoded, &contentInfo)
	if err != nil || len(rest) != 0 ||
		!contentInfo.ContentType.Equal(pkcs7.OIDEnvelopedData) {
		return fmt.Errorf("%w: invalid PKCS#7 enveloped data", ErrTamperedContent)
	}
	var envelope cmsEnvelopedData
	rest, err = asn1.Unmarshal(contentInfo.Content.Bytes, &envelope)
	if err != nil || len(rest) != 0 || len(envelope.RecipientInfos) == 0 ||
		!envelope.EncryptedContentInfo.ContentType.Equal(pkcs7.OIDData) ||
		!envelope.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm.Equal(pkcs7.OIDEncryptionAlgorithmAES256GCM) {
		return fmt.Errorf("%w: unsupported PKCS#7 encryption algorithms", ErrTamperedContent)
	}

	for _, info := range envelope.RecipientInfos {
		if !bytes.Equal(info.IssuerAndSerial.IssuerName.FullBytes, recipient.RawIssuer) ||
			!serialNumbersEqual(info.IssuerAndSerial.SerialNumber, recipient.SerialNumber) {
			continue
		}
		if !info.KeyEncryptionAlgorithm.Algorithm.Equal(pkcs7.OIDEncryptionAlgorithmRSAESOAEP) {
			return fmt.Errorf("%w: PKCS#7 recipient must use RSA-OAEP", ErrTamperedContent)
		}
		return nil
	}
	return fmt.Errorf("%w: PKCS#7 envelope has no matching recipient", ErrTamperedContent)
}

func signPKCS7(content []byte, identity ClassicalIdentity) ([]byte, error) {
	signedData, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, fmt.Errorf("create PKCS#7 signed data: %w", err)
	}
	signedData.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := signedData.AddSignerChain(
		identity.Certificate,
		identity.PrivateKey,
		identity.Chain,
		pkcs7.SignerInfoConfig{},
	); err != nil {
		return nil, fmt.Errorf("add PKCS#7 signer: %w", err)
	}
	signedData.Detach()
	encoded, err := signedData.Finish()
	if err != nil {
		return nil, fmt.Errorf("finish PKCS#7 signature: %w", err)
	}
	return encoded, nil
}

func verifyPKCS7(content, encoded []byte, pki *OfflinePKI) (*x509.Certificate, error) {
	if pki == nil {
		return nil, ErrUntrustedCA
	}
	signedData, err := pkcs7.Parse(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: parse PKCS#7 signature", ErrTamperedContent)
	}
	signer := signedData.GetOnlySigner()
	if signer == nil {
		return nil, fmt.Errorf("%w: expected exactly one PKCS#7 signer", ErrInvalidSignature)
	}
	_, validationTime, err := pki.verifyCertificate(
		signer,
		signedData.Certificates,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	)
	if err != nil {
		return nil, err
	}

	signedData.Content = append([]byte(nil), content...)
	if err := signedData.VerifyWithChainAtTime(pki.roots, validationTime); err != nil {
		return nil, fmt.Errorf("%w: PKCS#7 verification failed", ErrTamperedContent)
	}
	return signer, nil
}

func validateClassicalIdentity(identity ClassicalIdentity, pki *OfflinePKI) error {
	if identity.Certificate == nil || pki == nil {
		return ErrInvalidCertificate
	}
	privateKey, ok := identity.PrivateKey.(*rsa.PrivateKey)
	if !ok || privateKey == nil || privateKey.N == nil || privateKey.N.BitLen() < 2048 {
		return fmt.Errorf("%w: v1 PKCS#7 requires an RSA key of at least 2048 bits", ErrInvalidKey)
	}
	if err := privateKey.Validate(); err != nil {
		return fmt.Errorf("%w: invalid RSA private key", ErrInvalidKey)
	}
	publicKey, ok := identity.Certificate.PublicKey.(*rsa.PublicKey)
	if !ok || publicKey.N.Cmp(privateKey.N) != 0 || publicKey.E != privateKey.E {
		return fmt.Errorf("%w: certificate and RSA private key do not match", ErrInvalidKey)
	}
	if identity.Certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		identity.Certificate.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		return fmt.Errorf("%w: identity certificate lacks signing or key-encipherment usage", ErrInvalidCertificate)
	}
	return pki.VerifyCertificate(
		identity.Certificate,
		identity.Chain,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	)
}

func cloneClassicalIdentity(identity ClassicalIdentity) (ClassicalIdentity, error) {
	cert, err := cloneCertificate(identity.Certificate)
	if err != nil {
		return ClassicalIdentity{}, err
	}
	privateKey, ok := identity.PrivateKey.(*rsa.PrivateKey)
	if !ok || privateKey == nil {
		return ClassicalIdentity{}, ErrInvalidKey
	}
	if err := privateKey.Validate(); err != nil {
		return ClassicalIdentity{}, fmt.Errorf("%w: invalid RSA private key", ErrInvalidKey)
	}
	clonedKey := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: new(big.Int).Set(privateKey.N),
			E: privateKey.E,
		},
		D:      new(big.Int).Set(privateKey.D),
		Primes: make([]*big.Int, len(privateKey.Primes)),
	}
	for i, prime := range privateKey.Primes {
		clonedKey.Primes[i] = new(big.Int).Set(prime)
	}
	clonedKey.Precompute()

	chain := make([]*x509.Certificate, len(identity.Chain))
	for i, parent := range identity.Chain {
		chain[i], err = cloneCertificate(parent)
		if err != nil {
			return ClassicalIdentity{}, err
		}
	}
	return ClassicalIdentity{Certificate: cert, PrivateKey: clonedKey, Chain: chain}, nil
}

func validateRecipientCertificate(cert *x509.Certificate, pki *OfflinePKI) error {
	if cert == nil || pki == nil {
		return ErrInvalidCertificate
	}
	if _, ok := cert.PublicKey.(*rsa.PublicKey); !ok {
		return fmt.Errorf("%w: v1 PKCS#7 recipient must use RSA", ErrInvalidKey)
	}
	if cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		return fmt.Errorf("%w: recipient certificate lacks key-encipherment usage", ErrInvalidCertificate)
	}
	return pki.VerifyCertificate(cert, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection})
}
