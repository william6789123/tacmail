package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
)

type Chain struct {
	RootCertificate         *x509.Certificate
	IntermediateCertificate *x509.Certificate
	LeafCertificate         *x509.Certificate
	RootPrivateKey          *rsa.PrivateKey
	IntermediatePrivateKey  *rsa.PrivateKey
	LeafPrivateKey          *rsa.PrivateKey
	RootCRL                 *x509.RevocationList
	IntermediateCRL         *x509.RevocationList
}

type Options struct {
	Now                time.Time
	LeafNotBefore      time.Time
	LeafNotAfter       time.Time
	LeafEmailAddresses []string
	RevokeLeaf         bool
	RevokeIntermediate bool
}

func GenerateChain(options Options) (*Chain, error) {
	now := options.Now
	if now.IsZero() {
		now = time.Now()
	}
	if options.LeafNotBefore.IsZero() {
		options.LeafNotBefore = now.Add(-time.Hour)
	}
	if options.LeafNotAfter.IsZero() {
		options.LeafNotAfter = now.Add(24 * time.Hour)
	}

	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate root key: %w", err)
	}
	rootTemplate, err := caTemplate("Resil Test Root", now.Add(-48*time.Hour), now.Add(365*24*time.Hour))
	if err != nil {
		return nil, err
	}
	rootTemplate.SubjectKeyId, err = subjectKeyID(&rootKey.PublicKey)
	if err != nil {
		return nil, err
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("create root certificate: %w", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, fmt.Errorf("parse root certificate: %w", err)
	}

	intermediateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate intermediate key: %w", err)
	}
	intermediateTemplate, err := caTemplate("Resil Test Intermediate", now.Add(-24*time.Hour), now.Add(180*24*time.Hour))
	if err != nil {
		return nil, err
	}
	intermediateTemplate.SubjectKeyId, err = subjectKeyID(&intermediateKey.PublicKey)
	if err != nil {
		return nil, err
	}
	intermediateTemplate.AuthorityKeyId = append([]byte(nil), rootCert.SubjectKeyId...)
	intermediateSerial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	intermediateTemplate.SerialNumber = intermediateSerial
	intermediateDER, err := x509.CreateCertificate(
		rand.Reader,
		intermediateTemplate,
		rootCert,
		&intermediateKey.PublicKey,
		rootKey,
	)
	if err != nil {
		return nil, fmt.Errorf("create intermediate certificate: %w", err)
	}
	intermediateCert, err := x509.ParseCertificate(intermediateDER)
	if err != nil {
		return nil, fmt.Errorf("parse intermediate certificate: %w", err)
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	leafSerial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	leafSubjectKeyID, err := subjectKeyID(&leafKey.PublicKey)
	if err != nil {
		return nil, err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          leafSerial,
		Subject:               pkix.Name{CommonName: "resil-test@example.invalid"},
		EmailAddresses:        append([]string(nil), options.LeafEmailAddresses...),
		NotBefore:             options.LeafNotBefore,
		NotAfter:              options.LeafNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		BasicConstraintsValid: true,
		SubjectKeyId:          leafSubjectKeyID,
		AuthorityKeyId:        append([]byte(nil), intermediateCert.SubjectKeyId...),
		SignatureAlgorithm:    x509.SHA256WithRSA,
	}
	leafDER, err := x509.CreateCertificate(
		rand.Reader,
		leafTemplate,
		intermediateCert,
		&leafKey.PublicKey,
		intermediateKey,
	)
	if err != nil {
		return nil, fmt.Errorf("create leaf certificate: %w", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, fmt.Errorf("parse leaf certificate: %w", err)
	}

	rootRevoked := []x509.RevocationListEntry(nil)
	if options.RevokeIntermediate {
		rootRevoked = append(rootRevoked, x509.RevocationListEntry{
			SerialNumber:   intermediateCert.SerialNumber,
			RevocationTime: now.Add(-time.Minute),
		})
	}
	rootCRL, err := createCRL(now, rootCert, rootKey, rootRevoked)
	if err != nil {
		return nil, fmt.Errorf("create root CRL: %w", err)
	}

	intermediateRevoked := []x509.RevocationListEntry(nil)
	if options.RevokeLeaf {
		intermediateRevoked = append(intermediateRevoked, x509.RevocationListEntry{
			SerialNumber:   leafCert.SerialNumber,
			RevocationTime: now.Add(-time.Minute),
		})
	}
	intermediateCRL, err := createCRL(now, intermediateCert, intermediateKey, intermediateRevoked)
	if err != nil {
		return nil, fmt.Errorf("create intermediate CRL: %w", err)
	}

	return &Chain{
		RootCertificate:         rootCert,
		IntermediateCertificate: intermediateCert,
		LeafCertificate:         leafCert,
		RootPrivateKey:          rootKey,
		IntermediatePrivateKey:  intermediateKey,
		LeafPrivateKey:          leafKey,
		RootCRL:                 rootCRL,
		IntermediateCRL:         intermediateCRL,
	}, nil
}

func GenerateExpiredChain(now time.Time) (*Chain, error) {
	now = effectiveNow(now)
	return GenerateChain(Options{
		Now:           now,
		LeafNotBefore: now.Add(-48 * time.Hour),
		LeafNotAfter:  now.Add(-time.Hour),
	})
}

func GenerateRevokedChain(now time.Time) (*Chain, error) {
	return GenerateChain(Options{Now: effectiveNow(now), RevokeLeaf: true})
}

func GenerateForgedChain(now time.Time) (*Chain, error) {
	return GenerateChain(Options{Now: effectiveNow(now)})
}

func GenerateHybridKeyPair() (*cryptocore.HybridKeyPair, error) {
	return cryptocore.GenerateHybridKeyPair()
}

func (chain *Chain) ClassicalIdentity() cryptocore.ClassicalIdentity {
	return cryptocore.ClassicalIdentity{
		Certificate: chain.LeafCertificate,
		PrivateKey:  chain.LeafPrivateKey,
		Chain:       []*x509.Certificate{chain.IntermediateCertificate},
	}
}

func (chain *Chain) RootPEM() []byte {
	return certificatePEM(chain.RootCertificate)
}

func (chain *Chain) IntermediatePEM() []byte {
	return certificatePEM(chain.IntermediateCertificate)
}

func (chain *Chain) CRLPEM() []byte {
	return append(crlPEM(chain.RootCRL), crlPEM(chain.IntermediateCRL)...)
}

func caTemplate(name string, notBefore, notAfter time.Time) (*x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SignatureAlgorithm:    x509.SHA256WithRSA,
	}, nil
}

func createCRL(
	now time.Time,
	issuer *x509.Certificate,
	privateKey crypto.Signer,
	revoked []x509.RevocationListEntry,
) (*x509.RevocationList, error) {
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                now.Add(-time.Minute),
		NextUpdate:                now.Add(24 * time.Hour),
		RevokedCertificateEntries: revoked,
	}, issuer, privateKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseRevocationList(der)
}

func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	return serial.Add(serial, big.NewInt(1)), nil
}

func subjectKeyID(publicKey crypto.PublicKey) ([]byte, error) {
	encoded, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(encoded)
	return digest[:20], nil
}

func certificatePEM(cert *x509.Certificate) []byte {
	if cert == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func crlPEM(crl *x509.RevocationList) []byte {
	if crl == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl.Raw})
}

func effectiveNow(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now()
	}
	return now
}
