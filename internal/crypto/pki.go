package crypto

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"
)

type OfflinePKIConfig struct {
	Roots              []*x509.Certificate
	Intermediates      []*x509.Certificate
	CRLs               []*x509.RevocationList
	ClockSkewTolerance time.Duration
	Clock              func() time.Time
}

type OfflinePKI struct {
	roots              *x509.CertPool
	rootCertificates   []*x509.Certificate
	intermediates      []*x509.Certificate
	crls               []*x509.RevocationList
	clockSkewTolerance time.Duration
	clock              func() time.Time
}

func NewOfflinePKI(config OfflinePKIConfig) (*OfflinePKI, error) {
	if len(config.Roots) == 0 {
		return nil, fmt.Errorf("%w: no root CA certificates", ErrUntrustedCA)
	}
	if config.ClockSkewTolerance < 0 {
		return nil, errors.New("crypto: clock skew tolerance must not be negative")
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}

	rootCertificates := make([]*x509.Certificate, 0, len(config.Roots))
	roots := x509.NewCertPool()
	for _, root := range config.Roots {
		cloned, err := cloneCertificate(root)
		if err != nil {
			return nil, err
		}
		if !cloned.IsCA {
			return nil, fmt.Errorf("%w: root CA must be a CA certificate", ErrInvalidCertificate)
		}
		rootCertificates = append(rootCertificates, cloned)
		roots.AddCert(cloned)
	}
	intermediates := make([]*x509.Certificate, 0, len(config.Intermediates))
	for _, intermediate := range config.Intermediates {
		cloned, err := cloneCertificate(intermediate)
		if err != nil {
			return nil, err
		}
		if !cloned.IsCA {
			return nil, fmt.Errorf("%w: intermediate must be a CA certificate", ErrInvalidCertificate)
		}
		intermediates = append(intermediates, cloned)
	}
	crls := make([]*x509.RevocationList, 0, len(config.CRLs))
	for _, crl := range config.CRLs {
		if crl == nil {
			return nil, ErrInvalidCRL
		}
		cloned, err := cloneCRL(crl)
		if err != nil {
			return nil, err
		}
		crls = append(crls, cloned)
	}

	return &OfflinePKI{
		roots:              roots,
		rootCertificates:   rootCertificates,
		intermediates:      intermediates,
		crls:               crls,
		clockSkewTolerance: config.ClockSkewTolerance,
		clock:              config.Clock,
	}, nil
}

func LoadOfflinePKI(rootPEM, intermediatePEM, crlPEM []byte, clockSkewTolerance time.Duration) (*OfflinePKI, error) {
	roots, err := parseCertificatePEM(rootPEM)
	if err != nil {
		return nil, fmt.Errorf("load root CA certificates: %w", err)
	}
	intermediates, err := parseOptionalCertificatePEM(intermediatePEM)
	if err != nil {
		return nil, fmt.Errorf("load intermediate CA certificates: %w", err)
	}
	crls, err := parseCRLPEM(crlPEM)
	if err != nil {
		return nil, fmt.Errorf("load offline CRLs: %w", err)
	}
	return NewOfflinePKI(OfflinePKIConfig{
		Roots:              roots,
		Intermediates:      intermediates,
		CRLs:               crls,
		ClockSkewTolerance: clockSkewTolerance,
	})
}

func (p *OfflinePKI) VerifyCertificate(
	leaf *x509.Certificate,
	extraIntermediates []*x509.Certificate,
	keyUsages []x509.ExtKeyUsage,
) error {
	_, _, err := p.verifyCertificate(leaf, extraIntermediates, keyUsages)
	return err
}

func (p *OfflinePKI) verifyCertificate(
	leaf *x509.Certificate,
	extraIntermediates []*x509.Certificate,
	keyUsages []x509.ExtKeyUsage,
) ([][]*x509.Certificate, time.Time, error) {
	if p == nil || leaf == nil {
		return nil, time.Time{}, ErrInvalidCertificate
	}
	leaf, err := cloneCertificate(leaf)
	if err != nil {
		return nil, time.Time{}, err
	}
	clonedExtraIntermediates := make([]*x509.Certificate, len(extraIntermediates))
	for i, cert := range extraIntermediates {
		clonedExtraIntermediates[i], err = cloneCertificate(cert)
		if err != nil {
			return nil, time.Time{}, err
		}
	}
	intermediates := x509.NewCertPool()
	for _, cert := range p.intermediates {
		intermediates.AddCert(cert)
	}
	for _, cert := range clonedExtraIntermediates {
		intermediates.AddCert(cert)
	}
	if len(keyUsages) == 0 {
		keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}

	now := p.clock()
	var expiredErr, untrustedErr, otherErr error
	certificates := []*x509.Certificate{leaf}
	certificates = append(certificates, clonedExtraIntermediates...)
	certificates = append(certificates, p.intermediates...)
	certificates = append(certificates, p.rootCertificates...)
	for _, validationTime := range p.validationTimes(now, certificates...) {
		chains, err := leaf.Verify(x509.VerifyOptions{
			Roots:         p.roots,
			Intermediates: intermediates,
			CurrentTime:   validationTime,
			KeyUsages:     keyUsages,
		})
		if err != nil {
			switch classifyCertificateError(err) {
			case ErrExpiredCertificate:
				expiredErr = err
			case ErrUntrustedCA:
				untrustedErr = err
			default:
				otherErr = err
			}
			continue
		}
		if len(chains) == 0 || len(chains[0]) < 2 {
			return nil, time.Time{}, fmt.Errorf("%w: certificate chain is incomplete", ErrUntrustedCA)
		}
		if err := p.verifyCRLs(chains[0], now); err != nil {
			return nil, time.Time{}, err
		}
		return chains, validationTime, nil
	}

	switch {
	case expiredErr != nil:
		return nil, time.Time{}, fmt.Errorf("%w: %v", ErrExpiredCertificate, expiredErr)
	case untrustedErr != nil:
		return nil, time.Time{}, fmt.Errorf("%w: %v", ErrUntrustedCA, untrustedErr)
	case otherErr != nil:
		return nil, time.Time{}, fmt.Errorf("%w: %v", ErrInvalidCertificate, otherErr)
	default:
		return nil, time.Time{}, ErrInvalidCertificate
	}
}

func (p *OfflinePKI) validationTimes(now time.Time, certs ...*x509.Certificate) []time.Time {
	lower := now.Add(-p.clockSkewTolerance)
	upper := now.Add(p.clockSkewTolerance)
	times := []time.Time{now}
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		for _, candidate := range []time.Time{cert.NotBefore, cert.NotAfter} {
			if !candidate.Before(lower) && !candidate.After(upper) {
				times = append(times, candidate)
			}
		}
	}

	sort.SliceStable(times, func(i, j int) bool {
		return times[i].Sub(now) < times[j].Sub(now)
	})
	unique := times[:0]
	for _, candidate := range times {
		if len(unique) == 0 || !candidate.Equal(unique[len(unique)-1]) {
			unique = append(unique, candidate)
		}
	}
	sort.SliceStable(unique, func(i, j int) bool {
		return absDuration(unique[i].Sub(now)) < absDuration(unique[j].Sub(now))
	})
	return unique
}

func (p *OfflinePKI) verifyCRLs(chain []*x509.Certificate, now time.Time) error {
	for i := 0; i < len(chain)-1; i++ {
		cert, issuer := chain[i], chain[i+1]
		var current *x509.RevocationList
		for _, crl := range p.crls {
			if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
				continue
			}
			if len(crl.AuthorityKeyId) > 0 &&
				!bytes.Equal(crl.AuthorityKeyId, issuer.SubjectKeyId) {
				continue
			}
			if crl.NextUpdate.IsZero() ||
				crl.ThisUpdate.After(now.Add(p.clockSkewTolerance)) ||
				crl.NextUpdate.Before(now.Add(-p.clockSkewTolerance)) {
				continue
			}
			if err := crl.CheckSignatureFrom(issuer); err != nil {
				continue
			}
			if current == nil || crl.ThisUpdate.After(current.ThisUpdate) {
				current = crl
			}
		}
		if current == nil {
			return fmt.Errorf("%w: no current CRL for issuer %q", ErrInvalidCRL, issuer.Subject.String())
		}
		for _, entry := range current.RevokedCertificateEntries {
			if serialNumbersEqual(entry.SerialNumber, cert.SerialNumber) {
				return fmt.Errorf("%w: serial %s", ErrRevokedCertificate, cert.SerialNumber)
			}
		}
	}
	return nil
}

func classifyCertificateError(err error) error {
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return ErrExpiredCertificate
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return ErrUntrustedCA
	}
	return ErrInvalidCertificate
}

func serialNumbersEqual(a, b *big.Int) bool {
	return a != nil && b != nil && a.Cmp(b) == 0
}

func absDuration(value time.Duration) time.Duration {
	if value < 0 {
		return -value
	}
	return value
}

func cloneCertificate(cert *x509.Certificate) (*x509.Certificate, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return nil, ErrInvalidCertificate
	}
	cloned, err := x509.ParseCertificate(append([]byte(nil), cert.Raw...))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCertificate, err)
	}
	return cloned, nil
}

func cloneCRL(crl *x509.RevocationList) (*x509.RevocationList, error) {
	if crl == nil || len(crl.Raw) == 0 {
		return nil, ErrInvalidCRL
	}
	cloned, err := x509.ParseRevocationList(append([]byte(nil), crl.Raw...))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCRL, err)
	}
	return cloned, nil
}

func parseCertificatePEM(data []byte) ([]*x509.Certificate, error) {
	certs, err := parseOptionalCertificatePEM(data)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, ErrInvalidCertificate
	}
	return certs, nil
}

func parseOptionalCertificatePEM(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: unexpected PEM block %q", ErrInvalidCertificate, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidCertificate, err)
		}
		certs = append(certs, cert)
	}
	if len(bytes.TrimSpace(data)) != 0 {
		return nil, fmt.Errorf("%w: trailing non-PEM data", ErrInvalidCertificate)
	}
	return certs, nil
}

func parseCRLPEM(data []byte) ([]*x509.RevocationList, error) {
	var crls []*x509.RevocationList
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "X509 CRL" && block.Type != "CRL" {
			return nil, fmt.Errorf("%w: unexpected PEM block %q", ErrInvalidCRL, block.Type)
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidCRL, err)
		}
		crls = append(crls, crl)
	}
	if len(bytes.TrimSpace(data)) != 0 || len(crls) == 0 {
		return nil, ErrInvalidCRL
	}
	return crls, nil
}
