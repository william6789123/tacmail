package crypto_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

func TestClassicalProviderSealOpenAndBroadcast(t *testing.T) {
	fixture := newPKIFixture(t, time.Now())
	trust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := trust.AddCertificate(fixture.chain.LeafCertificate)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := cryptocore.NewClassicalProvider(fixture.chain.ClassicalIdentity(), trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("classical private payload")
	packet, err := provider.SealG2G(recipient, plaintext)
	if err != nil {
		t.Fatalf("SealG2G() error = %v", err)
	}
	opened, err := provider.OpenG2G(packet)
	if err != nil {
		t.Fatalf("OpenG2G() error = %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("OpenG2G() = %q, want %q", opened, plaintext)
	}

	message := []byte("public broadcast")
	signature, err := provider.SignBroadcast(message)
	if err != nil {
		t.Fatalf("SignBroadcast() error = %v", err)
	}
	if err := provider.VerifyBroadcast(message, signature); err != nil {
		t.Fatalf("VerifyBroadcast() error = %v", err)
	}
	if err := provider.VerifyBroadcast([]byte("modified broadcast"), signature); !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("VerifyBroadcast(tampered) error = %v, want ErrTamperedContent", err)
	}

	contentType, body, err := cryptocore.BuildBroadcastMIME(message, signature)
	if err != nil {
		t.Fatalf("BuildBroadcastMIME() error = %v", err)
	}
	parsedMessage, parsedSignature, err := cryptocore.ParseBroadcastMIME(contentType, body)
	if err != nil {
		t.Fatalf("ParseBroadcastMIME() error = %v", err)
	}
	if !bytes.Equal(parsedMessage, message) {
		t.Fatalf("parsed message = %q, want %q", parsedMessage, message)
	}
	if err := provider.VerifyBroadcast(parsedMessage, parsedSignature); err != nil {
		t.Fatalf("VerifyBroadcast(parsed MIME) error = %v", err)
	}
}

func TestClassicalProviderRejectsUnauthenticatedPKCS7Algorithms(t *testing.T) {
	fixture := newPKIFixture(t, time.Now())
	trust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trust.AddCertificate(fixture.chain.LeafCertificate); err != nil {
		t.Fatal(err)
	}
	provider, err := cryptocore.NewClassicalProvider(fixture.chain.ClassicalIdentity(), trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}

	oldContentAlgorithm := pkcs7.ContentEncryptionAlgorithm
	oldKeyAlgorithm := pkcs7.KeyEncryptionAlgorithm
	oldKeyHash := pkcs7.KeyEncryptionHash
	defer func() {
		pkcs7.ContentEncryptionAlgorithm = oldContentAlgorithm
		pkcs7.KeyEncryptionAlgorithm = oldKeyAlgorithm
		pkcs7.KeyEncryptionHash = oldKeyHash
	}()

	tests := []struct {
		name                string
		contentAlgorithm    int
		keyEncryptionMethod bool
	}{
		{name: "unauthenticated AES-CBC", contentAlgorithm: pkcs7.EncryptionAlgorithmAES256CBC},
		{name: "RSA PKCS1 v1.5", contentAlgorithm: pkcs7.EncryptionAlgorithmAES256GCM, keyEncryptionMethod: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkcs7.ContentEncryptionAlgorithm = tt.contentAlgorithm
			pkcs7.KeyEncryptionHash = crypto.SHA256
			if tt.keyEncryptionMethod {
				pkcs7.KeyEncryptionAlgorithm = pkcs7.OIDEncryptionAlgorithmRSA
			} else {
				pkcs7.KeyEncryptionAlgorithm = pkcs7.OIDEncryptionAlgorithmRSAESOAEP
			}
			encoded, err := pkcs7.Encrypt([]byte("tamperable"), []*x509.Certificate{fixture.chain.LeafCertificate})
			if err != nil {
				t.Fatal(err)
			}
			packet := append([]byte{'R', 'S', 'L', 1}, encoded...)
			if _, err := provider.OpenG2G(packet); !errors.Is(err, cryptocore.ErrTamperedContent) {
				t.Fatalf("OpenG2G(weak algorithm) error = %v, want ErrTamperedContent", err)
			}
		})
	}
}

func TestBroadcastMIMECanonicalizesLineEndings(t *testing.T) {
	fixture := newPKIFixture(t, time.Now())
	trust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := cryptocore.NewClassicalProvider(fixture.chain.ClassicalIdentity(), trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("first line\nsecond line\rthird line\r\n")
	signature, err := provider.SignBroadcast(message)
	if err != nil {
		t.Fatal(err)
	}
	contentType, body, err := cryptocore.BuildBroadcastMIME(message, signature)
	if err != nil {
		t.Fatal(err)
	}
	invalidBody := append([]byte(nil), body...)
	contentOffset := bytes.Index(invalidBody, []byte("first line"))
	if contentOffset < 0 {
		t.Fatal("serialized MIME body is missing clear-signed text")
	}
	invalidBody[contentOffset] = 0xff
	if _, _, err := cryptocore.ParseBroadcastMIME(contentType, invalidBody); !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("ParseBroadcastMIME(invalid UTF-8) error = %v, want ErrTamperedContent", err)
	}
	parsedMessage, parsedSignature, err := cryptocore.ParseBroadcastMIME(contentType, body)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("first line\r\nsecond line\r\nthird line\r\n")
	if !bytes.Equal(parsedMessage, want) {
		t.Fatalf("parsed message = %q, want %q", parsedMessage, want)
	}
	if err := provider.VerifyBroadcast(message, parsedSignature); err != nil {
		t.Fatalf("VerifyBroadcast(normalized message) error = %v", err)
	}
	invalidUTF8 := []byte{0xff}
	if _, err := provider.SignBroadcast(invalidUTF8); !errors.Is(err, cryptocore.ErrInvalidMessage) {
		t.Fatalf("SignBroadcast(invalid UTF-8) error = %v, want ErrInvalidMessage", err)
	}
	if _, _, err := cryptocore.BuildBroadcastMIME(invalidUTF8, cryptocore.BroadcastSignature{
		CipherSuiteID:  cryptocore.SuiteV1ClassicalSMIME,
		PKCS7Signature: []byte{1},
	}); !errors.Is(err, cryptocore.ErrInvalidMessage) {
		t.Fatalf("BuildBroadcastMIME(invalid UTF-8) error = %v, want ErrInvalidMessage", err)
	}
}

func TestHybridProviderSealOpenAndHidesRecipientFingerprint(t *testing.T) {
	fixture := newPKIFixture(t, time.Now())
	trust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	senderKeys, err := testpki.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	recipientKeys, err := testpki.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trust.AddHybridKey(senderKeys.Public, fixture.chain.LeafCertificate); err != nil {
		t.Fatal(err)
	}
	recipientFingerprint, err := trust.AddHybridKey(recipientKeys.Public, fixture.chain.LeafCertificate)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := cryptocore.NewHybridProvider(senderKeys, fixture.chain.ClassicalIdentity(), trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := cryptocore.NewHybridProvider(recipientKeys, fixture.chain.ClassicalIdentity(), trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}

	plaintext := bytes.Repeat([]byte{0x42}, 32)
	packet, err := sender.SealG2G(recipientFingerprint, plaintext)
	if err != nil {
		t.Fatalf("SealG2G() error = %v", err)
	}
	if len(packet) > 1300 {
		t.Fatalf("hybrid packet size = %d bytes, want at most 1300", len(packet))
	}
	if bytes.Contains(packet, recipientFingerprint[:]) {
		t.Fatal("packet exposed the recipient fingerprint")
	}
	opened, err := recipient.OpenG2G(packet)
	if err != nil {
		t.Fatalf("OpenG2G() error = %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("hybrid open returned different plaintext")
	}

	tamperedPacket := append([]byte(nil), packet...)
	tamperedPacket[len(tamperedPacket)-1] ^= 1
	if _, err := recipient.OpenG2G(tamperedPacket); !errors.Is(err, cryptocore.ErrNotRecipient) {
		t.Fatalf("OpenG2G(tampered) error = %v, want ErrNotRecipient", err)
	}
	if _, err := sender.OpenG2G(packet); !errors.Is(err, cryptocore.ErrNotRecipient) {
		t.Fatalf("OpenG2G(non-recipient) error = %v, want ErrNotRecipient", err)
	}
}

func TestHybridG2GSignatureRequiresBothSignatures(t *testing.T) {
	fixture := newPKIFixture(t, time.Now())
	trust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	keyPair, err := testpki.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trust.AddHybridKey(keyPair.Public, fixture.chain.LeafCertificate); err != nil {
		t.Fatal(err)
	}
	provider, err := cryptocore.NewHybridProvider(
		keyPair,
		fixture.chain.ClassicalIdentity(),
		trust,
		cryptocore.Policy{RequireHybridPQC: true},
	)
	if err != nil {
		t.Fatal(err)
	}

	message := []byte(`{"track":"private_relay","body":"ciphertext"}`)
	signature, err := provider.SignG2G(message)
	if err != nil {
		t.Fatalf("SignG2G() error = %v", err)
	}
	if err := provider.VerifyG2G(message, signature); err != nil {
		t.Fatalf("VerifyG2G() error = %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*cryptocore.G2GSignature)
	}{
		{
			name: "classical signature",
			mutate: func(signature *cryptocore.G2GSignature) {
				signature.PKCS7Signature = append([]byte(nil), signature.PKCS7Signature...)
				signature.PKCS7Signature[len(signature.PKCS7Signature)-1] ^= 1
			},
		},
		{
			name: "Ed25519 signature",
			mutate: func(signature *cryptocore.G2GSignature) {
				signature.Ed25519Signature = append([]byte(nil), signature.Ed25519Signature...)
				signature.Ed25519Signature[0] ^= 1
			},
		},
		{
			name: "ML-DSA signature",
			mutate: func(signature *cryptocore.G2GSignature) {
				signature.MLDSASignature = append([]byte(nil), signature.MLDSASignature...)
				signature.MLDSASignature[0] ^= 1
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tampered := signature
			test.mutate(&tampered)
			if err := provider.VerifyG2G(message, tampered); !errors.Is(err, cryptocore.ErrTamperedContent) {
				t.Fatalf("VerifyG2G() error = %v, want ErrTamperedContent", err)
			}
		})
	}
	if err := provider.VerifyG2G(append(message, '!'), signature); !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("VerifyG2G(modified message) error = %v, want ErrTamperedContent", err)
	}
}

func TestHybridBroadcastRequiresAllSignatures(t *testing.T) {
	fixture := newPKIFixture(t, time.Now())
	trust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	keyPair, err := testpki.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trust.AddHybridKey(keyPair.Public, fixture.chain.LeafCertificate); err != nil {
		t.Fatal(err)
	}
	provider, err := cryptocore.NewHybridProvider(keyPair, fixture.chain.ClassicalIdentity(), trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("signed broadcast")
	signature, err := provider.SignBroadcast(message)
	if err != nil {
		t.Fatalf("SignBroadcast() error = %v", err)
	}
	if err := provider.VerifyBroadcast(message, signature); err != nil {
		t.Fatalf("VerifyBroadcast() error = %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*cryptocore.BroadcastSignature)
	}{
		{name: "Ed25519", mutate: func(signature *cryptocore.BroadcastSignature) {
			signature.Ed25519Signature = append([]byte(nil), signature.Ed25519Signature...)
			signature.Ed25519Signature[0] ^= 1
		}},
		{name: "ML-DSA-65", mutate: func(signature *cryptocore.BroadcastSignature) {
			signature.MLDSASignature = append([]byte(nil), signature.MLDSASignature...)
			signature.MLDSASignature[0] ^= 1
		}},
		{name: "classical signature", mutate: func(signature *cryptocore.BroadcastSignature) {
			signature.PKCS7Signature = append([]byte(nil), signature.PKCS7Signature...)
			signature.PKCS7Signature[len(signature.PKCS7Signature)-1] ^= 1
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tampered := signature
			tt.mutate(&tampered)
			if err := provider.VerifyBroadcast(message, tampered); !errors.Is(err, cryptocore.ErrTamperedContent) {
				t.Fatalf("VerifyBroadcast() error = %v, want ErrTamperedContent", err)
			}
		})
	}
	if err := provider.VerifyBroadcast([]byte("modified broadcast"), signature); !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("VerifyBroadcast(modified message) error = %v, want ErrTamperedContent", err)
	}

	contentType, body, err := cryptocore.BuildBroadcastMIME(message, signature)
	if err != nil {
		t.Fatalf("BuildBroadcastMIME() error = %v", err)
	}
	if !bytes.Contains([]byte(contentType), []byte("multipart/mixed")) ||
		!bytes.Contains(body, []byte("application/vnd.resil.pqc-sig")) {
		t.Fatal("hybrid broadcast MIME omitted the signed part or PQC signature attachment")
	}
	parsedMessage, parsedSignature, err := cryptocore.ParseBroadcastMIME(contentType, body)
	if err != nil {
		t.Fatalf("ParseBroadcastMIME() error = %v", err)
	}
	if err := provider.VerifyBroadcast(parsedMessage, parsedSignature); err != nil {
		t.Fatalf("VerifyBroadcast(parsed MIME) error = %v", err)
	}
}

func TestAntiDowngradeAndPlaintextRejection(t *testing.T) {
	fixture := newPKIFixture(t, time.Now())
	trust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	classicalIdentity := fixture.chain.ClassicalIdentity()
	classicalProvider, err := cryptocore.NewClassicalProvider(classicalIdentity, trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	recipientFingerprint, err := trust.AddCertificate(fixture.chain.LeafCertificate)
	if err != nil {
		t.Fatal(err)
	}
	v1Packet, err := classicalProvider.SealG2G(recipientFingerprint, []byte("legacy"))
	if err != nil {
		t.Fatal(err)
	}

	keyPair, err := testpki.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	hybridProvider, err := cryptocore.NewHybridProvider(
		keyPair,
		classicalIdentity,
		trust,
		cryptocore.Policy{RequireHybridPQC: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hybridProvider.OpenG2G(v1Packet); !errors.Is(err, cryptocore.ErrDowngradeRejected) {
		t.Fatalf("OpenG2G(v1) error = %v, want ErrDowngradeRejected", err)
	}
	if _, err := hybridProvider.OpenG2G([]byte("clear text")); !errors.Is(err, cryptocore.ErrPlaintextRejected) {
		t.Fatalf("OpenG2G(plaintext) error = %v, want ErrPlaintextRejected", err)
	}
	if _, err := cryptocore.SelectProvider(
		cryptocore.SuiteV1ClassicalSMIME,
		cryptocore.Policy{RequireHybridPQC: true},
		map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider{
			cryptocore.SuiteV1ClassicalSMIME: classicalProvider,
		},
	); !errors.Is(err, cryptocore.ErrDowngradeRejected) {
		t.Fatalf("SelectProvider(v1) error = %v, want ErrDowngradeRejected", err)
	}

	unknownSuitePacket := []byte{'R', 'S', 'L', 0x7f}
	if _, err := hybridProvider.OpenG2G(unknownSuitePacket); !errors.Is(err, cryptocore.ErrDowngradeRejected) {
		t.Fatalf("OpenG2G(unknown suite) error = %v, want ErrDowngradeRejected", err)
	}
}

func TestOfflinePKIBoundaries(t *testing.T) {
	now := time.Now()
	normal, err := testpki.GenerateChain(testpki.Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	offline, err := loadOfflinePKI(normal, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := offline.VerifyCertificate(
		normal.LeafCertificate,
		[]*x509.Certificate{normal.IntermediateCertificate},
		nil,
	); err != nil {
		t.Fatalf("VerifyCertificate(valid) error = %v", err)
	}

	expired, err := testpki.GenerateExpiredChain(now)
	if err != nil {
		t.Fatal(err)
	}
	expiredPKI, err := loadOfflinePKI(expired, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := expiredPKI.VerifyCertificate(
		expired.LeafCertificate,
		[]*x509.Certificate{expired.IntermediateCertificate},
		nil,
	); !errors.Is(err, cryptocore.ErrExpiredCertificate) {
		t.Fatalf("VerifyCertificate(expired) error = %v, want ErrExpiredCertificate", err)
	}

	revoked, err := testpki.GenerateRevokedChain(now)
	if err != nil {
		t.Fatal(err)
	}
	revokedPKI, err := loadOfflinePKI(revoked, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := revokedPKI.VerifyCertificate(
		revoked.LeafCertificate,
		[]*x509.Certificate{revoked.IntermediateCertificate},
		nil,
	); !errors.Is(err, cryptocore.ErrRevokedCertificate) {
		t.Fatalf("VerifyCertificate(revoked) error = %v, want ErrRevokedCertificate", err)
	}

	forged, err := testpki.GenerateForgedChain(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := offline.VerifyCertificate(
		forged.LeafCertificate,
		[]*x509.Certificate{forged.IntermediateCertificate},
		nil,
	); !errors.Is(err, cryptocore.ErrUntrustedCA) {
		t.Fatalf("VerifyCertificate(forged) error = %v, want ErrUntrustedCA", err)
	}

	future, err := testpki.GenerateChain(testpki.Options{
		Now:           now,
		LeafNotBefore: now.Add(2 * time.Minute),
		LeafNotAfter:  now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	futurePKI, err := loadOfflinePKI(future, 3*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := futurePKI.VerifyCertificate(
		future.LeafCertificate,
		[]*x509.Certificate{future.IntermediateCertificate},
		nil,
	); err != nil {
		t.Fatalf("VerifyCertificate(with clock skew) error = %v", err)
	}
}

func TestOfflinePKIRequiresCurrentCRLs(t *testing.T) {
	chain, err := testpki.GenerateChain(testpki.Options{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	offline, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots:         []*x509.Certificate{chain.RootCertificate},
		Intermediates: []*x509.Certificate{chain.IntermediateCertificate},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := offline.VerifyCertificate(
		chain.LeafCertificate,
		nil,
		nil,
	); !errors.Is(err, cryptocore.ErrInvalidCRL) {
		t.Fatalf("VerifyCertificate(without CRLs) error = %v, want ErrInvalidCRL", err)
	}
}

func TestProviderSelectionAndFingerprintHelpers(t *testing.T) {
	var fingerprint cryptocore.Fingerprint
	encoded := fingerprint.String()
	if len(encoded) != 64 {
		t.Fatalf("Fingerprint.String() length = %d, want 64", len(encoded))
	}
	parsed, err := cryptocore.FingerprintFromBytes(fingerprint[:])
	if err != nil || parsed != fingerprint {
		t.Fatalf("FingerprintFromBytes() = %v, %v", parsed, err)
	}
	if _, err := cryptocore.FingerprintFromBytes([]byte{1}); err == nil {
		t.Fatal("FingerprintFromBytes(short) error = nil, want error")
	}
	if _, err := cryptocore.CertificateFingerprint(nil); !errors.Is(err, cryptocore.ErrInvalidCertificate) {
		t.Fatalf("CertificateFingerprint(nil) error = %v, want ErrInvalidCertificate", err)
	}

	if err := (cryptocore.Policy{}).ValidateSuite(cryptocore.CipherSuiteID("unknown")); !errors.Is(err, cryptocore.ErrUnknownSuite) {
		t.Fatalf("ValidateSuite(unknown) error = %v, want ErrUnknownSuite", err)
	}
	if err := (cryptocore.Policy{RequireHybridPQC: true}).ValidateSuite("unknown"); !errors.Is(err, cryptocore.ErrDowngradeRejected) {
		t.Fatalf("ValidateSuite(unknown, strict) error = %v, want ErrDowngradeRejected", err)
	}

	provider := stubProvider{suite: cryptocore.SuiteV1ClassicalSMIME}
	selected, err := cryptocore.SelectProvider(
		cryptocore.SuiteV1ClassicalSMIME,
		cryptocore.Policy{},
		map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider{
			cryptocore.SuiteV1ClassicalSMIME: provider,
		},
	)
	if err != nil || selected.CipherSuite() != cryptocore.SuiteV1ClassicalSMIME {
		t.Fatalf("SelectProvider(valid) = %v, %v", selected, err)
	}
	if _, err := cryptocore.SelectProvider(cryptocore.SuiteV2HybridPQC, cryptocore.Policy{}, nil); !errors.Is(err, cryptocore.ErrUnknownSuite) {
		t.Fatalf("SelectProvider(missing) error = %v, want ErrUnknownSuite", err)
	}
	if _, err := cryptocore.SelectProvider(
		cryptocore.SuiteV1ClassicalSMIME,
		cryptocore.Policy{},
		map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider{
			cryptocore.SuiteV1ClassicalSMIME: stubProvider{suite: cryptocore.SuiteV2HybridPQC},
		},
	); !errors.Is(err, cryptocore.ErrProviderMismatch) {
		t.Fatalf("SelectProvider(mismatched) error = %v, want ErrProviderMismatch", err)
	}
}

func TestTrustStoreAndProviderConstructionFailures(t *testing.T) {
	fixture := newPKIFixture(t, time.Now())
	if _, err := cryptocore.NewTrustStore(nil); err == nil {
		t.Fatal("NewTrustStore(nil) error = nil, want error")
	}
	trust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trust.AddCertificate(nil); !errors.Is(err, cryptocore.ErrInvalidCertificate) {
		t.Fatalf("AddCertificate(nil) error = %v, want ErrInvalidCertificate", err)
	}
	if _, err := trust.AddHybridKey(cryptocore.HybridPublicKey{}, fixture.chain.LeafCertificate); !errors.Is(err, cryptocore.ErrInvalidKey) {
		t.Fatalf("AddHybridKey(invalid) error = %v, want ErrInvalidKey", err)
	}
	keyPair, err := testpki.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trust.AddHybridKey(keyPair.Public, nil); !errors.Is(err, cryptocore.ErrInvalidCertificate) {
		t.Fatalf("AddHybridKey(without certificate) error = %v, want ErrInvalidCertificate", err)
	}
	if _, ok := trust.LookupCertificate(cryptocore.Fingerprint{}); ok {
		t.Fatal("LookupCertificate(missing) returned a certificate")
	}
	if _, _, _, ok := trust.LookupHybridKey(cryptocore.Fingerprint{}); ok {
		t.Fatal("LookupHybridKey(missing) returned a key")
	}

	if _, err := cryptocore.NewClassicalProvider(
		fixture.chain.ClassicalIdentity(),
		trust,
		cryptocore.Policy{RequireHybridPQC: true},
	); !errors.Is(err, cryptocore.ErrDowngradeRejected) {
		t.Fatalf("NewClassicalProvider(strict) error = %v, want ErrDowngradeRejected", err)
	}
	if _, err := cryptocore.NewClassicalProvider(fixture.chain.ClassicalIdentity(), nil, cryptocore.Policy{}); err == nil {
		t.Fatal("NewClassicalProvider(nil trust) error = nil, want error")
	}
	if _, err := cryptocore.NewHybridProvider(nil, fixture.chain.ClassicalIdentity(), trust, cryptocore.Policy{}); !errors.Is(err, cryptocore.ErrInvalidKey) {
		t.Fatalf("NewHybridProvider(nil key) error = %v, want ErrInvalidKey", err)
	}
	if _, err := cryptocore.NewHybridProvider(keyPair, fixture.chain.ClassicalIdentity(), nil, cryptocore.Policy{}); err == nil {
		t.Fatal("NewHybridProvider(nil trust) error = nil, want error")
	}
}

func TestHybridKeyValidationRejectsMalformedComponents(t *testing.T) {
	fixture := newPKIFixture(t, time.Now())
	trust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	keyPair, err := testpki.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(*cryptocore.HybridPublicKey)
	}{
		{name: "ML-KEM", mutate: func(key *cryptocore.HybridPublicKey) {
			key.MLKEM = []byte{1}
		}},
		{name: "ML-DSA", mutate: func(key *cryptocore.HybridPublicKey) {
			key.MLDSA = []byte{1}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			public := cryptocore.HybridPublicKey{
				X25519:  append([]byte(nil), keyPair.Public.X25519...),
				MLKEM:   append([]byte(nil), keyPair.Public.MLKEM...),
				Ed25519: append([]byte(nil), keyPair.Public.Ed25519...),
				MLDSA:   append([]byte(nil), keyPair.Public.MLDSA...),
			}
			tt.mutate(&public)
			if _, err := trust.AddHybridKey(public, fixture.chain.LeafCertificate); !errors.Is(err, cryptocore.ErrInvalidKey) {
				t.Fatalf("AddHybridKey(malformed) error = %v, want ErrInvalidKey", err)
			}
		})
	}

	provider, err := cryptocore.NewHybridProvider(
		keyPair,
		fixture.chain.ClassicalIdentity(),
		trust,
		cryptocore.Policy{},
	)
	if err != nil {
		t.Fatal(err)
	}
	keyPair.Public.X25519[0] ^= 1
	if _, err := provider.SignBroadcast([]byte("signed")); !errors.Is(err, cryptocore.ErrInvalidKey) {
		t.Fatalf("SignBroadcast(mutated key pair) error = %v, want ErrInvalidKey", err)
	}
}

func TestProviderRejectsMissingKeysAndMismatchedSuites(t *testing.T) {
	fixture := newPKIFixture(t, time.Now())
	trust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	identity := fixture.chain.ClassicalIdentity()
	classical, err := cryptocore.NewClassicalProvider(identity, trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := classical.SealG2G(cryptocore.Fingerprint{}, nil); !errors.Is(err, cryptocore.ErrUnknownKey) {
		t.Fatalf("Classical SealG2G(missing key) error = %v, want ErrUnknownKey", err)
	}
	if _, err := classical.OpenG2G([]byte{'R', 'S', 'L', 2}); !errors.Is(err, cryptocore.ErrProviderMismatch) {
		t.Fatalf("Classical OpenG2G(v2) error = %v, want ErrProviderMismatch", err)
	}
	if err := classical.VerifyBroadcast(nil, cryptocore.BroadcastSignature{CipherSuiteID: cryptocore.SuiteV2HybridPQC}); !errors.Is(err, cryptocore.ErrProviderMismatch) {
		t.Fatalf("Classical VerifyBroadcast(v2) error = %v, want ErrProviderMismatch", err)
	}
	if err := classical.VerifyBroadcast(nil, cryptocore.BroadcastSignature{CipherSuiteID: cryptocore.SuiteV1ClassicalSMIME}); !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("Classical VerifyBroadcast(invalid) error = %v, want ErrTamperedContent", err)
	}

	keyPair, err := testpki.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := cryptocore.NewHybridProvider(keyPair, identity, trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hybrid.SealG2G(cryptocore.Fingerprint{}, nil); !errors.Is(err, cryptocore.ErrUnknownKey) {
		t.Fatalf("Hybrid SealG2G(missing key) error = %v, want ErrUnknownKey", err)
	}
	if _, err := hybrid.OpenG2G([]byte{'R', 'S', 'L', 1}); !errors.Is(err, cryptocore.ErrProviderMismatch) {
		t.Fatalf("Hybrid OpenG2G(v1) error = %v, want ErrProviderMismatch", err)
	}
	if _, err := hybrid.OpenG2G([]byte{'R', 'S', 'L', 2}); !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("Hybrid OpenG2G(truncated) error = %v, want ErrTamperedContent", err)
	}
	if err := hybrid.VerifyBroadcast(nil, cryptocore.BroadcastSignature{CipherSuiteID: cryptocore.SuiteV1ClassicalSMIME}); !errors.Is(err, cryptocore.ErrProviderMismatch) {
		t.Fatalf("Hybrid VerifyBroadcast(v1) error = %v, want ErrProviderMismatch", err)
	}
	if err := hybrid.VerifyBroadcast(nil, cryptocore.BroadcastSignature{CipherSuiteID: cryptocore.SuiteV2HybridPQC}); !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("Hybrid VerifyBroadcast(invalid) error = %v, want ErrTamperedContent", err)
	}

	signature, err := hybrid.SignBroadcast([]byte("signed"))
	if err != nil {
		t.Fatal(err)
	}
	emptyTrust, err := cryptocore.NewTrustStore(fixture.offline)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := cryptocore.NewHybridProvider(keyPair, identity, emptyTrust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyBroadcast([]byte("signed"), signature); !errors.Is(err, cryptocore.ErrUnknownKey) {
		t.Fatalf("Hybrid VerifyBroadcast(untrusted key) error = %v, want ErrUnknownKey", err)
	}
}

func TestOfflinePKIRejectsMalformedMaterialAndSnapshotsInputs(t *testing.T) {
	chain, err := testpki.GenerateChain(testpki.Options{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{}); !errors.Is(err, cryptocore.ErrUntrustedCA) {
		t.Fatalf("NewOfflinePKI(no roots) error = %v, want ErrUntrustedCA", err)
	}
	if _, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots:              []*x509.Certificate{chain.RootCertificate},
		ClockSkewTolerance: -time.Second,
	}); err == nil {
		t.Fatal("NewOfflinePKI(negative skew) error = nil, want error")
	}
	if _, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots: []*x509.Certificate{chain.LeafCertificate},
	}); !errors.Is(err, cryptocore.ErrInvalidCertificate) {
		t.Fatalf("NewOfflinePKI(non-CA root) error = %v, want ErrInvalidCertificate", err)
	}
	if _, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots:         []*x509.Certificate{chain.RootCertificate},
		Intermediates: []*x509.Certificate{nil},
	}); !errors.Is(err, cryptocore.ErrInvalidCertificate) {
		t.Fatalf("NewOfflinePKI(nil intermediate) error = %v, want ErrInvalidCertificate", err)
	}
	if _, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots: []*x509.Certificate{chain.RootCertificate},
		CRLs:  []*x509.RevocationList{nil},
	}); !errors.Is(err, cryptocore.ErrInvalidCRL) {
		t.Fatalf("NewOfflinePKI(nil CRL) error = %v, want ErrInvalidCRL", err)
	}
	if _, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots: []*x509.Certificate{chain.RootCertificate},
		CRLs:  []*x509.RevocationList{{}},
	}); !errors.Is(err, cryptocore.ErrInvalidCRL) {
		t.Fatalf("NewOfflinePKI(malformed CRL) error = %v, want ErrInvalidCRL", err)
	}
	if _, err := cryptocore.LoadOfflinePKI([]byte("invalid"), nil, nil, 0); !errors.Is(err, cryptocore.ErrInvalidCertificate) {
		t.Fatalf("LoadOfflinePKI(invalid root) error = %v, want ErrInvalidCertificate", err)
	}
	if _, err := cryptocore.LoadOfflinePKI(chain.RootPEM(), []byte("invalid"), chain.CRLPEM(), 0); !errors.Is(err, cryptocore.ErrInvalidCertificate) {
		t.Fatalf("LoadOfflinePKI(invalid intermediate) error = %v, want ErrInvalidCertificate", err)
	}
	if _, err := cryptocore.LoadOfflinePKI(chain.RootPEM(), nil, nil, 0); !errors.Is(err, cryptocore.ErrInvalidCRL) {
		t.Fatalf("LoadOfflinePKI(missing CRLs) error = %v, want ErrInvalidCRL", err)
	}
	if _, err := cryptocore.LoadOfflinePKI(
		chain.RootPEM(),
		chain.IntermediatePEM(),
		[]byte("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"),
		0,
	); !errors.Is(err, cryptocore.ErrInvalidCRL) {
		t.Fatalf("LoadOfflinePKI(wrong CRL PEM) error = %v, want ErrInvalidCRL", err)
	}

	offline, err := loadOfflinePKI(chain, 0)
	if err != nil {
		t.Fatal(err)
	}
	chain.RootCertificate.IsCA = false
	chain.IntermediateCertificate.IsCA = false
	chain.LeafCertificate.NotAfter = time.Now().Add(-time.Hour)
	chain.IntermediateCRL.NextUpdate = time.Now().Add(-time.Hour)
	if err := offline.VerifyCertificate(
		chain.LeafCertificate,
		[]*x509.Certificate{chain.IntermediateCertificate},
		nil,
	); err != nil {
		t.Fatalf("VerifyCertificate(mutated caller objects) error = %v", err)
	}
}

func TestMalformedBroadcastMIMEIsRejected(t *testing.T) {
	if _, _, err := cryptocore.ParseBroadcastMIME("text/plain", []byte("body")); !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("ParseBroadcastMIME(unsupported type) error = %v, want ErrTamperedContent", err)
	}
	if _, _, err := cryptocore.ParseBroadcastMIME("invalid", []byte("body")); !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("ParseBroadcastMIME(invalid type) error = %v, want ErrTamperedContent", err)
	}
	if _, _, err := cryptocore.ParseBroadcastMIME("text/plain", make([]byte, 16<<20+1)); !errors.Is(err, cryptocore.ErrTamperedContent) {
		t.Fatalf("ParseBroadcastMIME(oversized) error = %v, want ErrTamperedContent", err)
	}
	if _, _, err := cryptocore.BuildBroadcastMIME(nil, cryptocore.BroadcastSignature{}); !errors.Is(err, cryptocore.ErrUnknownSuite) {
		t.Fatalf("BuildBroadcastMIME(unknown suite) error = %v, want ErrUnknownSuite", err)
	}
	if _, _, err := cryptocore.BuildBroadcastMIME(nil, cryptocore.BroadcastSignature{
		CipherSuiteID: cryptocore.SuiteV1ClassicalSMIME,
	}); !errors.Is(err, cryptocore.ErrInvalidSignature) {
		t.Fatalf("BuildBroadcastMIME(missing signature) error = %v, want ErrInvalidSignature", err)
	}
}

type stubProvider struct {
	suite cryptocore.CipherSuiteID
}

func (provider stubProvider) CipherSuite() cryptocore.CipherSuiteID {
	return provider.suite
}

func (stubProvider) SealG2G(cryptocore.Fingerprint, []byte) ([]byte, error) {
	return nil, nil
}

func (stubProvider) OpenG2G([]byte) ([]byte, error) {
	return nil, nil
}

func (stubProvider) SignBroadcast([]byte) (cryptocore.BroadcastSignature, error) {
	return cryptocore.BroadcastSignature{}, nil
}

func (stubProvider) VerifyBroadcast([]byte, cryptocore.BroadcastSignature) error {
	return nil
}

type pkiFixture struct {
	chain   *testpki.Chain
	offline *cryptocore.OfflinePKI
}

func newPKIFixture(t *testing.T, now time.Time) pkiFixture {
	t.Helper()
	chain, err := testpki.GenerateChain(testpki.Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	offline, err := loadOfflinePKI(chain, 0)
	if err != nil {
		t.Fatal(err)
	}
	return pkiFixture{chain: chain, offline: offline}
}

func loadOfflinePKI(chain *testpki.Chain, skew time.Duration) (*cryptocore.OfflinePKI, error) {
	return cryptocore.LoadOfflinePKI(
		chain.RootPEM(),
		chain.IntermediatePEM(),
		chain.CRLPEM(),
		skew,
	)
}
