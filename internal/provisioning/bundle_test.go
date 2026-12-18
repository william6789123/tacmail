package provisioning

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/mixnet"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

func TestBundleSealOpenRestoresHybridIdentityAndDirectory(t *testing.T) {
	bundle, _ := makeTestBundle(t)
	wantFingerprint, err := bundle.PQCIdentity.PublicFingerprint()
	if err != nil {
		t.Fatalf("PublicFingerprint() error = %v", err)
	}
	encoded, err := SealBundle(bundle, []byte("123456"))
	if err != nil {
		t.Fatalf("SealBundle() error = %v", err)
	}
	if bytes.Contains(encoded, []byte(bundle.PQCIdentity.Ed25519PrivateB64)) ||
		bytes.Contains(encoded, []byte(bundle.Classical.UserKeyPEM)) {
		t.Fatal("encrypted bundle contains plaintext private key encoding")
	}

	opened, err := OpenBundle(encoded, []byte("123456"))
	if err != nil {
		t.Fatalf("OpenBundle() error = %v", err)
	}
	gotFingerprint, err := opened.PQCIdentity.PublicFingerprint()
	if err != nil {
		t.Fatalf("restored PublicFingerprint() error = %v", err)
	}
	if gotFingerprint != wantFingerprint {
		t.Fatalf("restored fingerprint = %q, want %q", gotFingerprint, wantFingerprint)
	}
	if len(opened.MixnetDirectory.Nodes) != 4 || len(opened.MixnetDirectory.DeadDrops) != 1 {
		t.Fatalf("restored Mixnet directory counts = %d nodes, %d dead drops",
			len(opened.MixnetDirectory.Nodes), len(opened.MixnetDirectory.DeadDrops))
	}

	provider, err := BuildHybridProvider(opened)
	if err != nil {
		t.Fatalf("BuildHybridProvider() error = %v", err)
	}
	message := []byte("verified offline bundle")
	signature, err := provider.SignBroadcast(message)
	if err != nil {
		t.Fatalf("SignBroadcast() error = %v", err)
	}
	if err := provider.VerifyBroadcast(message, signature); err != nil {
		t.Fatalf("VerifyBroadcast() error = %v", err)
	}
	g2gSignature, err := provider.SignG2G(message)
	if err != nil {
		t.Fatalf("SignG2G() error = %v", err)
	}
	if err := provider.VerifyG2G(message, g2gSignature); err != nil {
		t.Fatalf("VerifyG2G() error = %v", err)
	}
	fingerprintBytes, err := hex.DecodeString(bundle.TrustStore[0].Fingerprint)
	if err != nil {
		t.Fatalf("DecodeString(peer fingerprint) error = %v", err)
	}
	fingerprint, err := cryptocore.FingerprintFromBytes(fingerprintBytes)
	if err != nil {
		t.Fatalf("FingerprintFromBytes() error = %v", err)
	}
	encrypted, err := provider.SealG2G(fingerprint, message)
	if err != nil {
		t.Fatalf("SealG2G() error = %v", err)
	}
	openedContent, err := provider.OpenG2G(encrypted)
	if err != nil || !bytes.Equal(openedContent, message) {
		t.Fatalf("OpenG2G() = (%q, %v), want original payload", openedContent, err)
	}

	packet, err := mixnet.NewFixedPacket([]byte("synthetic onboarding test"))
	if err != nil {
		t.Fatalf("NewFixedPacket() error = %v", err)
	}
	onion, err := mixnet.WrapOnionSimulation(packet, 3)
	if err != nil {
		t.Fatalf("WrapOnionSimulation() error = %v", err)
	}
	for range 3 {
		if _, _, err := onion.PeelLayer(); err != nil {
			t.Fatalf("PeelLayer() error = %v", err)
		}
	}
}

func TestOpenBundleRejectsWrongPINAndTampering(t *testing.T) {
	bundle, _ := makeTestBundle(t)
	encoded, err := SealBundle(bundle, []byte("123456"))
	if err != nil {
		t.Fatalf("SealBundle() error = %v", err)
	}
	if _, err := OpenBundle(encoded, []byte("654321")); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("OpenBundle(wrong PIN) error = %v, want ErrInvalidFile", err)
	}
	tampered := append([]byte(nil), encoded...)
	tampered[len(tampered)-1] ^= 0x80
	if _, err := OpenBundle(tampered, []byte("123456")); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("OpenBundle(tampered ciphertext) error = %v, want ErrInvalidFile", err)
	}
	tampered = append([]byte(nil), encoded...)
	tampered[15] ^= 0x01
	if _, err := OpenBundle(tampered, []byte("123456")); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("OpenBundle(tampered AAD) error = %v, want ErrInvalidFile", err)
	}
	if _, err := SealBundle(bundle, []byte("１２３４５６")); !errors.Is(err, ErrInvalidPIN) {
		t.Fatalf("SealBundle(non-ASCII PIN) error = %v, want ErrInvalidPIN", err)
	}
}

func TestBundleRejectsCorruptSeedAndInvalidDirectory(t *testing.T) {
	bundle, _ := makeTestBundle(t)
	bundle.PQCIdentity.MLDSA65SeedB64 = "not-base64"
	if err := bundle.Validate(); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Validate(corrupt seed) error = %v, want ErrInvalidBundle", err)
	}
	bundle, _ = makeTestBundle(t)
	bundle.MixnetDirectory.Nodes = bundle.MixnetDirectory.Nodes[:2]
	if err := bundle.Validate(); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Validate(short Mixnet directory) error = %v, want ErrInvalidBundle", err)
	}
	bundle, _ = makeTestBundle(t)
	bundle.MixnetDirectory.Nodes[1].Address = bundle.MixnetDirectory.Nodes[0].Address
	if err := bundle.Validate(); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Validate(duplicate Mixnet address) error = %v, want ErrInvalidBundle", err)
	}
	bundle, _ = makeTestBundle(t)
	bundle.MixnetDirectory.DeadDrops = append(bundle.MixnetDirectory.DeadDrops, Endpoint{
		NodeID: "gov-02", URL: "smtps://other-drop.invalid:465/inbox",
		Recipient: bundle.MixnetDirectory.DeadDrops[0].Recipient,
	})
	if err := bundle.Validate(); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Validate(duplicate Dead Drop recipient) error = %v, want ErrInvalidBundle", err)
	}
}

func TestBundleRejectsUnboundPeerCertificateAndMixnetKey(t *testing.T) {
	bundle, _ := makeTestBundle(t)
	bundle.TrustStore[0].SignerCertPEM = "not a certificate"
	if err := bundle.Validate(); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Validate(unbound peer certificate) error = %v, want ErrInvalidBundle", err)
	}

	bundle, _ = makeTestBundle(t)
	otherKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	bundle.MixnetPrivateB64 = base64.StdEncoding.EncodeToString(otherKey.Bytes())
	if err := bundle.Validate(); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Validate(mismatched Mixnet key) error = %v, want ErrInvalidBundle", err)
	}
}

func TestImportBundleFileWritesOnlyValidatedEncryptedBytes(t *testing.T) {
	bundle, _ := makeTestBundle(t)
	encoded, err := SealBundle(bundle, []byte("123456"))
	if err != nil {
		t.Fatalf("SealBundle() error = %v", err)
	}
	target := filepath.Join(t.TempDir(), "node.resil")
	if err := ImportBundleFile(target, encoded, []byte("654321")); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("ImportBundleFile(wrong PIN) error = %v, want ErrInvalidFile", err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed import left target file: %v", err)
	}
	if err := ImportBundleFile(target, encoded, []byte("123456")); err != nil {
		t.Fatalf("ImportBundleFile() error = %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read imported bundle: %v", err)
	}
	if !bytes.Equal(got, encoded) {
		t.Fatal("imported file does not match the encrypted package")
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat imported bundle: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("imported file mode = %04o, want 0600", info.Mode().Perm())
	}
	if err := ImportBundleFile(target, encoded, []byte("123456")); err == nil {
		t.Fatal("ImportBundleFile() overwrote an existing identity file")
	}
}

func makeTestBundle(t *testing.T) (BundleV2, *testpki.Chain) {
	t.Helper()
	now := time.Now().UTC()
	chain, err := testpki.GenerateChain(testpki.Options{Now: now})
	if err != nil {
		t.Fatalf("GenerateChain() error = %v", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(chain.LeafPrivateKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey() error = %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.LeafCertificate.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.RootCertificate.Raw})
	intermediatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.IntermediateCertificate.Raw})
	pqcIdentity, publicKey, fingerprint, err := GeneratePQCIdentity()
	if err != nil {
		t.Fatalf("GeneratePQCIdentity() error = %v", err)
	}
	trustEntry := TrustEntry{
		NodeID: "hq-01", Fingerprint: fingerprint, PublicKey: publicKey,
		SignerCertPEM: string(certPEM),
	}
	mixnetPrivate, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate local Mixnet X25519 key: %v", err)
	}
	mixNodes := make([]MixNode, 4)
	for i := range mixNodes {
		var public []byte
		nodeID := "mix-" + strconv.Itoa(i)
		if i == 0 {
			nodeID = "gov-01"
			public = mixnetPrivate.PublicKey().Bytes()
		} else {
			private, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("generate Mixnet X25519 key: %v", err)
			}
			public = private.PublicKey().Bytes()
		}
		mixNodes[i] = MixNode{
			NodeID: nodeID, Address: "mix-" + strconv.Itoa(i) + ".invalid:9443",
			Recipient:       "relay-" + strconv.Itoa(i) + "@routes.invalid",
			X25519PublicB64: base64.StdEncoding.EncodeToString(public),
		}
	}
	return BundleV2{
		Version: BundleVersion, NodeID: "gov-01",
		Classical: ClassicalBundle{
			UserCertPEM: string(certPEM), UserKeyPEM: string(keyPEM),
			CABundlePEM:   string(append(rootPEM, intermediatePEM...)),
			InitialCRLPEM: string(chain.CRLPEM()),
		},
		PQCIdentity:      pqcIdentity,
		MixnetPrivateB64: base64.StdEncoding.EncodeToString(mixnetPrivate.Bytes()),
		TrustStore:       []TrustEntry{trustEntry},
		MixnetDirectory: MixnetDirectory{
			Nodes: mixNodes,
			DeadDrops: []Endpoint{{
				NodeID: "gov-01", URL: "smtps://drop.invalid:465/inbox", Recipient: "drop@routes.invalid",
			}},
		},
		Policy: BundlePolicy{
			MinCipherSuite: string(cryptocore.SuiteV2HybridPQC),
			AllowedSuites: []string{
				string(cryptocore.SuiteV1ClassicalSMIME), string(cryptocore.SuiteV2HybridPQC),
			},
			ClockSkewSeconds: 120, DefaultCoverTrafficMode: "standard",
		},
		Uplinks: []Uplink{{
			ID: "primary", Address: "relay.invalid:465", Transport: "smtps-465",
			RouteDomain: "routes.invalid",
		}},
	}, chain
}
