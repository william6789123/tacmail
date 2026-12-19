package provisioning

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"golang.org/x/crypto/argon2"
)

const (
	BundleVersion   = 2
	bundleMagic     = "RESILv2"
	bundleSaltSize  = 16
	bundleNonceSize = 12
	bundleKeySize   = 32
	bundleMaxSize   = 20 << 20
	argonTime       = 2
	argonMemoryKiB  = 32 * 1024
	argonThreads    = 1
	headerSize      = 7 + 4 + 4 + 1 + bundleSaltSize + bundleNonceSize
)

var (
	ErrInvalidBundle = errors.New("provisioning: invalid identity bundle")
	ErrInvalidPIN    = errors.New("provisioning: PIN must contain 6 to 12 ASCII digits")
	ErrInvalidFile   = errors.New("provisioning: invalid or unauthenticated bundle file")
)

type BundleV2 struct {
	Version          int             `json:"version"`
	NodeID           string          `json:"node_id"`
	Classical        ClassicalBundle `json:"classical"`
	PQCIdentity      PQCIdentity     `json:"pqc_identity"`
	MixnetPrivateB64 string          `json:"mixnet_private_key_b64"`
	TrustStore       []TrustEntry    `json:"trust_store"`
	MixnetDirectory  MixnetDirectory `json:"mixnet_directory"`
	Policy           BundlePolicy    `json:"policy"`
	Uplinks          []Uplink        `json:"uplinks"`
}

type ClassicalBundle struct {
	UserCertPEM   string `json:"user_cert_pem"`
	UserKeyPEM    string `json:"user_key_pem"`
	CABundlePEM   string `json:"ca_bundle_pem"`
	InitialCRLPEM string `json:"initial_crl_pem"`
}

type PQCIdentity struct {
	X25519PrivateB64  string `json:"x25519_priv_b64"`
	MLKEM768SeedB64   string `json:"mlkem768_seed_b64"`
	Ed25519PrivateB64 string `json:"ed25519_priv_b64"`
	MLDSA65SeedB64    string `json:"mldsa65_seed_b64"`
}

type TrustEntry struct {
	NodeID        string                     `json:"node_id"`
	Fingerprint   string                     `json:"fingerprint"`
	PublicKey     cryptocore.HybridPublicKey `json:"public_key"`
	SignerCertPEM string                     `json:"signer_cert_pem"`
}

type MixnetDirectory struct {
	Nodes     []MixNode  `json:"nodes"`
	DeadDrops []Endpoint `json:"dead_drops"`
}

type MixNode struct {
	NodeID          string `json:"node_id"`
	Address         string `json:"address"`
	Recipient       string `json:"recipient"`
	X25519PublicB64 string `json:"x25519_pub_b64"`
}

type Endpoint struct {
	NodeID    string `json:"node_id"`
	URL       string `json:"url"`
	Recipient string `json:"recipient"`
}

type BundlePolicy struct {
	MinCipherSuite          string   `json:"min_cipher_suite"`
	AllowedSuites           []string `json:"allowed_suites"`
	ClockSkewSeconds        int64    `json:"clock_skew_seconds"`
	DefaultCoverTrafficMode string   `json:"default_cover_traffic_mode"`
}

type Uplink struct {
	ID          string `json:"id"`
	Address     string `json:"address"`
	Transport   string `json:"transport"`
	RouteDomain string `json:"route_domain"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
}

func GeneratePQCIdentity() (PQCIdentity, cryptocore.HybridPublicKey, string, error) {
	var identity PQCIdentity
	x25519Private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return identity, cryptocore.HybridPublicKey{}, "", fmt.Errorf("generate X25519 key: %w", err)
	}
	mlkemSeed := make([]byte, 64)
	if _, err := rand.Read(mlkemSeed); err != nil {
		return identity, cryptocore.HybridPublicKey{}, "", fmt.Errorf("generate ML-KEM seed: %w", err)
	}
	mlkemPrivate, err := mlkem.NewDecapsulationKey768(mlkemSeed)
	if err != nil {
		zero(mlkemSeed)
		return identity, cryptocore.HybridPublicKey{}, "", fmt.Errorf("derive ML-KEM key: %w", err)
	}
	ed25519Seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(ed25519Seed); err != nil {
		zero(mlkemSeed)
		zero(ed25519Seed)
		return identity, cryptocore.HybridPublicKey{}, "", fmt.Errorf("generate Ed25519 seed: %w", err)
	}
	ed25519Private := ed25519.NewKeyFromSeed(ed25519Seed)
	var mldsaSeed [mldsa65.SeedSize]byte
	if _, err := rand.Read(mldsaSeed[:]); err != nil {
		zero(mlkemSeed)
		zero(ed25519Seed)
		zero(ed25519Private)
		return identity, cryptocore.HybridPublicKey{}, "", fmt.Errorf("generate ML-DSA seed: %w", err)
	}
	mldsaPublic, _ := mldsa65.NewKeyFromSeed(&mldsaSeed)
	publicMLDSA, err := mldsaPublic.MarshalBinary()
	if err != nil {
		zero(mlkemSeed)
		zero(ed25519Seed)
		zero(ed25519Private)
		zero(mldsaSeed[:])
		return identity, cryptocore.HybridPublicKey{}, "", fmt.Errorf("marshal ML-DSA public key: %w", err)
	}
	public := cryptocore.HybridPublicKey{
		X25519:  x25519Private.PublicKey().Bytes(),
		MLKEM:   mlkemPrivate.EncapsulationKey().Bytes(),
		Ed25519: ed25519Private.Public().(ed25519.PublicKey),
		MLDSA:   publicMLDSA,
	}
	fingerprint := public.Fingerprint().String()
	identity = PQCIdentity{
		X25519PrivateB64:  base64.StdEncoding.EncodeToString(x25519Private.Bytes()),
		MLKEM768SeedB64:   base64.StdEncoding.EncodeToString(mlkemSeed),
		Ed25519PrivateB64: base64.StdEncoding.EncodeToString(ed25519Private),
		MLDSA65SeedB64:    base64.StdEncoding.EncodeToString(mldsaSeed[:]),
	}
	zero(mlkemSeed)
	zero(ed25519Seed)
	zero(ed25519Private)
	zero(mldsaSeed[:])
	return identity, public, fingerprint, nil
}

func (bundle BundleV2) Validate() error {
	fail := func(reason string) error {
		return fmt.Errorf("%w: %s", ErrInvalidBundle, reason)
	}
	if bundle.Version != BundleVersion || !validIdentifier(bundle.NodeID) {
		return fail("unsupported version or invalid node_id")
	}
	if err := validatePolicy(bundle.Policy); err != nil {
		return fail("crypto policy is invalid")
	}
	certificates, err := parseCertificatePEM([]byte(bundle.Classical.UserCertPEM))
	if err != nil || len(certificates) != 1 {
		return fail("user certificate must be one valid PEM certificate")
	}
	if _, err := parsePrivateKeyPEM([]byte(bundle.Classical.UserKeyPEM)); err != nil {
		return fail("user private key is invalid")
	}
	caCerts, err := parseCertificatePEM([]byte(bundle.Classical.CABundlePEM))
	if err != nil || len(caCerts) < 1 {
		return fail("CA bundle is invalid")
	}
	crls, err := parseCRLs([]byte(bundle.Classical.InitialCRLPEM))
	if err != nil || len(crls) == 0 {
		return fail("initial CRL bundle is invalid")
	}
	if err := validateClassical(bundle, certificates[0], caCerts, crls); err != nil {
		return fmt.Errorf("%w: classical identity or offline PKI validation failed: %w", ErrInvalidBundle, err)
	}
	if _, err := bundle.PQCIdentity.Validate(); err != nil {
		return fail("PQC identity is invalid")
	}
	pki, _, err := offlinePKIFromCertificates(
		caCerts,
		crls,
		time.Duration(bundle.Policy.ClockSkewSeconds)*time.Second,
	)
	if err != nil {
		return fail("offline PKI is invalid")
	}
	if err := validateTrustStore(bundle.TrustStore, pki); err != nil {
		return fail("trust store is invalid")
	}
	if err := validateMixnetDirectory(bundle.MixnetDirectory, bundle.NodeID); err != nil {
		return fail("Mixnet directory is invalid")
	}
	if err := validateMixnetIdentity(bundle); err != nil {
		return fail("local Mixnet identity is invalid")
	}
	if err := validateUplinks(bundle.Uplinks); err != nil {
		return fail("uplink directory is invalid")
	}
	return nil
}

func (identity PQCIdentity) Validate() (cryptocore.HybridPublicKey, error) {
	decode := func(encoded string, expected int) ([]byte, error) {
		value, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(value) != expected {
			zero(value)
			return nil, ErrInvalidBundle
		}
		return value, nil
	}
	x25519Bytes, err := decode(identity.X25519PrivateB64, 32)
	if err != nil {
		return cryptocore.HybridPublicKey{}, err
	}
	defer zero(x25519Bytes)
	x25519Private, err := ecdh.X25519().NewPrivateKey(x25519Bytes)
	if err != nil {
		return cryptocore.HybridPublicKey{}, ErrInvalidBundle
	}
	mlkemSeed, err := decode(identity.MLKEM768SeedB64, 64)
	if err != nil {
		return cryptocore.HybridPublicKey{}, err
	}
	defer zero(mlkemSeed)
	mlkemPrivate, err := mlkem.NewDecapsulationKey768(mlkemSeed)
	if err != nil {
		return cryptocore.HybridPublicKey{}, ErrInvalidBundle
	}
	edPrivateBytes, err := decode(identity.Ed25519PrivateB64, ed25519.PrivateKeySize)
	if err != nil {
		return cryptocore.HybridPublicKey{}, err
	}
	defer zero(edPrivateBytes)
	edPrivate := ed25519.PrivateKey(edPrivateBytes)
	expectedEdPrivate := ed25519.NewKeyFromSeed(edPrivate[:ed25519.SeedSize])
	defer zero(expectedEdPrivate)
	if !bytes.Equal(edPrivate, expectedEdPrivate) {
		return cryptocore.HybridPublicKey{}, ErrInvalidBundle
	}
	mldsaSeedBytes, err := decode(identity.MLDSA65SeedB64, mldsa65.SeedSize)
	if err != nil {
		return cryptocore.HybridPublicKey{}, err
	}
	defer zero(mldsaSeedBytes)
	var mldsaSeed [mldsa65.SeedSize]byte
	copy(mldsaSeed[:], mldsaSeedBytes)
	mldsaPublic, _ := mldsa65.NewKeyFromSeed(&mldsaSeed)
	publicMLDSA, err := mldsaPublic.MarshalBinary()
	if err != nil {
		zero(mldsaSeed[:])
		return cryptocore.HybridPublicKey{}, ErrInvalidBundle
	}
	public := cryptocore.HybridPublicKey{
		X25519:  x25519Private.PublicKey().Bytes(),
		MLKEM:   mlkemPrivate.EncapsulationKey().Bytes(),
		Ed25519: edPrivate.Public().(ed25519.PublicKey),
		MLDSA:   publicMLDSA,
	}
	zero(mldsaSeed[:])
	if err := public.Validate(); err != nil {
		return cryptocore.HybridPublicKey{}, ErrInvalidBundle
	}
	return public, nil
}

func (identity PQCIdentity) HybridKeyPair() (*cryptocore.HybridKeyPair, error) {
	decode := func(encoded string) ([]byte, error) {
		return base64.StdEncoding.Strict().DecodeString(encoded)
	}
	x25519Private, err := decode(identity.X25519PrivateB64)
	if err != nil {
		return nil, ErrInvalidBundle
	}
	defer zero(x25519Private)
	mlkemSeed, err := decode(identity.MLKEM768SeedB64)
	if err != nil {
		return nil, ErrInvalidBundle
	}
	defer zero(mlkemSeed)
	ed25519Private, err := decode(identity.Ed25519PrivateB64)
	if err != nil {
		return nil, ErrInvalidBundle
	}
	defer zero(ed25519Private)
	mldsaSeed, err := decode(identity.MLDSA65SeedB64)
	if err != nil {
		return nil, ErrInvalidBundle
	}
	defer zero(mldsaSeed)
	return cryptocore.NewHybridKeyPairFromSeed(x25519Private, mlkemSeed, ed25519Private, mldsaSeed)
}

func SealBundle(bundle BundleV2, pin []byte) ([]byte, error) {
	defer zero(pin)
	if !validPIN(pin) {
		return nil, ErrInvalidPIN
	}
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("marshal identity bundle: %w", err)
	}
	defer zero(plaintext)
	if len(plaintext) > bundleMaxSize-headerSize-16 {
		return nil, ErrInvalidBundle
	}

	header := make([]byte, headerSize)
	copy(header[:7], bundleMagic)
	offset := 7
	binary.BigEndian.PutUint32(header[offset:offset+4], argonTime)
	offset += 4
	binary.BigEndian.PutUint32(header[offset:offset+4], argonMemoryKiB)
	offset += 4
	header[offset] = argonThreads
	offset++
	if _, err := rand.Read(header[offset : offset+bundleSaltSize]); err != nil {
		return nil, fmt.Errorf("generate bundle salt: %w", err)
	}
	offset += bundleSaltSize
	if _, err := rand.Read(header[offset : offset+bundleNonceSize]); err != nil {
		return nil, fmt.Errorf("generate bundle nonce: %w", err)
	}
	key := argon2.IDKey(pin, header[offset-bundleSaltSize:offset], argonTime, argonMemoryKiB, argonThreads, bundleKeySize)
	defer zero(key)
	block, err := aesGCM(key)
	if err != nil {
		return nil, err
	}
	ciphertext := block.Seal(nil, header[offset:], plaintext, header)
	return append(header, ciphertext...), nil
}

func OpenBundle(data, pin []byte) (BundleV2, error) {
	defer zero(pin)
	var bundle BundleV2
	if !validPIN(pin) {
		return bundle, ErrInvalidPIN
	}
	if len(data) < headerSize+16 || len(data) > bundleMaxSize || string(data[:7]) != bundleMagic {
		return bundle, ErrInvalidFile
	}
	validated := false
	defer func() {
		if !validated {
			clearBundleSecrets(&bundle)
		}
	}()
	offset := 7
	timeCost := binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4
	memoryCost := binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4
	threads := data[offset]
	offset++
	if timeCost != argonTime || memoryCost != argonMemoryKiB || threads != argonThreads {
		return bundle, ErrInvalidFile
	}
	salt := data[offset : offset+bundleSaltSize]
	offset += bundleSaltSize
	nonce := data[offset : offset+bundleNonceSize]
	key := argon2.IDKey(pin, salt, timeCost, memoryCost, threads, bundleKeySize)
	defer zero(key)
	block, err := aesGCM(key)
	if err != nil {
		return bundle, err
	}
	plaintext, err := block.Open(nil, nonce, data[headerSize:], data[:headerSize])
	if err != nil {
		return bundle, ErrInvalidFile
	}
	defer zero(plaintext)
	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return BundleV2{}, ErrInvalidFile
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return BundleV2{}, ErrInvalidFile
	}
	if err := bundle.Validate(); err != nil {
		return BundleV2{}, err
	}
	validated = true
	return bundle, nil
}

func ImportBundleFile(path string, encrypted, pin []byte) error {
	bundle, err := OpenBundle(encrypted, pin)
	if err != nil {
		return err
	}
	clearBundleSecrets(&bundle)
	if len(encrypted) < headerSize+16 || len(encrypted) > bundleMaxSize {
		return ErrInvalidFile
	}
	// #nosec G304 -- path is supplied by local node configuration, not remote input.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create imported bundle: %w", err)
	}
	removePartial := func() {
		_ = file.Close()
		_ = os.Remove(path)
	}
	if err := file.Chmod(0600); err != nil {
		removePartial()
		return fmt.Errorf("set imported bundle permissions: %w", err)
	}
	if _, err := file.Write(encrypted); err != nil {
		removePartial()
		return fmt.Errorf("write imported bundle: %w", err)
	}
	if err := file.Sync(); err != nil {
		removePartial()
		return fmt.Errorf("sync imported bundle: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close imported bundle: %w", err)
	}
	return nil
}

func clearBundleSecrets(bundle *BundleV2) {
	bundle.Classical.UserKeyPEM = ""
	bundle.PQCIdentity = PQCIdentity{}
	bundle.MixnetPrivateB64 = ""
}

func ClearBundleSecrets(bundle *BundleV2) {
	if bundle == nil {
		return
	}
	clearBundleSecrets(bundle)
}

func (identity PQCIdentity) PublicFingerprint() (string, error) {
	public, err := identity.Validate()
	if err != nil {
		return "", err
	}
	return public.Fingerprint().String(), nil
}

func validateClassical(bundle BundleV2, leaf *x509.Certificate, caCerts []*x509.Certificate, crls []*x509.RevocationList) error {
	privateKey, err := parsePrivateKeyPEM([]byte(bundle.Classical.UserKeyPEM))
	if err != nil {
		return fmt.Errorf("parse user private key: %w", err)
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return fmt.Errorf("%w: unsupported user private key type", ErrInvalidBundle)
	}
	certPublic, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return fmt.Errorf("marshal certificate public key: %w", err)
	}
	keyPublic, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(certPublic, keyPublic) {
		return fmt.Errorf("%w: user certificate and private key do not match", ErrInvalidBundle)
	}
	pki, _, err := offlinePKIFromCertificates(
		caCerts,
		crls,
		time.Duration(bundle.Policy.ClockSkewSeconds)*time.Second,
	)
	if err != nil {
		return fmt.Errorf("create offline PKI verifier: %w", err)
	}
	if err := pki.VerifyCertificate(leaf, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}); err != nil {
		return fmt.Errorf("verify user certificate and CRLs: %w", err)
	}
	return nil
}

func offlinePKIFromCertificates(
	caCerts []*x509.Certificate,
	crls []*x509.RevocationList,
	clockSkewTolerance time.Duration,
) (*cryptocore.OfflinePKI, []*x509.Certificate, error) {
	var roots, intermediates []*x509.Certificate
	for _, cert := range caCerts {
		if !cert.IsCA {
			return nil, nil, fmt.Errorf("%w: CA bundle contains a non-CA certificate", ErrInvalidBundle)
		}
		if cert.CheckSignatureFrom(cert) == nil {
			roots = append(roots, cert)
		} else {
			intermediates = append(intermediates, cert)
		}
	}
	pki, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots:              roots,
		Intermediates:      intermediates,
		CRLs:               crls,
		ClockSkewTolerance: clockSkewTolerance,
	})
	return pki, intermediates, err
}

func BuildHybridProvider(bundle BundleV2) (*cryptocore.HybridProvider, error) {
	provider, _, err := BuildHybridRuntime(bundle)
	return provider, err
}

func BuildHybridRuntime(bundle BundleV2) (*cryptocore.HybridProvider, *cryptocore.OfflinePKI, error) {
	provider, pki, _, err := BuildHybridRuntimeWithIdentity(bundle)
	return provider, pki, err
}

func BuildHybridRuntimeWithIdentity(
	bundle BundleV2,
) (*cryptocore.HybridProvider, *cryptocore.OfflinePKI, cryptocore.ClassicalIdentity, error) {
	if err := bundle.Validate(); err != nil {
		return nil, nil, cryptocore.ClassicalIdentity{}, err
	}
	certificates, err := parseCertificatePEM([]byte(bundle.Classical.UserCertPEM))
	if err != nil || len(certificates) != 1 {
		return nil, nil, cryptocore.ClassicalIdentity{}, ErrInvalidBundle
	}
	caCertificates, err := parseCertificatePEM([]byte(bundle.Classical.CABundlePEM))
	if err != nil {
		return nil, nil, cryptocore.ClassicalIdentity{}, ErrInvalidBundle
	}
	crls, err := parseCRLs([]byte(bundle.Classical.InitialCRLPEM))
	if err != nil {
		return nil, nil, cryptocore.ClassicalIdentity{}, ErrInvalidBundle
	}
	pki, intermediates, err := offlinePKIFromCertificates(
		caCertificates,
		crls,
		time.Duration(bundle.Policy.ClockSkewSeconds)*time.Second,
	)
	if err != nil {
		return nil, nil, cryptocore.ClassicalIdentity{}, fmt.Errorf("create bundle offline PKI: %w", err)
	}
	trust, err := cryptocore.NewTrustStore(pki)
	if err != nil {
		return nil, nil, cryptocore.ClassicalIdentity{}, fmt.Errorf("create bundle trust store: %w", err)
	}
	for _, entry := range bundle.TrustStore {
		peerCertificates, err := parseCertificatePEM([]byte(entry.SignerCertPEM))
		if err != nil || len(peerCertificates) != 1 {
			return nil, nil, cryptocore.ClassicalIdentity{}, ErrInvalidBundle
		}
		if _, err := trust.AddHybridKey(entry.PublicKey, peerCertificates[0]); err != nil {
			return nil, nil, cryptocore.ClassicalIdentity{}, fmt.Errorf("load trusted peer certificate: %w", err)
		}
	}
	privateKey, err := parsePrivateKeyPEM([]byte(bundle.Classical.UserKeyPEM))
	if err != nil {
		return nil, nil, cryptocore.ClassicalIdentity{}, ErrInvalidBundle
	}
	keyPair, err := bundle.PQCIdentity.HybridKeyPair()
	if err != nil {
		return nil, nil, cryptocore.ClassicalIdentity{}, err
	}
	if _, err := trust.AddHybridKey(keyPair.Public, certificates[0]); err != nil {
		return nil, nil, cryptocore.ClassicalIdentity{}, fmt.Errorf("trust local hybrid identity: %w", err)
	}
	identity := cryptocore.ClassicalIdentity{
		Certificate: certificates[0],
		PrivateKey:  privateKey,
		Chain:       intermediates,
	}
	provider, err := cryptocore.NewHybridProvider(
		keyPair,
		identity,
		trust,
		cryptocore.Policy{RequireHybridPQC: true},
	)
	if err != nil {
		return nil, nil, cryptocore.ClassicalIdentity{}, fmt.Errorf("create hybrid provider from bundle: %w", err)
	}
	return provider, pki, identity, nil
}

func validateTrustStore(entries []TrustEntry, pki *cryptocore.OfflinePKI) error {
	if len(entries) == 0 || pki == nil {
		return ErrInvalidBundle
	}
	seen := make(map[string]struct{}, len(entries))
	seenFingerprints := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if !validIdentifier(entry.NodeID) {
			return ErrInvalidBundle
		}
		fingerprint, err := hex.DecodeString(entry.Fingerprint)
		if err != nil || len(fingerprint) != sha256.Size {
			return ErrInvalidBundle
		}
		if err := entry.PublicKey.Validate(); err != nil {
			return ErrInvalidBundle
		}
		certificates, err := parseCertificatePEM([]byte(entry.SignerCertPEM))
		if err != nil || len(certificates) != 1 {
			return ErrInvalidBundle
		}
		if err := pki.VerifyCertificate(
			certificates[0],
			nil,
			[]x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		); err != nil {
			return ErrInvalidBundle
		}
		expected := entry.PublicKey.Fingerprint()
		if subtle.ConstantTimeCompare(fingerprint, expected[:]) != 1 {
			return ErrInvalidBundle
		}
		if _, ok := seen[entry.NodeID]; ok {
			return ErrInvalidBundle
		}
		if _, ok := seenFingerprints[entry.Fingerprint]; ok {
			return ErrInvalidBundle
		}
		seen[entry.NodeID] = struct{}{}
		seenFingerprints[entry.Fingerprint] = struct{}{}
	}
	return nil
}

func validateMixnetDirectory(directory MixnetDirectory, localNodeID string) error {
	if len(directory.Nodes) < 4 || len(directory.Nodes) > 6 || len(directory.DeadDrops) == 0 {
		return ErrInvalidBundle
	}
	seen := make(map[string]struct{}, len(directory.Nodes))
	seenAddresses := make(map[string]struct{}, len(directory.Nodes))
	seenRecipients := make(map[string]struct{}, len(directory.Nodes)+len(directory.DeadDrops))
	remoteNodes := 0
	for _, node := range directory.Nodes {
		if !validIdentifier(node.NodeID) {
			return ErrInvalidBundle
		}
		if node.NodeID != localNodeID {
			remoteNodes++
		}
		if _, ok := seen[node.NodeID]; ok {
			return ErrInvalidBundle
		}
		seen[node.NodeID] = struct{}{}
		if !validHostPort(node.Address) {
			return ErrInvalidBundle
		}
		if _, ok := seenAddresses[node.Address]; ok {
			return ErrInvalidBundle
		}
		seenAddresses[node.Address] = struct{}{}
		recipient, err := mail.ParseAddress(node.Recipient)
		if err != nil || recipient.Address != node.Recipient || strings.ContainsAny(node.Recipient, "\r\n") {
			return ErrInvalidBundle
		}
		recipientKey := strings.ToLower(recipient.Address)
		if _, ok := seenRecipients[recipientKey]; ok {
			return ErrInvalidBundle
		}
		seenRecipients[recipientKey] = struct{}{}
		public, err := base64.StdEncoding.Strict().DecodeString(node.X25519PublicB64)
		if err != nil || len(public) != 32 {
			return ErrInvalidBundle
		}
		if _, err := ecdh.X25519().NewPublicKey(public); err != nil {
			return ErrInvalidBundle
		}
	}
	if remoteNodes < 3 || remoteNodes > 5 {
		return ErrInvalidBundle
	}
	seen = make(map[string]struct{}, len(directory.DeadDrops))
	for _, endpoint := range directory.DeadDrops {
		parsed, err := url.Parse(endpoint.URL)
		if err != nil || parsed == nil {
			return ErrInvalidBundle
		}
		mailbox, mailboxErr := mail.ParseAddress(endpoint.Recipient)
		host, port, hostErr := net.SplitHostPort(parsed.Host)
		if !validIdentifier(endpoint.NodeID) ||
			parsed.Scheme != "smtps" || host == "" || hostErr != nil || port != "465" ||
			parsed.User != nil || parsed.Fragment != "" || mailboxErr != nil ||
			mailbox.Address != endpoint.Recipient || strings.ContainsAny(endpoint.Recipient, "\r\n") {
			return ErrInvalidBundle
		}
		if _, ok := seen[endpoint.NodeID]; ok {
			return ErrInvalidBundle
		}
		seen[endpoint.NodeID] = struct{}{}
		recipientKey := strings.ToLower(mailbox.Address)
		if _, ok := seenRecipients[recipientKey]; ok {
			return ErrInvalidBundle
		}
		seenRecipients[recipientKey] = struct{}{}
	}
	return nil
}

func validateMixnetIdentity(bundle BundleV2) error {
	privateBytes, err := base64.StdEncoding.Strict().DecodeString(bundle.MixnetPrivateB64)
	if err != nil || len(privateBytes) != 32 {
		zero(privateBytes)
		return ErrInvalidBundle
	}
	defer zero(privateBytes)
	privateKey, err := ecdh.X25519().NewPrivateKey(privateBytes)
	if err != nil {
		return ErrInvalidBundle
	}
	var localNode *MixNode
	for index := range bundle.MixnetDirectory.Nodes {
		if bundle.MixnetDirectory.Nodes[index].NodeID == bundle.NodeID {
			localNode = &bundle.MixnetDirectory.Nodes[index]
			break
		}
	}
	if localNode == nil {
		return ErrInvalidBundle
	}
	publicBytes, err := base64.StdEncoding.Strict().DecodeString(localNode.X25519PublicB64)
	if err != nil || subtle.ConstantTimeCompare(publicBytes, privateKey.PublicKey().Bytes()) != 1 {
		return ErrInvalidBundle
	}
	for _, endpoint := range bundle.MixnetDirectory.DeadDrops {
		if endpoint.NodeID == bundle.NodeID {
			return nil
		}
	}
	return ErrInvalidBundle
}

func validatePolicy(policy BundlePolicy) error {
	if policy.MinCipherSuite != string(cryptocore.SuiteV2HybridPQC) ||
		policy.ClockSkewSeconds < 0 || policy.ClockSkewSeconds > 600 ||
		(policy.DefaultCoverTrafficMode != "standard" && policy.DefaultCoverTrafficMode != "narrowband") {
		return ErrInvalidBundle
	}
	allowed := make(map[string]struct{}, len(policy.AllowedSuites))
	for _, suite := range policy.AllowedSuites {
		if suite != string(cryptocore.SuiteV1ClassicalSMIME) && suite != string(cryptocore.SuiteV2HybridPQC) {
			return ErrInvalidBundle
		}
		allowed[suite] = struct{}{}
	}
	if _, ok := allowed[policy.MinCipherSuite]; !ok {
		return ErrInvalidBundle
	}
	return nil
}

func validateUplinks(uplinks []Uplink) error {
	if len(uplinks) == 0 {
		return ErrInvalidBundle
	}
	seen := make(map[string]struct{}, len(uplinks))
	for _, uplink := range uplinks {
		if !validIdentifier(uplink.ID) {
			return ErrInvalidBundle
		}
		if _, ok := seen[uplink.ID]; ok {
			return ErrInvalidBundle
		}
		seen[uplink.ID] = struct{}{}
		host, port, err := net.SplitHostPort(uplink.Address)
		if err != nil || host == "" {
			return ErrInvalidBundle
		}
		switch uplink.Transport {
		case "smtps-465":
			if port != "465" {
				return ErrInvalidBundle
			}
		case "starttls-587":
			if port != "587" {
				return ErrInvalidBundle
			}
		default:
			return ErrInvalidBundle
		}
		route, err := mail.ParseAddress("route@" + uplink.RouteDomain)
		if err != nil || route.Address != "route@"+uplink.RouteDomain ||
			uplink.RouteDomain == "" || strings.ContainsAny(uplink.RouteDomain, "\r\n <>") {
			return ErrInvalidBundle
		}
		if (uplink.Username == "") != (uplink.Password == "") ||
			strings.ContainsAny(uplink.Username+uplink.Password, "\r\n") {
			return ErrInvalidBundle
		}
	}
	return nil
}

func parseCertificatePEM(data []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, ErrInvalidBundle
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ErrInvalidBundle
		}
		certificates = append(certificates, cert)
		data = rest
	}
	if len(bytes.TrimSpace(data)) != 0 || len(certificates) == 0 {
		return nil, ErrInvalidBundle
	}
	return certificates, nil
}

func parsePrivateKeyPEM(data []byte) (any, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalidBundle
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, ErrInvalidBundle
	}
	if err != nil {
		return nil, ErrInvalidBundle
	}
	return key, nil
}

func parseCRLs(data []byte) ([]*x509.RevocationList, error) {
	var crls []*x509.RevocationList
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "X509 CRL" && block.Type != "CRL" {
			return nil, ErrInvalidBundle
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return nil, ErrInvalidBundle
		}
		crls = append(crls, crl)
		data = rest
	}
	if len(bytes.TrimSpace(data)) != 0 || len(crls) == 0 {
		return nil, ErrInvalidBundle
	}
	return crls, nil
}

func validPIN(pin []byte) bool {
	if len(pin) < 6 || len(pin) > 12 {
		return false
	}
	for _, value := range pin {
		if value < '0' || value > '9' {
			return false
		}
	}
	return true
}

func validIdentifier(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if !(character >= 'a' && character <= 'z') &&
			!(character >= 'A' && character <= 'Z') &&
			!(character >= '0' && character <= '9') &&
			character != '-' && character != '_' && character != '.' {
			return false
		}
	}
	return true
}

func validHostPort(value string) bool {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" {
		return false
	}
	number, err := strconv.Atoi(port)
	return err == nil && number > 0 && number <= 65535
}

func aesGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create bundle cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create bundle authenticator: %w", err)
	}
	return gcm, nil
}

func zero(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
