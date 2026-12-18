package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type HybridPublicKey struct {
	X25519  []byte `json:"x25519"`
	MLKEM   []byte `json:"mlkem"`
	Ed25519 []byte `json:"ed25519"`
	MLDSA   []byte `json:"mldsa"`
}

func (key HybridPublicKey) Validate() error {
	if len(key.X25519) != 32 ||
		len(key.MLKEM) == 0 ||
		len(key.Ed25519) != ed25519.PublicKeySize ||
		len(key.MLDSA) != mldsa65.PublicKeySize {
		return ErrInvalidKey
	}
	if _, err := ecdh.X25519().NewPublicKey(key.X25519); err != nil {
		return fmt.Errorf("%w: X25519 public key: %v", ErrInvalidKey, err)
	}
	if _, err := mlkem.NewEncapsulationKey768(key.MLKEM); err != nil {
		return fmt.Errorf("%w: ML-KEM public key: %v", ErrInvalidKey, err)
	}
	var pqSignatureKey mldsa65.PublicKey
	if err := pqSignatureKey.UnmarshalBinary(key.MLDSA); err != nil {
		return fmt.Errorf("%w: ML-DSA public key: %v", ErrInvalidKey, err)
	}
	return nil
}

func (key HybridPublicKey) Fingerprint() Fingerprint {
	hash := sha256.New()
	_, _ = hash.Write([]byte("resil/hybrid-public-key/v3\x00"))
	for _, component := range [][]byte{key.X25519, key.MLKEM, key.Ed25519, key.MLDSA} {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(component)))
		_, _ = hash.Write(length[:])
		_, _ = hash.Write(component)
	}
	var fingerprint Fingerprint
	copy(fingerprint[:], hash.Sum(nil))
	return fingerprint
}

func (key HybridPublicKey) clone() HybridPublicKey {
	return HybridPublicKey{
		X25519:  append([]byte(nil), key.X25519...),
		MLKEM:   append([]byte(nil), key.MLKEM...),
		Ed25519: append([]byte(nil), key.Ed25519...),
		MLDSA:   append([]byte(nil), key.MLDSA...),
	}
}

type HybridKeyPair struct {
	Public HybridPublicKey

	x25519Private  *ecdh.PrivateKey
	mlkemPrivate   *mlkem.DecapsulationKey768
	ed25519Private ed25519.PrivateKey
	mldsaPrivate   *mldsa65.PrivateKey
}

func GenerateHybridKeyPair() (*HybridKeyPair, error) {
	x25519Private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 key: %w", err)
	}
	mlkemPrivate, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generate ML-KEM-768 key: %w", err)
	}
	ed25519Public, ed25519Private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}
	mldsaPublic, mldsaPrivate, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}
	mldsaPublicBytes, err := mldsaPublic.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal ML-DSA-65 public key: %w", err)
	}

	return &HybridKeyPair{
		Public: HybridPublicKey{
			X25519:  append([]byte(nil), x25519Private.PublicKey().Bytes()...),
			MLKEM:   append([]byte(nil), mlkemPrivate.EncapsulationKey().Bytes()...),
			Ed25519: append([]byte(nil), ed25519Public...),
			MLDSA:   mldsaPublicBytes,
		},
		x25519Private:  x25519Private,
		mlkemPrivate:   mlkemPrivate,
		ed25519Private: ed25519Private,
		mldsaPrivate:   mldsaPrivate,
	}, nil
}

func NewHybridKeyPairFromSeed(
	x25519PrivateBytes []byte,
	mlkemSeed []byte,
	ed25519PrivateBytes []byte,
	mldsaSeedBytes []byte,
) (*HybridKeyPair, error) {
	if len(x25519PrivateBytes) != 32 || len(mlkemSeed) != 64 ||
		len(ed25519PrivateBytes) != ed25519.PrivateKeySize || len(mldsaSeedBytes) != mldsa65.SeedSize {
		return nil, ErrInvalidKey
	}
	x25519PrivateCopy := append([]byte(nil), x25519PrivateBytes...)
	defer zeroBytes(x25519PrivateCopy)
	x25519Private, err := ecdh.X25519().NewPrivateKey(x25519PrivateCopy)
	if err != nil {
		return nil, fmt.Errorf("%w: X25519 private key", ErrInvalidKey)
	}
	mlkemSeedCopy := append([]byte(nil), mlkemSeed...)
	defer zeroBytes(mlkemSeedCopy)
	mlkemPrivate, err := mlkem.NewDecapsulationKey768(mlkemSeedCopy)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM seed", ErrInvalidKey)
	}
	ed25519Private := append(ed25519.PrivateKey(nil), ed25519PrivateBytes...)
	expectedEd25519Private := ed25519.NewKeyFromSeed(ed25519Private[:ed25519.SeedSize])
	defer zeroBytes(expectedEd25519Private)
	if !bytes.Equal(ed25519Private, expectedEd25519Private) {
		return nil, fmt.Errorf("%w: Ed25519 private key", ErrInvalidKey)
	}
	var mldsaSeed [mldsa65.SeedSize]byte
	copy(mldsaSeed[:], mldsaSeedBytes)
	mldsaPublic, mldsaPrivate := mldsa65.NewKeyFromSeed(&mldsaSeed)
	mldsaPublicBytes, err := mldsaPublic.MarshalBinary()
	if err != nil {
		zeroBytes(mldsaSeed[:])
		return nil, fmt.Errorf("%w: ML-DSA seed", ErrInvalidKey)
	}
	zeroBytes(mldsaSeed[:])
	return &HybridKeyPair{
		Public: HybridPublicKey{
			X25519:  append([]byte(nil), x25519Private.PublicKey().Bytes()...),
			MLKEM:   append([]byte(nil), mlkemPrivate.EncapsulationKey().Bytes()...),
			Ed25519: append([]byte(nil), ed25519Private.Public().(ed25519.PublicKey)...),
			MLDSA:   append([]byte(nil), mldsaPublicBytes...),
		},
		x25519Private:  x25519Private,
		mlkemPrivate:   mlkemPrivate,
		ed25519Private: ed25519Private,
		mldsaPrivate:   mldsaPrivate,
	}, nil
}

func (key *HybridKeyPair) validate() error {
	if key == nil || key.x25519Private == nil || key.mlkemPrivate == nil ||
		len(key.ed25519Private) != ed25519.PrivateKeySize || key.mldsaPrivate == nil {
		return ErrInvalidKey
	}
	if err := key.Public.Validate(); err != nil {
		return err
	}
	if !bytes.Equal(key.x25519Private.PublicKey().Bytes(), key.Public.X25519) ||
		!bytes.Equal(key.mlkemPrivate.EncapsulationKey().Bytes(), key.Public.MLKEM) {
		return fmt.Errorf("%w: hybrid private and public keys do not match", ErrInvalidKey)
	}
	ed25519Public := key.ed25519Private.Public().(ed25519.PublicKey)
	if !bytes.Equal(ed25519Public, key.Public.Ed25519) {
		return fmt.Errorf("%w: Ed25519 private and public keys do not match", ErrInvalidKey)
	}
	mldsaPublic, ok := key.mldsaPrivate.Public().(*mldsa65.PublicKey)
	if !ok {
		return ErrInvalidKey
	}
	mldsaPublicBytes, err := mldsaPublic.MarshalBinary()
	if err != nil {
		return fmt.Errorf("%w: marshal ML-DSA public key: %v", ErrInvalidKey, err)
	}
	if !bytes.Equal(mldsaPublicBytes, key.Public.MLDSA) {
		return fmt.Errorf("%w: ML-DSA private and public keys do not match", ErrInvalidKey)
	}
	return nil
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
