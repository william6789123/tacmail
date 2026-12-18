package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	packetMagic             = "RSL"
	suiteCodeV1             = byte(1)
	suiteCodeV2             = byte(2)
	hybridFingerprintSize   = 32
	x25519PublicKeySize     = 32
	mlkem768CiphertextSize  = 1088
	aesGCMNonceSize         = 12
	hybridPacketHeaderFixed = 4 + hybridFingerprintSize*2 + x25519PublicKeySize + 2 + aesGCMNonceSize
)

func packetPrefix(suite CipherSuiteID) ([]byte, error) {
	var code byte
	switch suite {
	case SuiteV1ClassicalSMIME:
		code = suiteCodeV1
	case SuiteV2HybridPQC:
		code = suiteCodeV2
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownSuite, suite)
	}
	return []byte{packetMagic[0], packetMagic[1], packetMagic[2], code}, nil
}

func readPacketSuite(packet []byte, policy Policy) (CipherSuiteID, error) {
	if len(packet) < 4 || string(packet[:3]) != packetMagic {
		return "", ErrPlaintextRejected
	}
	var suite CipherSuiteID
	switch packet[3] {
	case suiteCodeV1:
		suite = SuiteV1ClassicalSMIME
	case suiteCodeV2:
		suite = SuiteV2HybridPQC
	default:
		if policy.RequireHybridPQC {
			return "", fmt.Errorf("%w: unknown suite code %d", ErrDowngradeRejected, packet[3])
		}
		return "", fmt.Errorf("%w: suite code %d", ErrUnknownSuite, packet[3])
	}
	if err := policy.ValidateSuite(suite); err != nil {
		return "", err
	}
	return suite, nil
}

type hybridPacketHeader struct {
	senderFingerprint    Fingerprint
	recipientFingerprint Fingerprint
	ephemeralX25519      []byte
	mlkemCiphertext      []byte
	nonce                []byte
	raw                  []byte
}

func sealHybridPacket(recipient HybridPublicKey, plaintext []byte) ([]byte, error) {
	if err := recipient.Validate(); err != nil {
		return nil, err
	}
	prefix, _ := packetPrefix(SuiteV2HybridPQC)

	recipientX25519, err := ecdh.X25519().NewPublicKey(recipient.X25519)
	if err != nil {
		return nil, fmt.Errorf("%w: recipient X25519 public key", ErrInvalidKey)
	}
	ephemeralPrivate, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral X25519 key: %w", err)
	}
	sharedX25519, err := ephemeralPrivate.ECDH(recipientX25519)
	if err != nil {
		return nil, fmt.Errorf("%w: X25519 agreement", ErrTamperedContent)
	}
	encapsulationKey, err := mlkem.NewEncapsulationKey768(recipient.MLKEM)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM-768 public key", ErrInvalidKey)
	}
	sharedMLKEM, mlkemCiphertext := encapsulationKey.Encapsulate()
	defer clear(sharedX25519)
	defer clear(sharedMLKEM)

	ephemeralPublic := ephemeralPrivate.PublicKey().Bytes()
	senderFingerprint := sha256.Sum256(ephemeralPublic)
	recipientFingerprint := recipient.Fingerprint()
	key, err := deriveHybridAEADKey(sharedX25519, sharedMLKEM, senderFingerprint, recipientFingerprint)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize AES-256: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize AES-GCM: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate AES-GCM nonce: %w", err)
	}
	if len(mlkemCiphertext) != mlkem768CiphertextSize {
		return nil, errors.New("crypto: invalid ML-KEM ciphertext length")
	}

	header := make([]byte, 0, hybridPacketHeaderFixed+len(mlkemCiphertext))
	header = append(header, prefix...)
	header = append(header, senderFingerprint[:]...)
	header = append(header, recipientFingerprint[:]...)
	header = append(header, ephemeralPublic...)
	var kemLength [2]byte
	binary.BigEndian.PutUint16(kemLength[:], mlkem768CiphertextSize)
	header = append(header, kemLength[:]...)
	header = append(header, mlkemCiphertext...)
	header = append(header, nonce...)

	packet := make([]byte, len(header), len(header)+len(plaintext)+aead.Overhead())
	copy(packet, header)
	packet = aead.Seal(packet, nonce, plaintext, header)
	return packet, nil
}

func openHybridPacket(keyPair *HybridKeyPair, packet []byte, header hybridPacketHeader) ([]byte, error) {
	if err := keyPair.validate(); err != nil {
		return nil, err
	}
	expectedRecipient := keyPair.Public.Fingerprint()
	if subtle.ConstantTimeCompare(header.recipientFingerprint[:], expectedRecipient[:]) != 1 {
		return nil, fmt.Errorf("%w: recipient fingerprint mismatch", ErrTamperedContent)
	}
	expectedSender := sha256.Sum256(header.ephemeralX25519)
	if subtle.ConstantTimeCompare(header.senderFingerprint[:], expectedSender[:]) != 1 {
		return nil, fmt.Errorf("%w: sender fingerprint mismatch", ErrTamperedContent)
	}

	ephemeralPublic, err := ecdh.X25519().NewPublicKey(header.ephemeralX25519)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral X25519 key", ErrTamperedContent)
	}
	sharedX25519, err := keyPair.x25519Private.ECDH(ephemeralPublic)
	if err != nil {
		return nil, fmt.Errorf("%w: X25519 agreement", ErrTamperedContent)
	}
	sharedMLKEM, err := keyPair.mlkemPrivate.Decapsulate(header.mlkemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM decapsulation", ErrTamperedContent)
	}
	defer clear(sharedX25519)
	defer clear(sharedMLKEM)

	key, err := deriveHybridAEADKey(
		sharedX25519,
		sharedMLKEM,
		header.senderFingerprint,
		header.recipientFingerprint,
	)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize AES-256: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize AES-GCM: %w", err)
	}
	plaintext, err := aead.Open(nil, header.nonce, packet[len(header.raw):], header.raw)
	if err != nil {
		return nil, ErrTamperedContent
	}
	return plaintext, nil
}

func parseHybridPacket(packet []byte) (hybridPacketHeader, error) {
	var header hybridPacketHeader
	minimum := hybridPacketHeaderFixed + mlkem768CiphertextSize
	if len(packet) < minimum+16 {
		return header, ErrTamperedContent
	}
	if string(packet[:3]) != packetMagic || packet[3] != suiteCodeV2 {
		return header, ErrProviderMismatch
	}

	reader := bytes.NewReader(packet[4:])
	if _, err := io.ReadFull(reader, header.senderFingerprint[:]); err != nil {
		return hybridPacketHeader{}, ErrTamperedContent
	}
	if _, err := io.ReadFull(reader, header.recipientFingerprint[:]); err != nil {
		return hybridPacketHeader{}, ErrTamperedContent
	}
	header.ephemeralX25519 = make([]byte, x25519PublicKeySize)
	if _, err := io.ReadFull(reader, header.ephemeralX25519); err != nil {
		return hybridPacketHeader{}, ErrTamperedContent
	}
	var kemLength [2]byte
	if _, err := io.ReadFull(reader, kemLength[:]); err != nil {
		return hybridPacketHeader{}, ErrTamperedContent
	}
	if binary.BigEndian.Uint16(kemLength[:]) != mlkem768CiphertextSize {
		return hybridPacketHeader{}, ErrTamperedContent
	}
	header.mlkemCiphertext = make([]byte, mlkem768CiphertextSize)
	if _, err := io.ReadFull(reader, header.mlkemCiphertext); err != nil {
		return hybridPacketHeader{}, ErrTamperedContent
	}
	header.nonce = make([]byte, aesGCMNonceSize)
	if _, err := io.ReadFull(reader, header.nonce); err != nil {
		return hybridPacketHeader{}, ErrTamperedContent
	}
	headerLength := len(packet) - reader.Len()
	header.raw = packet[:headerLength]
	return header, nil
}

func deriveHybridAEADKey(
	sharedX25519, sharedMLKEM []byte,
	senderFingerprint, recipientFingerprint Fingerprint,
) ([]byte, error) {
	inputKeyMaterial := make([]byte, 0, len(sharedX25519)+len(sharedMLKEM))
	inputKeyMaterial = append(inputKeyMaterial, sharedX25519...)
	inputKeyMaterial = append(inputKeyMaterial, sharedMLKEM...)
	defer clear(inputKeyMaterial)

	salt := make([]byte, 0, len(SuiteV2HybridPQC)+2*len(Fingerprint{}))
	salt = append(salt, SuiteV2HybridPQC...)
	salt = append(salt, senderFingerprint[:]...)
	salt = append(salt, recipientFingerprint[:]...)
	return hkdf.Key(sha256.New, inputKeyMaterial, salt, "resil/v2/g2g/aes-256-gcm", 32)
}
