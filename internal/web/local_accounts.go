package web

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/william6789123/tacmail/internal/mailclient"
	"github.com/william6789123/tacmail/internal/storage"
	"golang.org/x/crypto/argon2"
)

const (
	localPasswordTime       = 2
	localPasswordMemoryKiB  = 32 * 1024
	localPasswordThreads    = 1
	localPasswordKeySize    = 32
	localSaltSize           = 16
	mailboxConfigSettingKey = "encrypted-mailbox-config-v1"
	mailboxConfigAAD        = "tacmail/local/mailbox-config/v1"
)

type mailboxConfig struct {
	Accounts           []mailboxAccountRecord   `json:"accounts"`
	AllowPrivateTunnel bool                     `json:"allow_private_tunnel,omitempty"`
	ChannelPolicy      mailclient.ChannelPolicy `json:"channel_policy"`
}

type mailboxAccountRecord struct {
	ID              string `json:"id"`
	EmailAddress    string `json:"email_address"`
	SMTPHostPort    string `json:"smtp_host_port"`
	SMTPMode        string `json:"smtp_mode"`
	IMAPHostPort    string `json:"imap_host_port"`
	IMAPMailbox     string `json:"imap_mailbox"`
	Username        string `json:"username"`
	Password        string `json:"password"`
	DialTimeoutSecs int    `json:"dial_timeout_seconds"`
	DailyQuotaLimit int    `json:"daily_quota_limit"`
}

func validUsername(username string) bool {
	if len(username) < 3 || len(username) > 32 || strings.TrimSpace(username) != username {
		return false
	}
	for _, character := range username {
		if !unicode.IsLetter(character) && !unicode.IsDigit(character) &&
			character != '_' && character != '-' {
			return false
		}
	}
	return true
}

func validLocalPassword(password string) bool {
	if len(password) < 12 || len(password) > 128 {
		return false
	}
	for _, character := range password {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func deriveLocalPassword(password string, salt []byte) []byte {
	passwordBytes := []byte(password)
	defer clear(passwordBytes)
	return argon2.IDKey(
		passwordBytes,
		salt,
		localPasswordTime,
		localPasswordMemoryKiB,
		localPasswordThreads,
		localPasswordKeySize,
	)
}

func clearLocalOperator(operator *storage.LocalOperator) {
	if operator == nil {
		return
	}
	clear(operator.PasswordSalt)
	clear(operator.PasswordVerifier)
	clear(operator.ConfigSalt)
}

func clearMailboxRecordMap(accounts map[string]mailboxAccountRecord) {
	for id, account := range accounts {
		account.Password = ""
		accounts[id] = account
	}
}

func createLocalOperator(
	ctx context.Context,
	store *storage.Store,
	username, password string,
) error {
	if store == nil || !validUsername(username) || !validLocalPassword(password) {
		return errors.New("invalid local operator credentials")
	}
	passwordSalt := make([]byte, localSaltSize)
	configSalt := make([]byte, localSaltSize)
	if _, err := rand.Read(passwordSalt); err != nil {
		return fmt.Errorf("generate local password salt: %w", err)
	}
	if _, err := rand.Read(configSalt); err != nil {
		clear(passwordSalt)
		return fmt.Errorf("generate local configuration salt: %w", err)
	}
	verifier := deriveLocalPassword(password, passwordSalt)
	err := store.CreateLocalOperator(ctx, username, passwordSalt, verifier, configSalt)
	clear(passwordSalt)
	if err != nil {
		clear(verifier)
		clear(configSalt)
		return err
	}
	clear(verifier)
	clear(configSalt)
	return nil
}

func verifyLocalPassword(operator storage.LocalOperator, password string) bool {
	if !validLocalPassword(password) {
		return false
	}
	candidate := deriveLocalPassword(password, operator.PasswordSalt)
	defer clear(candidate)
	return subtle.ConstantTimeCompare(candidate, operator.PasswordVerifier) == 1
}

func deriveMailboxConfigKey(operator storage.LocalOperator, password string) []byte {
	return deriveLocalPassword(password, operator.ConfigSalt)
}

func encryptMailboxConfig(key, plaintext []byte) ([]byte, error) {
	if len(key) != localPasswordKeySize || len(plaintext) == 0 || len(plaintext) > 1<<20 {
		return nil, errors.New("invalid mailbox configuration")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create mailbox configuration cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create mailbox configuration authenticator: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate mailbox configuration nonce: %w", err)
	}
	result := append([]byte(nil), nonce...)
	return aead.Seal(result, nonce, plaintext, []byte(mailboxConfigAAD)), nil
}

func decryptMailboxConfig(key, ciphertext []byte) ([]byte, error) {
	if len(key) != localPasswordKeySize || len(ciphertext) < 12+16 || len(ciphertext) > (1<<20)+28 {
		return nil, errors.New("invalid encrypted mailbox configuration")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create mailbox configuration cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create mailbox configuration authenticator: %w", err)
	}
	if len(ciphertext) < aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("invalid encrypted mailbox configuration")
	}
	nonce := ciphertext[:aead.NonceSize()]
	return aead.Open(nil, nonce, ciphertext[aead.NonceSize():], []byte(mailboxConfigAAD))
}

func encodeMailboxConfig(config mailboxConfig) ([]byte, error) {
	encoded, err := json.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("encode mailbox configuration: %w", err)
	}
	if len(encoded) > 1<<20 {
		clear(encoded)
		return nil, errors.New("mailbox configuration exceeds size limit")
	}
	return encoded, nil
}

func decodeMailboxConfig(encoded []byte) (mailboxConfig, error) {
	var config mailboxConfig
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return mailboxConfig{}, errors.New("encrypted mailbox configuration is invalid")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return mailboxConfig{}, errors.New("encrypted mailbox configuration contains trailing values")
	}
	if len(config.Accounts) == 0 || len(config.Accounts) > 5 {
		return mailboxConfig{}, errors.New("mailbox configuration must contain one to five accounts")
	}
	policy := config.ChannelPolicy
	defaultPolicy := mailclient.DefaultChannelPolicy()
	if policy.G2GDelivery == "" {
		policy.G2GDelivery = defaultPolicy.G2GDelivery
		if config.AllowPrivateTunnel {
			policy.G2GDelivery = mailclient.G2GDeliveryMailbox
		}
	}
	if policy.G2GProtection == "" {
		policy.G2GProtection = defaultPolicy.G2GProtection
	}
	if policy.BroadcastSMIME == "" {
		policy.BroadcastSMIME = defaultPolicy.BroadcastSMIME
	}
	if err := policy.Validate(); err != nil {
		return mailboxConfig{}, err
	}
	config.ChannelPolicy = policy
	config.AllowPrivateTunnel = policy.G2GDelivery == mailclient.G2GDeliveryMailbox
	return config, nil
}
