package framing

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

type UUID string

type Track string

const (
	TrackPrivateRelay Track = "private_relay"
	// Deprecated: use TrackPrivateRelay.
	TrackG2GAnon         Track = TrackPrivateRelay
	TrackPublicBroadcast Track = "public_broadcast"
)

type CipherSuiteID string

const (
	CipherSuiteV1ClassicalSMIME CipherSuiteID = "v1-classical-smime"
	CipherSuiteV2HybridPQC      CipherSuiteID = "v2-hybrid-pqc"
)

type Envelope struct {
	MsgID         UUID          `json:"msg_id"`
	ThreadID      string        `json:"thread_id"`
	Track         Track         `json:"track"`
	CipherSuiteID CipherSuiteID `json:"cipher_suite_id"`
	Seq           uint64        `json:"seq"`
	CreatedAt     time.Time     `json:"created_at"`
	ExpiresAt     time.Time     `json:"expires_at"`
	Supersedes    *UUID         `json:"supersedes,omitempty"`
	SenderID      string        `json:"sender_id"`
	Body          []byte        `json:"body"`
}

func (e Envelope) Marshal() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, fmt.Errorf("invalid envelope: %w", err)
	}

	data, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("marshal envelope: %w", err)
	}
	return data, nil
}

func Unmarshal(data []byte) (Envelope, error) {
	var envelope Envelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&envelope); err != nil {
		return Envelope{}, fmt.Errorf("decode envelope: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return Envelope{}, errors.New("decode envelope: multiple JSON values")
		}
		return Envelope{}, fmt.Errorf("decode envelope trailing data: %w", err)
	}
	if err := envelope.Validate(); err != nil {
		return Envelope{}, fmt.Errorf("invalid envelope: %w", err)
	}
	return envelope, nil
}

func (e Envelope) Validate() error {
	if !isValidUUID(e.MsgID) {
		return errors.New("msg_id must be a UUID")
	}
	if e.ThreadID == "" {
		return errors.New("thread_id is required")
	}
	switch e.Track {
	case TrackPrivateRelay, TrackPublicBroadcast:
	default:
		return fmt.Errorf("unsupported track %q", e.Track)
	}
	switch e.CipherSuiteID {
	case CipherSuiteV1ClassicalSMIME, CipherSuiteV2HybridPQC:
	default:
		return fmt.Errorf("unsupported cipher_suite_id %q", e.CipherSuiteID)
	}
	if e.CreatedAt.IsZero() {
		return errors.New("created_at is required")
	}
	if e.ExpiresAt.IsZero() {
		return errors.New("expires_at is required")
	}
	if e.ExpiresAt.Before(e.CreatedAt) {
		return errors.New("expires_at must not be before created_at")
	}
	if e.Supersedes != nil && !isValidUUID(*e.Supersedes) {
		return errors.New("supersedes must be a UUID when provided")
	}
	if e.SenderID == "" {
		return errors.New("sender_id is required")
	}
	if e.Body == nil {
		return errors.New("body is required")
	}
	return nil
}

func isValidUUID(value UUID) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}

	compact := make([]byte, 0, 32)
	for i := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		compact = append(compact, value[i])
	}
	if len(compact) != 32 {
		return false
	}
	decoded := make([]byte, hex.DecodedLen(len(compact)))
	_, err := hex.Decode(decoded, compact)
	return err == nil
}
