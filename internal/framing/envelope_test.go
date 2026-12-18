package framing

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func validEnvelope() Envelope {
	createdAt := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	return Envelope{
		MsgID:         "123e4567-e89b-12d3-a456-426614174000",
		ThreadID:      "thread-1",
		Track:         TrackPrivateRelay,
		CipherSuiteID: CipherSuiteV2HybridPQC,
		Seq:           1,
		CreatedAt:     createdAt,
		ExpiresAt:     createdAt.Add(time.Hour),
		SenderID:      "sender-1",
		Body:          []byte("ciphertext"),
	}
}

func TestEnvelopeValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Envelope)
		wantErr bool
	}{
		{name: "valid envelope"},
		{name: "valid public broadcast", mutate: func(e *Envelope) {
			e.Track = TrackPublicBroadcast
			e.CipherSuiteID = CipherSuiteV1ClassicalSMIME
		}},
		{name: "expiration equal to creation", mutate: func(e *Envelope) {
			e.ExpiresAt = e.CreatedAt
		}},
		{name: "valid supersedes", mutate: func(e *Envelope) {
			value := UUID("123e4567-e89b-12d3-a456-426614174001")
			e.Supersedes = &value
		}},
		{name: "invalid message UUID", mutate: func(e *Envelope) { e.MsgID = "not-a-uuid" }, wantErr: true},
		{name: "missing thread ID", mutate: func(e *Envelope) { e.ThreadID = "" }, wantErr: true},
		{name: "unsupported track", mutate: func(e *Envelope) { e.Track = "private" }, wantErr: true},
		{name: "unsupported cipher suite", mutate: func(e *Envelope) { e.CipherSuiteID = "unknown" }, wantErr: true},
		{name: "missing creation time", mutate: func(e *Envelope) { e.CreatedAt = time.Time{} }, wantErr: true},
		{name: "missing expiration time", mutate: func(e *Envelope) { e.ExpiresAt = time.Time{} }, wantErr: true},
		{name: "expires before creation", mutate: func(e *Envelope) {
			e.ExpiresAt = e.CreatedAt.Add(-time.Nanosecond)
		}, wantErr: true},
		{name: "invalid supersedes UUID", mutate: func(e *Envelope) {
			value := UUID("invalid")
			e.Supersedes = &value
		}, wantErr: true},
		{name: "missing sender ID", mutate: func(e *Envelope) { e.SenderID = "" }, wantErr: true},
		{name: "missing body", mutate: func(e *Envelope) { e.Body = nil }, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envelope := validEnvelope()
			if tt.mutate != nil {
				tt.mutate(&envelope)
			}
			err := envelope.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestEnvelopeMarshalAndUnmarshal(t *testing.T) {
	envelope := validEnvelope()
	data, err := envelope.Marshal()
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	got, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if got.MsgID != envelope.MsgID ||
		got.ThreadID != envelope.ThreadID ||
		got.Track != envelope.Track ||
		got.CipherSuiteID != envelope.CipherSuiteID ||
		got.Seq != envelope.Seq ||
		!got.CreatedAt.Equal(envelope.CreatedAt) ||
		!got.ExpiresAt.Equal(envelope.ExpiresAt) ||
		got.SenderID != envelope.SenderID ||
		string(got.Body) != string(envelope.Body) {
		t.Fatalf("round-trip envelope mismatch:\n got: %#v\nwant: %#v", got, envelope)
	}
}

func TestEnvelopeMarshalRejectsInvalidEnvelope(t *testing.T) {
	envelope := validEnvelope()
	envelope.Track = "invalid"
	if _, err := envelope.Marshal(); err == nil {
		t.Fatal("Marshal() error = nil, want validation error")
	}
}

func TestUnmarshalRejectsInvalidInput(t *testing.T) {
	validJSON, err := json.Marshal(validEnvelope())
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	tests := []struct {
		name string
		data string
	}{
		{name: "invalid JSON", data: "{"},
		{name: "unknown field", data: strings.TrimSuffix(string(validJSON), "}") + `,"unexpected":true}`},
		{name: "multiple values", data: string(validJSON) + ` {}`},
		{name: "invalid envelope", data: strings.Replace(string(validJSON), "private_relay", "invalid", 1)},
		{name: "legacy private track", data: strings.Replace(string(validJSON), "private_relay", "g2g_anon", 1)},
		{name: "null body", data: strings.Replace(string(validJSON), `"Y2lwaGVydGV4dA=="`, "null", 1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Unmarshal([]byte(tt.data)); err == nil {
				t.Fatal("Unmarshal() error = nil, want error")
			}
		})
	}
}
