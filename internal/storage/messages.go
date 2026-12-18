package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/william6789123/tacmail/internal/framing"
)

var (
	ErrDuplicateMessage    = errors.New("storage: message ID has already been processed")
	ErrStalePolicy         = errors.New("storage: policy update is older than the current policy")
	ErrInvalidSupersedes   = errors.New("storage: supersedes reference is not the active message")
	ErrSequenceConflict    = errors.New("storage: sequence number already exists in thread")
	ErrSequenceOutOfRange  = errors.New("storage: sequence number exceeds SQLite integer range")
	ErrInvalidTrack        = errors.New("storage: unsupported message track")
	ErrInvalidPrivateRelay = errors.New("storage: invalid private relay message")
	ErrNotFound            = errors.New("storage: record not found")
)

type Message struct {
	Envelope     framing.Envelope
	SupersededBy *framing.UUID
}

func (s *Store) CommitBroadcast(ctx context.Context, envelope framing.Envelope) error {
	if err := envelope.Validate(); err != nil {
		return fmt.Errorf("validate broadcast envelope: %w", err)
	}
	if envelope.Track != framing.TrackPublicBroadcast {
		return ErrInvalidTrack
	}
	if envelope.Seq > math.MaxInt64 {
		return ErrSequenceOutOfRange
	}
	db, err := s.database()
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin broadcast transaction: %w", err)
	}
	defer tx.Rollback()

	seenAt := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := tx.ExecContext(ctx,
		"INSERT INTO seen_msg_ids (msg_id, seen_at) VALUES (?, ?) ON CONFLICT(msg_id) DO NOTHING",
		string(envelope.MsgID), seenAt,
	)
	if err != nil {
		return fmt.Errorf("record processed message ID: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check processed message ID: %w", err)
	}
	if inserted == 0 {
		return ErrDuplicateMessage
	}

	if envelope.Supersedes != nil {
		var latestSeq sql.NullInt64
		err := tx.QueryRowContext(ctx,
			"SELECT MAX(seq) FROM messages WHERE thread_id = ? AND track = ?",
			envelope.ThreadID, string(framing.TrackPublicBroadcast),
		).Scan(&latestSeq)
		if err != nil {
			return fmt.Errorf("read latest policy sequence: %w", err)
		}
		if latestSeq.Valid && latestSeq.Int64 >= int64(envelope.Seq) {
			return ErrStalePolicy
		}

		var targetSeq int64
		var supersededBy sql.NullString
		err = tx.QueryRowContext(ctx,
			`SELECT seq, superseded_by FROM messages
			 WHERE msg_id = ? AND thread_id = ? AND track = ?`,
			string(*envelope.Supersedes), envelope.ThreadID, string(framing.TrackPublicBroadcast),
		).Scan(&targetSeq, &supersededBy)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInvalidSupersedes
		}
		if err != nil {
			return fmt.Errorf("read superseded policy: %w", err)
		}
		if supersededBy.Valid || targetSeq >= int64(envelope.Seq) {
			return ErrInvalidSupersedes
		}
	}
	var sequenceExists int
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(
			SELECT 1 FROM messages WHERE thread_id = ? AND track = ? AND seq = ?
		)`,
		envelope.ThreadID,
		string(framing.TrackPublicBroadcast),
		int64(envelope.Seq),
	).Scan(&sequenceExists); err != nil {
		return fmt.Errorf("check broadcast sequence: %w", err)
	}
	if sequenceExists == 1 {
		return ErrSequenceConflict
	}

	_, err = tx.ExecContext(ctx,
		`INSERT INTO messages
			(msg_id, thread_id, track, cipher_suite_id, seq, created_at, expires_at,
			 supersedes, sender_id, body)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(envelope.MsgID),
		envelope.ThreadID,
		string(envelope.Track),
		string(envelope.CipherSuiteID),
		int64(envelope.Seq),
		envelope.CreatedAt.UTC().Format(time.RFC3339Nano),
		envelope.ExpiresAt.UTC().Format(time.RFC3339Nano),
		nullableUUID(envelope.Supersedes),
		envelope.SenderID,
		envelope.Body,
	)
	if err != nil {
		return fmt.Errorf("store verified broadcast: %w", err)
	}
	if envelope.Supersedes != nil {
		result, err := tx.ExecContext(ctx,
			`UPDATE messages SET superseded_by = ?
			 WHERE msg_id = ? AND thread_id = ? AND track = ? AND superseded_by IS NULL`,
			string(envelope.MsgID),
			string(*envelope.Supersedes),
			envelope.ThreadID,
			string(framing.TrackPublicBroadcast),
		)
		if err != nil {
			return fmt.Errorf("mark superseded policy: %w", err)
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check superseded policy update: %w", err)
		}
		if updated != 1 {
			return ErrInvalidSupersedes
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit verified broadcast: %w", err)
	}
	return nil
}

func (s *Store) CommitPrivateRelay(ctx context.Context, envelope framing.Envelope) error {
	if err := envelope.Validate(); err != nil {
		return fmt.Errorf("validate private relay envelope: %w", err)
	}
	if envelope.Track != framing.TrackPrivateRelay || envelope.Supersedes != nil {
		return ErrInvalidPrivateRelay
	}
	if envelope.Seq > math.MaxInt64 {
		return ErrSequenceOutOfRange
	}
	db, err := s.database()
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin private relay transaction: %w", err)
	}
	defer tx.Rollback()

	seenAt := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := tx.ExecContext(ctx,
		"INSERT INTO seen_msg_ids (msg_id, seen_at) VALUES (?, ?) ON CONFLICT(msg_id) DO NOTHING",
		string(envelope.MsgID), seenAt,
	)
	if err != nil {
		return fmt.Errorf("record processed private message ID: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check processed private message ID: %w", err)
	}
	if inserted == 0 {
		return ErrDuplicateMessage
	}

	var sequenceExists int
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(
			SELECT 1 FROM messages WHERE thread_id = ? AND track = ? AND seq = ?
		)`,
		envelope.ThreadID,
		string(framing.TrackPrivateRelay),
		int64(envelope.Seq),
	).Scan(&sequenceExists); err != nil {
		return fmt.Errorf("check private relay sequence: %w", err)
	}
	if sequenceExists == 1 {
		return ErrSequenceConflict
	}

	_, err = tx.ExecContext(ctx,
		`INSERT INTO messages
			(msg_id, thread_id, track, cipher_suite_id, seq, created_at, expires_at,
			 supersedes, sender_id, body)
		 VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
		string(envelope.MsgID),
		envelope.ThreadID,
		string(envelope.Track),
		string(envelope.CipherSuiteID),
		int64(envelope.Seq),
		envelope.CreatedAt.UTC().Format(time.RFC3339Nano),
		envelope.ExpiresAt.UTC().Format(time.RFC3339Nano),
		envelope.SenderID,
		envelope.Body,
	)
	if err != nil {
		return fmt.Errorf("store verified private relay message: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit verified private relay message: %w", err)
	}
	return nil
}

func (s *Store) GetMessage(ctx context.Context, msgID framing.UUID) (Message, error) {
	db, err := s.database()
	if err != nil {
		return Message{}, err
	}
	row := db.QueryRowContext(ctx,
		`SELECT msg_id, thread_id, track, cipher_suite_id, seq, created_at, expires_at,
		        supersedes, superseded_by, sender_id, body
		 FROM messages WHERE msg_id = ?`,
		string(msgID),
	)
	message, err := scanMessage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Message{}, ErrNotFound
	}
	return message, err
}

func (s *Store) ListMessages(ctx context.Context, limit int) ([]Message, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("message limit must be positive")
	}
	db, err := s.database()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT msg_id, thread_id, track, cipher_suite_id, seq, created_at, expires_at,
		        supersedes, superseded_by, sender_id, body
		 FROM messages ORDER BY created_at, msg_id LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list messages: %w", err)
	}
	defer rows.Close()
	messages := make([]Message, 0)
	for rows.Next() {
		message, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		messages = append(messages, message)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read messages: %w", err)
	}
	return messages, nil
}

func (s *Store) ListBroadcasts(ctx context.Context, limit int) ([]Message, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("broadcast limit must be positive")
	}
	db, err := s.database()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT msg_id, thread_id, track, cipher_suite_id, seq, created_at, expires_at,
		        supersedes, superseded_by, sender_id, body
		 FROM messages WHERE track = ? ORDER BY created_at DESC, msg_id DESC LIMIT ?`,
		string(framing.TrackPublicBroadcast), limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list public broadcasts: %w", err)
	}
	defer rows.Close()
	messages := make([]Message, 0)
	for rows.Next() {
		message, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		messages = append(messages, message)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read public broadcasts: %w", err)
	}
	return messages, nil
}

func (s *Store) HasSeenMessage(ctx context.Context, msgID framing.UUID) (bool, error) {
	db, err := s.database()
	if err != nil {
		return false, err
	}
	var exists int
	if err := db.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM seen_msg_ids WHERE msg_id = ?)",
		string(msgID),
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("check processed message ID: %w", err)
	}
	return exists == 1, nil
}

func nullableUUID(value *framing.UUID) any {
	if value == nil {
		return nil
	}
	return string(*value)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanMessage(row rowScanner) (Message, error) {
	var (
		msgID, threadID, track, suite, createdAt, expiresAt, senderID string
		seq                                                           int64
		supersedes, supersededBy                                      sql.NullString
		body                                                          []byte
	)
	if err := row.Scan(
		&msgID, &threadID, &track, &suite, &seq, &createdAt, &expiresAt,
		&supersedes, &supersededBy, &senderID, &body,
	); err != nil {
		return Message{}, err
	}
	if seq < 0 {
		return Message{}, fmt.Errorf("stored message has negative sequence number")
	}
	created, err := time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return Message{}, fmt.Errorf("parse message creation time: %w", err)
	}
	expires, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return Message{}, fmt.Errorf("parse message expiry time: %w", err)
	}
	envelope := framing.Envelope{
		MsgID:         framing.UUID(msgID),
		ThreadID:      threadID,
		Track:         framing.Track(track),
		CipherSuiteID: framing.CipherSuiteID(suite),
		Seq:           uint64(seq),
		CreatedAt:     created,
		ExpiresAt:     expires,
		SenderID:      senderID,
		Body:          append([]byte(nil), body...),
	}
	if supersedes.Valid {
		value := framing.UUID(supersedes.String)
		envelope.Supersedes = &value
	}
	message := Message{Envelope: envelope}
	if supersededBy.Valid {
		value := framing.UUID(supersededBy.String)
		message.SupersededBy = &value
	}
	if err := message.Envelope.Validate(); err != nil {
		return Message{}, fmt.Errorf("stored message is invalid: %w", err)
	}
	return message, nil
}
