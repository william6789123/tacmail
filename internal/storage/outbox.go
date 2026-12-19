package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/william6789123/tacmail/internal/framing"
)

type OutboxStatus string

const (
	OutboxQueued   OutboxStatus = "queued"
	OutboxRetrying OutboxStatus = "retrying"
	OutboxSent     OutboxStatus = "sent"
	OutboxFailed   OutboxStatus = "failed"
)

type OutboxItem struct {
	ID              int64
	MsgID           framing.UUID
	Track           framing.Track
	DeliveryChannel string
	Payload         []byte
	RetryCount      int
	NextRetryAt     time.Time
	Status          OutboxStatus
	CreatedAt       time.Time
}

type MailOutboxCounts struct {
	Queued   int
	Retrying int
	Sent     int
	Failed   int
}

var ErrInvalidOutboxItem = errors.New("storage: invalid outbox item")

func (s *Store) Enqueue(
	ctx context.Context,
	msgID framing.UUID,
	track framing.Track,
	payload []byte,
	nextRetryAt time.Time,
) (int64, error) {
	return s.enqueue(ctx, msgID, track, "relay", payload, nextRetryAt)
}

func (s *Store) EnqueueMail(
	ctx context.Context,
	msgID framing.UUID,
	track framing.Track,
	message []byte,
	nextRetryAt time.Time,
) (int64, error) {
	return s.enqueue(ctx, msgID, track, "mail", message, nextRetryAt)
}

func (s *Store) enqueue(
	ctx context.Context,
	msgID framing.UUID,
	track framing.Track,
	deliveryChannel string,
	payload []byte,
	nextRetryAt time.Time,
) (int64, error) {
	if !validTrack(track) || msgID == "" || payload == nil || nextRetryAt.IsZero() {
		return 0, ErrInvalidOutboxItem
	}
	if deliveryChannel != "relay" && deliveryChannel != "mail" {
		return 0, ErrInvalidOutboxItem
	}
	db, err := s.database()
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(ctx,
		`INSERT INTO outbox_queue
			(msg_id, track, delivery_channel, payload, retry_count, next_retry_at, status, created_at)
		 VALUES (?, ?, ?, ?, 0, ?, ?, ?)`,
		string(msgID),
		string(track),
		deliveryChannel,
		payload,
		nextRetryAt.UTC().Format(time.RFC3339Nano),
		string(OutboxQueued),
		now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return 0, fmt.Errorf("enqueue message: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read enqueued message ID: %w", err)
	}
	return id, nil
}

func (s *Store) GetOutboxItem(ctx context.Context, id int64) (OutboxItem, error) {
	db, err := s.database()
	if err != nil {
		return OutboxItem{}, err
	}
	item, err := scanOutboxItem(db.QueryRowContext(ctx,
		`SELECT id, msg_id, track, delivery_channel, payload, retry_count, next_retry_at, status, created_at
		 FROM outbox_queue WHERE id = ?`,
		id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return OutboxItem{}, ErrNotFound
	}
	return item, err
}

func (s *Store) GetOutboxDeliveryState(
	ctx context.Context,
	msgID framing.UUID,
) (OutboxStatus, string, error) {
	if msgID == "" {
		return "", "", ErrInvalidOutboxItem
	}
	db, err := s.database()
	if err != nil {
		return "", "", err
	}
	var status OutboxStatus
	var deliveryChannel string
	err = db.QueryRowContext(ctx,
		"SELECT status, delivery_channel FROM outbox_queue WHERE msg_id = ?",
		string(msgID),
	).Scan(&status, &deliveryChannel)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("read outbox delivery state: %w", err)
	}
	if !validOutboxStatus(status) || (deliveryChannel != "relay" && deliveryChannel != "mail") {
		return "", "", errors.New("stored outbox delivery state is invalid")
	}
	return status, deliveryChannel, nil
}

func (s *Store) ListOutbox(ctx context.Context, limit int) ([]OutboxItem, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("outbox limit must be positive")
	}
	db, err := s.database()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id, msg_id, track, delivery_channel, payload, retry_count, next_retry_at, status, created_at
		 FROM outbox_queue ORDER BY id LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list outbox: %w", err)
	}
	defer rows.Close()
	items := make([]OutboxItem, 0)
	for rows.Next() {
		item, err := scanOutboxItem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read outbox: %w", err)
	}
	return items, nil
}

func (s *Store) ListPendingOutbox(ctx context.Context, limit int) ([]OutboxItem, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("outbox limit must be positive")
	}
	db, err := s.database()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id, msg_id, track, delivery_channel, payload, retry_count, next_retry_at, status, created_at
		 FROM outbox_queue
		 WHERE status IN (?, ?)
		 ORDER BY next_retry_at, id
		 LIMIT ?`,
		string(OutboxQueued),
		string(OutboxRetrying),
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list pending outbox items: %w", err)
	}
	defer rows.Close()
	items := make([]OutboxItem, 0)
	for rows.Next() {
		item, err := scanOutboxItem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read pending outbox items: %w", err)
	}
	return items, nil
}

func (s *Store) ListPendingRelayOutbox(ctx context.Context, limit int) ([]OutboxItem, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("relay outbox limit must be positive")
	}
	db, err := s.database()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id, msg_id, track, delivery_channel, payload, retry_count, next_retry_at, status, created_at
		 FROM outbox_queue
		 WHERE delivery_channel = ? AND status IN (?, ?)
		 ORDER BY next_retry_at, id
		 LIMIT ?`,
		"relay",
		string(OutboxQueued),
		string(OutboxRetrying),
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list pending relay outbox items: %w", err)
	}
	defer rows.Close()
	items := make([]OutboxItem, 0)
	for rows.Next() {
		item, err := scanOutboxItem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read pending relay outbox items: %w", err)
	}
	return items, nil
}

func (s *Store) ListPendingMailOutbox(ctx context.Context, limit int) ([]OutboxItem, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("mail outbox limit must be positive")
	}
	db, err := s.database()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id, msg_id, track, delivery_channel, payload, retry_count, next_retry_at, status, created_at
		 FROM outbox_queue
		 WHERE delivery_channel = ? AND status IN (?, ?)
		 ORDER BY next_retry_at, id
		 LIMIT ?`,
		"mail",
		string(OutboxQueued),
		string(OutboxRetrying),
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list pending mail outbox items: %w", err)
	}
	defer rows.Close()
	items := make([]OutboxItem, 0)
	for rows.Next() {
		item, err := scanOutboxItem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read pending mail outbox items: %w", err)
	}
	return items, nil
}

func (s *Store) CountOutbox(ctx context.Context) (int, error) {
	db, err := s.database()
	if err != nil {
		return 0, err
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbox_queue").Scan(&count); err != nil {
		return 0, fmt.Errorf("count queued messages: %w", err)
	}
	return count, nil
}

func (s *Store) CountMailOutbox(ctx context.Context) (MailOutboxCounts, error) {
	db, err := s.database()
	if err != nil {
		return MailOutboxCounts{}, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT status, COUNT(*) FROM outbox_queue
		 WHERE delivery_channel = 'mail' GROUP BY status`,
	)
	if err != nil {
		return MailOutboxCounts{}, fmt.Errorf("count mail outbox items: %w", err)
	}
	defer rows.Close()
	var counts MailOutboxCounts
	for rows.Next() {
		var status OutboxStatus
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return MailOutboxCounts{}, fmt.Errorf("read mail outbox counts: %w", err)
		}
		switch status {
		case OutboxQueued:
			counts.Queued = count
		case OutboxRetrying:
			counts.Retrying = count
		case OutboxSent:
			counts.Sent = count
		case OutboxFailed:
			counts.Failed = count
		default:
			return MailOutboxCounts{}, errors.New("stored mail outbox status is invalid")
		}
	}
	if err := rows.Err(); err != nil {
		return MailOutboxCounts{}, fmt.Errorf("read mail outbox counts: %w", err)
	}
	return counts, nil
}

func (s *Store) UpdateOutbox(
	ctx context.Context,
	id int64,
	retryCount int,
	nextRetryAt time.Time,
	status OutboxStatus,
) error {
	if id <= 0 || retryCount < 0 || nextRetryAt.IsZero() || !validOutboxStatus(status) {
		return ErrInvalidOutboxItem
	}
	db, err := s.database()
	if err != nil {
		return err
	}
	result, err := db.ExecContext(ctx,
		`UPDATE outbox_queue
		 SET retry_count = ?, next_retry_at = ?, status = ?
		 WHERE id = ?`,
		retryCount,
		nextRetryAt.UTC().Format(time.RFC3339Nano),
		string(status),
		id,
	)
	if err != nil {
		return fmt.Errorf("update outbox item: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check outbox update: %w", err)
	}
	if updated == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteOutbox(ctx context.Context, id int64) error {
	db, err := s.database()
	if err != nil {
		return err
	}
	result, err := db.ExecContext(ctx, "DELETE FROM outbox_queue WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete outbox item: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check outbox deletion: %w", err)
	}
	if deleted == 0 {
		return ErrNotFound
	}
	return nil
}

func scanOutboxItem(row rowScanner) (OutboxItem, error) {
	var (
		item                                               OutboxItem
		msgID, track, deliveryChannel, nextRetryAt, status string
		createdAt                                          string
	)
	if err := row.Scan(
		&item.ID,
		&msgID,
		&track,
		&deliveryChannel,
		&item.Payload,
		&item.RetryCount,
		&nextRetryAt,
		&status,
		&createdAt,
	); err != nil {
		return OutboxItem{}, err
	}
	item.MsgID = framing.UUID(msgID)
	item.Track = framing.Track(track)
	item.DeliveryChannel = deliveryChannel
	item.Status = OutboxStatus(status)
	var err error
	item.NextRetryAt, err = time.Parse(time.RFC3339Nano, nextRetryAt)
	if err != nil {
		return OutboxItem{}, fmt.Errorf("parse outbox retry time: %w", err)
	}
	item.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return OutboxItem{}, fmt.Errorf("parse outbox creation time: %w", err)
	}
	if item.NextRetryAt.IsZero() || item.CreatedAt.IsZero() || !validTrack(item.Track) ||
		(item.DeliveryChannel != "relay" && item.DeliveryChannel != "mail") ||
		item.RetryCount < 0 || !validOutboxStatus(item.Status) {
		return OutboxItem{}, fmt.Errorf("stored outbox item is invalid")
	}
	item.Payload = append([]byte(nil), item.Payload...)
	return item, nil
}

func validTrack(track framing.Track) bool {
	return track == framing.TrackPrivateRelay || track == framing.TrackPublicBroadcast
}

func validOutboxStatus(status OutboxStatus) bool {
	switch status {
	case OutboxQueued, OutboxRetrying, OutboxSent, OutboxFailed:
		return true
	default:
		return false
	}
}
