package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrInvalidQuarantineRecord = errors.New("storage: invalid quarantine record")

type QuarantineRecord struct {
	ID         int64
	RawData    []byte
	Reason     string
	ReceivedAt time.Time
}

func (s *Store) AddQuarantine(ctx context.Context, rawData []byte, reason string) (int64, error) {
	if strings.TrimSpace(reason) == "" {
		return 0, ErrInvalidQuarantineRecord
	}
	db, err := s.database()
	if err != nil {
		return 0, err
	}
	rawCopy := make([]byte, len(rawData))
	copy(rawCopy, rawData)
	result, err := db.ExecContext(ctx,
		"INSERT INTO quarantine (raw_data, error_reason, received_at) VALUES (?, ?, ?)",
		rawCopy,
		reason,
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return 0, fmt.Errorf("store quarantined input: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read quarantine record ID: %w", err)
	}
	return id, nil
}

func (s *Store) ListQuarantine(ctx context.Context, limit int) ([]QuarantineRecord, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("quarantine limit must be positive")
	}
	db, err := s.database()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id, raw_data, error_reason, received_at
		 FROM quarantine ORDER BY id LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list quarantine: %w", err)
	}
	defer rows.Close()
	records := make([]QuarantineRecord, 0)
	for rows.Next() {
		record, err := scanQuarantine(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read quarantine: %w", err)
	}
	return records, nil
}

func (s *Store) CountQuarantine(ctx context.Context) (int, error) {
	db, err := s.database()
	if err != nil {
		return 0, err
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM quarantine").Scan(&count); err != nil {
		return 0, fmt.Errorf("count quarantined inputs: %w", err)
	}
	return count, nil
}

func (s *Store) DeleteQuarantine(ctx context.Context, id int64) error {
	db, err := s.database()
	if err != nil {
		return err
	}
	result, err := db.ExecContext(ctx, "DELETE FROM quarantine WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete quarantine record: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check quarantine deletion: %w", err)
	}
	if deleted == 0 {
		return ErrNotFound
	}
	return nil
}

func scanQuarantine(row rowScanner) (QuarantineRecord, error) {
	var record QuarantineRecord
	var receivedAt string
	if err := row.Scan(&record.ID, &record.RawData, &record.Reason, &receivedAt); err != nil {
		return QuarantineRecord{}, err
	}
	parsed, err := time.Parse(time.RFC3339Nano, receivedAt)
	if err != nil {
		return QuarantineRecord{}, fmt.Errorf("parse quarantine receive time: %w", err)
	}
	record.ReceivedAt = parsed
	record.RawData = append([]byte(nil), record.RawData...)
	return record, nil
}
