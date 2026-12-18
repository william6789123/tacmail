package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/william6789123/tacmail/internal/relay"
)

var ErrInvalidDeadDropEntry = errors.New("storage: invalid dead drop entry")

type DeadDropEntry struct {
	ID        int64
	Packet    []byte
	ExpiresAt time.Time
	CreatedAt time.Time
}

func (s *Store) StoreDeadDrop(ctx context.Context, packet []byte, expiresAt time.Time) (int64, error) {
	now := time.Now().UTC()
	if len(packet) != relay.PacketSize || !expiresAt.After(now) {
		return 0, ErrInvalidDeadDropEntry
	}
	db, err := s.database()
	if err != nil {
		return 0, err
	}
	packetCopy := append([]byte(nil), packet...)
	result, err := db.ExecContext(ctx,
		"INSERT INTO dead_drop_box (packet, expires_at, created_at) VALUES (?, ?, ?)",
		packetCopy,
		expiresAt.UTC().Format(time.RFC3339Nano),
		now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return 0, fmt.Errorf("store dead drop packet: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read dead drop packet ID: %w", err)
	}
	return id, nil
}

func (s *Store) ListDeadDrop(ctx context.Context, limit int) ([]DeadDropEntry, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("dead drop limit must be positive")
	}
	db, err := s.database()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	rows, err := db.QueryContext(ctx,
		`SELECT id, packet, expires_at, created_at
		 FROM dead_drop_box WHERE expires_at > ? ORDER BY id LIMIT ?`,
		now,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list dead drop packets: %w", err)
	}
	defer rows.Close()
	entries := make([]DeadDropEntry, 0)
	for rows.Next() {
		var entry DeadDropEntry
		var expiresAt, createdAt string
		if err := rows.Scan(&entry.ID, &entry.Packet, &expiresAt, &createdAt); err != nil {
			return nil, fmt.Errorf("read dead drop packet: %w", err)
		}
		entry.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiresAt)
		if err != nil {
			return nil, fmt.Errorf("parse dead drop expiry: %w", err)
		}
		entry.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
		if err != nil {
			return nil, fmt.Errorf("parse dead drop creation time: %w", err)
		}
		if len(entry.Packet) != relay.PacketSize || entry.ExpiresAt.IsZero() || entry.CreatedAt.IsZero() {
			return nil, ErrInvalidDeadDropEntry
		}
		entry.Packet = append([]byte(nil), entry.Packet...)
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read dead drop packets: %w", err)
	}
	return entries, nil
}

func (s *Store) CleanupExpiredDeadDrop(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		return 0, ErrInvalidDeadDropEntry
	}
	db, err := s.database()
	if err != nil {
		return 0, err
	}
	result, err := db.ExecContext(ctx,
		"DELETE FROM dead_drop_box WHERE expires_at <= ?",
		now.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return 0, fmt.Errorf("clean expired dead drop packets: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count removed dead drop packets: %w", err)
	}
	return deleted, nil
}

func (s *Store) RunDeadDropCleanup(ctx context.Context, interval time.Duration) error {
	if ctx == nil || interval <= 0 {
		return ErrInvalidDeadDropEntry
	}
	if _, err := s.CleanupExpiredDeadDrop(ctx, time.Now()); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			if ctx.Err() != nil {
				return nil
			}
			if _, err := s.CleanupExpiredDeadDrop(ctx, now); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
		}
	}
}

func (s *Store) DeleteDeadDrop(ctx context.Context, id int64) error {
	if id <= 0 {
		return ErrInvalidDeadDropEntry
	}
	db, err := s.database()
	if err != nil {
		return err
	}
	result, err := db.ExecContext(ctx, "DELETE FROM dead_drop_box WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete dead drop packet: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check dead drop deletion: %w", err)
	}
	if deleted == 0 {
		return ErrNotFound
	}
	return nil
}
