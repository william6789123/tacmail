package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	_ "modernc.org/sqlite"
)

const BusyTimeoutMilliseconds = 5000

var (
	ErrInvalidDSN = errors.New("storage: database DSN is required")
	ErrClosed     = errors.New("storage: database is not open")
)

type Store struct {
	db *sql.DB
}

func Open(ctx context.Context, dataSourceName string) (*Store, error) {
	if strings.TrimSpace(dataSourceName) == "" {
		return nil, ErrInvalidDSN
	}
	db, err := sql.Open("sqlite", dataSourceName)
	if err != nil {
		return nil, fmt.Errorf("open SQLite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	store := &Store{db: db}
	if err := store.initialize(ctx, dataSourceName); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) initialize(ctx context.Context, dataSourceName string) error {
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("connect to SQLite database: %w", err)
	}
	var journalMode string
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&journalMode); err != nil {
		return fmt.Errorf("enable SQLite WAL mode: %w", err)
	}
	isMemory := dataSourceName == ":memory:" ||
		strings.Contains(strings.ToLower(dataSourceName), "mode=memory")
	if !strings.EqualFold(journalMode, "wal") && !(isMemory && strings.EqualFold(journalMode, "memory")) {
		return fmt.Errorf("enable SQLite WAL mode: unexpected journal mode %q", journalMode)
	}
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout=%d", BusyTimeoutMilliseconds)); err != nil {
		return fmt.Errorf("set SQLite busy timeout: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		return fmt.Errorf("enable SQLite foreign keys: %w", err)
	}
	if err := s.migrate(ctx); err != nil {
		return err
	}
	return nil
}

func (s *Store) migrate(ctx context.Context) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS messages (
			msg_id TEXT PRIMARY KEY,
			thread_id TEXT NOT NULL,
			track TEXT NOT NULL CHECK (track IN ('g2g_anon', 'public_broadcast')),
			cipher_suite_id TEXT NOT NULL,
			seq INTEGER NOT NULL CHECK (seq >= 0),
			created_at TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			supersedes TEXT,
			superseded_by TEXT,
			sender_id TEXT NOT NULL,
			body BLOB NOT NULL,
			UNIQUE (thread_id, track, seq)
		)`,
		`CREATE INDEX IF NOT EXISTS messages_thread_idx ON messages (thread_id, track, seq)`,
		`CREATE TABLE IF NOT EXISTS outbox_queue (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			msg_id TEXT NOT NULL UNIQUE,
			track TEXT NOT NULL CHECK (track IN ('g2g_anon', 'public_broadcast')),
			payload BLOB NOT NULL,
			retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
			next_retry_at TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('queued', 'retrying', 'sent', 'failed')),
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS outbox_due_idx ON outbox_queue (status, next_retry_at)`,
		`CREATE TABLE IF NOT EXISTS quarantine (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			raw_data BLOB NOT NULL,
			error_reason TEXT NOT NULL,
			received_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS seen_msg_ids (
			msg_id TEXT PRIMARY KEY,
			seen_at TEXT NOT NULL
		)`,
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin SQLite schema migration: %w", err)
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("create SQLite schema: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit SQLite schema migration: %w", err)
	}
	return nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) database() (*sql.DB, error) {
	if s == nil || s.db == nil {
		return nil, ErrClosed
	}
	return s.db, nil
}
