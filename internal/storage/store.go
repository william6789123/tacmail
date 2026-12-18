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

const messagesTableDefinition = `(
	msg_id TEXT PRIMARY KEY,
	thread_id TEXT NOT NULL,
	track TEXT NOT NULL CHECK (track IN ('private_relay', 'public_broadcast')),
	cipher_suite_id TEXT NOT NULL,
	seq INTEGER NOT NULL CHECK (seq >= 0),
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	supersedes TEXT,
	superseded_by TEXT,
	sender_id TEXT NOT NULL,
	body BLOB NOT NULL,
	UNIQUE (thread_id, track, seq)
)`

const outboxTableDefinition = `(
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	msg_id TEXT NOT NULL UNIQUE,
	track TEXT NOT NULL CHECK (track IN ('private_relay', 'public_broadcast')),
	payload BLOB NOT NULL,
	retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
	next_retry_at TEXT NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('queued', 'retrying', 'sent', 'failed')),
	created_at TEXT NOT NULL
)`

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
		"CREATE TABLE IF NOT EXISTS messages " + messagesTableDefinition,
		`CREATE INDEX IF NOT EXISTS messages_thread_idx ON messages (thread_id, track, seq)`,
		"CREATE TABLE IF NOT EXISTS outbox_queue " + outboxTableDefinition,
		`CREATE INDEX IF NOT EXISTS outbox_due_idx ON outbox_queue (status, next_retry_at)`,
		`CREATE TABLE IF NOT EXISTS dead_drop_box (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			packet BLOB NOT NULL CHECK (length(packet) = 8192),
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS dead_drop_expiry_idx ON dead_drop_box (expires_at)`,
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
	if err := migrateLegacyTrack(ctx, tx, "messages", messagesTableDefinition,
		"msg_id, thread_id, track, cipher_suite_id, seq, created_at, expires_at, supersedes, superseded_by, sender_id, body",
		"msg_id, thread_id, CASE track WHEN 'g2g_anon' THEN 'private_relay' ELSE track END, cipher_suite_id, seq, created_at, expires_at, supersedes, superseded_by, sender_id, body",
		"CREATE INDEX IF NOT EXISTS messages_thread_idx ON messages (thread_id, track, seq)"); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("migrate message tracks: %w", err)
	}
	if err := migrateLegacyTrack(ctx, tx, "outbox_queue", outboxTableDefinition,
		"id, msg_id, track, payload, retry_count, next_retry_at, status, created_at",
		"id, msg_id, CASE track WHEN 'g2g_anon' THEN 'private_relay' ELSE track END, payload, retry_count, next_retry_at, status, created_at",
		"CREATE INDEX IF NOT EXISTS outbox_due_idx ON outbox_queue (status, next_retry_at)"); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("migrate outbox tracks: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit SQLite schema migration: %w", err)
	}
	return nil
}

func migrateLegacyTrack(
	ctx context.Context,
	tx *sql.Tx,
	tableName string,
	tableDefinition string,
	columns string,
	selectColumns string,
	indexStatement string,
) error {
	var schema string
	if err := tx.QueryRowContext(ctx,
		"SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
		tableName,
	).Scan(&schema); err != nil {
		return fmt.Errorf("read %s schema: %w", tableName, err)
	}
	if !strings.Contains(strings.ToLower(schema), "'g2g_anon'") {
		return nil
	}

	legacyName := tableName + "_legacy_track"
	statements := []string{
		"ALTER TABLE " + tableName + " RENAME TO " + legacyName,
		"CREATE TABLE " + tableName + " " + tableDefinition,
		"INSERT INTO " + tableName + " (" + columns + ") SELECT " + selectColumns + " FROM " + legacyName,
		"DROP TABLE " + legacyName,
		indexStatement,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("migrate %s schema: %w", tableName, err)
		}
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
