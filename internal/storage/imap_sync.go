package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrInvalidIMAPSyncState = errors.New("storage: invalid IMAP sync state")

func (s *Store) GetIMAPLastUID(ctx context.Context, accountID, mailbox string) (uint32, error) {
	if !validIMAPSyncKey(accountID, mailbox) {
		return 0, ErrInvalidIMAPSyncState
	}
	db, err := s.database()
	if err != nil {
		return 0, err
	}
	var uid int64
	err = db.QueryRowContext(ctx,
		`SELECT last_uid FROM imap_sync_state WHERE account_id = ? AND mailbox = ?`,
		accountID,
		mailbox,
	).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read IMAP sync UID: %w", err)
	}
	if uid < 0 || uid > int64(^uint32(0)) {
		return 0, ErrInvalidIMAPSyncState
	}
	return uint32(uid), nil
}

func (s *Store) SetIMAPLastUID(ctx context.Context, accountID, mailbox string, uid uint32) error {
	if !validIMAPSyncKey(accountID, mailbox) || uid == 0 {
		return ErrInvalidIMAPSyncState
	}
	db, err := s.database()
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO imap_sync_state (account_id, mailbox, last_uid, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(account_id, mailbox) DO UPDATE SET
			last_uid = MAX(imap_sync_state.last_uid, excluded.last_uid),
			updated_at = excluded.updated_at`,
		accountID,
		mailbox,
		int64(uid),
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("update IMAP sync UID: %w", err)
	}
	return nil
}

func validIMAPSyncKey(accountID, mailbox string) bool {
	return accountID != "" && mailbox != "" &&
		strings.TrimSpace(accountID) == accountID &&
		strings.TrimSpace(mailbox) == mailbox &&
		!strings.ContainsAny(accountID+mailbox, "\r\n")
}
