package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrInvalidMailQuota = errors.New("storage: invalid mail quota reservation")

func (s *Store) ReserveMailQuota(
	ctx context.Context,
	accountID string,
	utcDate string,
	limit int,
) (bool, error) {
	if !validMailQuotaKey(accountID, utcDate) || limit <= 0 {
		return false, ErrInvalidMailQuota
	}
	db, err := s.database()
	if err != nil {
		return false, err
	}
	result, err := db.ExecContext(ctx,
		`INSERT INTO mail_account_daily_quota (account_id, utc_date, sent_count, updated_at)
		 VALUES (?, ?, 1, ?)
		 ON CONFLICT(account_id, utc_date) DO UPDATE SET
			sent_count = mail_account_daily_quota.sent_count + 1,
			updated_at = excluded.updated_at
		 WHERE mail_account_daily_quota.sent_count < ?`,
		accountID,
		utcDate,
		time.Now().UTC().Format(time.RFC3339Nano),
		limit,
	)
	if err != nil {
		return false, fmt.Errorf("reserve daily mail quota: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check daily mail quota reservation: %w", err)
	}
	return affected == 1, nil
}

func (s *Store) ReleaseMailQuota(ctx context.Context, accountID, utcDate string) error {
	if !validMailQuotaKey(accountID, utcDate) {
		return ErrInvalidMailQuota
	}
	db, err := s.database()
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin mail quota release: %w", err)
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx,
		`UPDATE mail_account_daily_quota
		 SET sent_count = sent_count - 1, updated_at = ?
		 WHERE account_id = ? AND utc_date = ? AND sent_count > 0`,
		time.Now().UTC().Format(time.RFC3339Nano),
		accountID,
		utcDate,
	)
	if err != nil {
		return fmt.Errorf("release daily mail quota: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check daily mail quota release: %w", err)
	}
	if affected != 1 {
		return ErrInvalidMailQuota
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM mail_account_daily_quota
		 WHERE account_id = ? AND utc_date = ? AND sent_count = 0`,
		accountID,
		utcDate,
	); err != nil {
		return fmt.Errorf("clean released daily mail quota: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit mail quota release: %w", err)
	}
	return nil
}

func (s *Store) ExhaustMailQuota(
	ctx context.Context,
	accountID string,
	utcDate string,
	limit int,
) error {
	if !validMailQuotaKey(accountID, utcDate) || limit <= 0 {
		return ErrInvalidMailQuota
	}
	db, err := s.database()
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO mail_account_daily_quota (account_id, utc_date, sent_count, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(account_id, utc_date) DO UPDATE SET
			sent_count = MAX(mail_account_daily_quota.sent_count, excluded.sent_count),
			updated_at = excluded.updated_at`,
		accountID,
		utcDate,
		limit,
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("exhaust daily mail quota: %w", err)
	}
	return nil
}

func validMailQuotaKey(accountID, utcDate string) bool {
	if accountID == "" || strings.TrimSpace(accountID) != accountID ||
		strings.ContainsAny(accountID, "\r\n") || len(utcDate) != len("2006-01-02") {
		return false
	}
	parsed, err := time.Parse("2006-01-02", utcDate)
	return err == nil && parsed.Format("2006-01-02") == utcDate
}
