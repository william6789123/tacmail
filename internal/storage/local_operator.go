package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrLocalOperatorExists   = errors.New("storage: local operator already exists")
	ErrLocalOperatorNotFound = errors.New("storage: local operator not found")
	ErrInvalidLocalOperator  = errors.New("storage: invalid local operator record")
)

type LocalOperator struct {
	Username         string
	PasswordSalt     []byte
	PasswordVerifier []byte
	ConfigSalt       []byte
}

func (s *Store) CreateLocalOperator(
	ctx context.Context,
	username string,
	passwordSalt, passwordVerifier, configSalt []byte,
) error {
	if strings.TrimSpace(username) != username || len(username) < 3 || len(username) > 32 ||
		len(passwordSalt) != 16 || len(passwordVerifier) != 32 || len(configSalt) != 16 {
		return ErrInvalidLocalOperator
	}
	db, err := s.database()
	if err != nil {
		return err
	}
	result, err := db.ExecContext(ctx,
		`INSERT INTO local_operator
			(id, username, password_salt, password_verifier, config_salt, created_at)
		 VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`,
		username,
		passwordSalt,
		passwordVerifier,
		configSalt,
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("create local operator: %w", err)
	}
	created, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check local operator creation: %w", err)
	}
	if created != 1 {
		return ErrLocalOperatorExists
	}
	return nil
}

func (s *Store) GetLocalOperator(ctx context.Context) (LocalOperator, error) {
	db, err := s.database()
	if err != nil {
		return LocalOperator{}, err
	}
	var operator LocalOperator
	err = db.QueryRowContext(ctx,
		`SELECT username, password_salt, password_verifier, config_salt
		 FROM local_operator WHERE id = 1`,
	).Scan(
		&operator.Username,
		&operator.PasswordSalt,
		&operator.PasswordVerifier,
		&operator.ConfigSalt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return LocalOperator{}, ErrLocalOperatorNotFound
	}
	if err != nil {
		return LocalOperator{}, fmt.Errorf("read local operator: %w", err)
	}
	operator.PasswordSalt = append([]byte(nil), operator.PasswordSalt...)
	operator.PasswordVerifier = append([]byte(nil), operator.PasswordVerifier...)
	operator.ConfigSalt = append([]byte(nil), operator.ConfigSalt...)
	if len(operator.PasswordSalt) != 16 || len(operator.PasswordVerifier) != 32 ||
		len(operator.ConfigSalt) != 16 {
		return LocalOperator{}, ErrInvalidLocalOperator
	}
	return operator, nil
}

func (s *Store) GetLocalSetting(ctx context.Context, key string) ([]byte, bool, error) {
	if key == "" || strings.ContainsAny(key, "\r\n") {
		return nil, false, errors.New("storage: invalid local setting key")
	}
	db, err := s.database()
	if err != nil {
		return nil, false, err
	}
	var value []byte
	err = db.QueryRowContext(ctx,
		"SELECT value FROM local_settings WHERE setting_key = ?",
		key,
	).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read local setting: %w", err)
	}
	return append([]byte(nil), value...), true, nil
}

func (s *Store) SetLocalSetting(ctx context.Context, key string, value []byte) error {
	if key == "" || strings.ContainsAny(key, "\r\n") || len(value) == 0 || len(value) > 1<<20 {
		return errors.New("storage: invalid local setting")
	}
	db, err := s.database()
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO local_settings (setting_key, value, updated_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(setting_key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key,
		value,
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("write local setting: %w", err)
	}
	return nil
}
