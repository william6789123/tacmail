package mailclient

import (
	"context"
	"errors"

	"github.com/william6789123/tacmail/internal/transport"
)

type SMTPClient struct{}

func (SMTPClient) Send(
	ctx context.Context,
	account Account,
	from string,
	recipients []string,
	message []byte,
) error {
	err := transport.SendSMTPMessage(ctx, transport.SMTPSubmissionConfig{
		RelayAddress: account.SMTPHostPort,
		TLSMode:      account.SMTPMode,
		TLSConfig:    account.SMTPTLSConfig,
		ClientName:   "localhost",
		Username:     account.Username,
		Password:     account.Password,
		DialTimeout:  account.DialTimeout,
		WriteTimeout: account.DialTimeout,
	}, from, recipients, message)
	if errors.Is(err, transport.ErrSMTPAuthentication) {
		return ErrAuthentication
	}
	return err
}
