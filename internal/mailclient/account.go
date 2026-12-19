package mailclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/transport"
)

var (
	ErrInvalidAccount        = errors.New("mailclient: invalid account configuration")
	ErrNoHealthyAccount      = errors.New("mailclient: no healthy mailbox account available")
	ErrPrivateTunnelDisabled = errors.New("mailclient: private tunnel mailbox delivery is disabled")
	ErrDailyQuota            = errors.New("mailclient: daily mailbox quota reached")
	ErrAuthentication        = errors.New("mailclient: mailbox authentication failed")
	ErrQuotaUnavailable      = errors.New("mailclient: daily quota state is unavailable")
)

type Account struct {
	ID              string
	EmailAddress    string
	SMTPHostPort    string
	SMTPMode        transport.TLSMode
	IMAPHostPort    string
	IMAPMailbox     string
	Username        string
	Password        string
	DialTimeout     time.Duration
	DailyQuotaLimit int
	SMTPTLSConfig   *tls.Config
	IMAPTLSConfig   *tls.Config
}

type TLSMode = transport.TLSMode

const (
	TLSImplicit = transport.TLSImplicit
	TLSStartTLS = transport.TLSStartTLS
)

func (Account) String() string {
	return "mailclient.Account{credentials:redacted}"
}

func (Account) GoString() string {
	return "mailclient.Account{credentials:redacted}"
}

type SMTPTransport interface {
	Send(context.Context, Account, string, []string, []byte) error
}

type SMTPTransportFunc func(context.Context, Account, string, []string, []byte) error

func (f SMTPTransportFunc) Send(
	ctx context.Context,
	account Account,
	from string,
	recipients []string,
	message []byte,
) error {
	return f(ctx, account, from, recipients, message)
}

type DailyQuotaStore interface {
	ReserveMailQuota(context.Context, string, string, int) (bool, error)
	ReleaseMailQuota(context.Context, string, string) error
	ExhaustMailQuota(context.Context, string, string, int) error
}

type ManagerOptions struct {
	CircuitOpenFor     time.Duration
	MaxMessageBytes    int64
	AllowPrivateTunnel bool
	Clock              func() time.Time
	DailyQuotaStore    DailyQuotaStore
}

type accountState struct {
	day       string
	used      int
	reserved  int
	openUntil time.Time
}

type MultiAccountManager struct {
	accounts           []Account
	states             []accountState
	smtp               SMTPTransport
	circuitOpenFor     time.Duration
	maxMessageBytes    int64
	allowPrivateTunnel bool
	clock              func() time.Time
	quotaStore         DailyQuotaStore
	mu                 sync.Mutex
}

func NewMultiAccountManager(
	accounts []Account,
	smtp SMTPTransport,
	options ManagerOptions,
) (*MultiAccountManager, error) {
	if len(accounts) == 0 {
		return nil, ErrInvalidAccount
	}
	if options.CircuitOpenFor <= 0 {
		options.CircuitOpenFor = time.Minute
	}
	if options.MaxMessageBytes <= 0 {
		options.MaxMessageBytes = 20 << 20
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	if smtp == nil {
		smtp = SMTPClient{}
	}
	seen := make(map[string]struct{}, len(accounts))
	copied := make([]Account, len(accounts))
	for index, account := range accounts {
		if err := validateAccount(account); err != nil {
			return nil, fmt.Errorf("%w: account at position %d", ErrInvalidAccount, index)
		}
		if _, ok := seen[account.ID]; ok {
			return nil, fmt.Errorf("%w: duplicate account identifier", ErrInvalidAccount)
		}
		seen[account.ID] = struct{}{}
		if account.IMAPMailbox == "" {
			account.IMAPMailbox = "INBOX"
		}
		if account.smtpTLSUnsafe() || account.imapTLSUnsafe() {
			return nil, fmt.Errorf("%w: TLS verification cannot be disabled", ErrInvalidAccount)
		}
		if account.SMTPTLSConfig != nil {
			account.SMTPTLSConfig = account.SMTPTLSConfig.Clone()
		}
		if account.IMAPTLSConfig != nil {
			account.IMAPTLSConfig = account.IMAPTLSConfig.Clone()
		}
		copied[index] = account
	}
	return &MultiAccountManager{
		accounts:           copied,
		states:             make([]accountState, len(copied)),
		smtp:               smtp,
		circuitOpenFor:     options.CircuitOpenFor,
		maxMessageBytes:    options.MaxMessageBytes,
		allowPrivateTunnel: options.AllowPrivateTunnel,
		clock:              options.Clock,
		quotaStore:         options.DailyQuotaStore,
	}, nil
}

func (a Account) smtpTLSUnsafe() bool {
	return a.SMTPTLSConfig != nil && a.SMTPTLSConfig.InsecureSkipVerify
}

func (a Account) imapTLSUnsafe() bool {
	return a.IMAPTLSConfig != nil && a.IMAPTLSConfig.InsecureSkipVerify
}

func validateAccount(account Account) error {
	if strings.TrimSpace(account.ID) == "" || strings.TrimSpace(account.ID) != account.ID ||
		strings.ContainsAny(account.ID, "\r\n") || account.Username == "" ||
		account.Password == "" || account.DialTimeout <= 0 || account.DailyQuotaLimit <= 0 {
		return ErrInvalidAccount
	}
	address, err := mail.ParseAddress(account.EmailAddress)
	if err != nil || address.Address != account.EmailAddress ||
		strings.ContainsAny(account.EmailAddress, "\r\n") {
		return ErrInvalidAccount
	}
	smtpHost, smtpPort, err := net.SplitHostPort(account.SMTPHostPort)
	if err != nil || smtpHost == "" {
		return ErrInvalidAccount
	}
	expectedPort := "465"
	if account.SMTPMode == transport.TLSStartTLS {
		expectedPort = "587"
	} else if account.SMTPMode != transport.TLSImplicit {
		return ErrInvalidAccount
	}
	if smtpPort != expectedPort {
		return ErrInvalidAccount
	}
	if _, err := strconv.Atoi(smtpPort); err != nil {
		return ErrInvalidAccount
	}
	imapHost, imapPort, err := net.SplitHostPort(account.IMAPHostPort)
	if err != nil || imapHost == "" {
		return ErrInvalidAccount
	}
	port, err := strconv.Atoi(imapPort)
	if err != nil || port < 1 || port > 65535 {
		return ErrInvalidAccount
	}
	if strings.ContainsAny(account.IMAPMailbox, "\r\n") {
		return ErrInvalidAccount
	}
	return nil
}

func (m *MultiAccountManager) SendMail(
	ctx context.Context,
	track framing.Track,
	rawMessage []byte,
) error {
	if m == nil || ctx == nil || len(rawMessage) == 0 || int64(len(rawMessage)) > m.maxMessageBytes {
		return ErrInvalidMail
	}
	if track != framing.TrackPrivateRelay && track != framing.TrackPublicBroadcast {
		return ErrInvalidMail
	}
	if track == framing.TrackPrivateRelay && !m.allowPrivateTunnel {
		return ErrPrivateTunnelDisabled
	}

	for index, account := range m.accounts {
		now := m.clock().UTC()
		reserved, err := m.reserve(ctx, index, now)
		if err != nil {
			return err
		}
		if !reserved {
			continue
		}
		message, from, recipients, err := prepareMessage(account, track, rawMessage, now, m.maxMessageBytes)
		if err != nil {
			if releaseErr := m.release(ctx, index, false, false, now); releaseErr != nil {
				return releaseErr
			}
			return err
		}
		sendContext, cancel := context.WithTimeout(ctx, account.DialTimeout)
		err = m.smtp.Send(sendContext, account, from, recipients, message)
		cancel()
		if err == nil {
			if releaseErr := m.release(ctx, index, true, false, now); releaseErr != nil {
				clear(message)
				return releaseErr
			}
			clear(message)
			return nil
		}
		clear(message)
		if ctx.Err() != nil {
			if releaseErr := m.release(ctx, index, true, false, now); releaseErr != nil {
				return releaseErr
			}
			return ctx.Err()
		}
		quota := errors.Is(err, ErrDailyQuota)
		authFailure := errors.Is(err, ErrAuthentication)
		if releaseErr := m.release(ctx, index, false, quota, now); releaseErr != nil {
			return releaseErr
		}
		if authFailure {
			m.openUntilNextDay(index, now)
		}
	}
	return ErrNoHealthyAccount
}

func (m *MultiAccountManager) reserve(ctx context.Context, index int, now time.Time) (bool, error) {
	m.mu.Lock()
	state := &m.states[index]
	day := now.Format("2006-01-02")
	if state.day != day {
		state.day = day
		state.used = 0
		state.reserved = 0
		state.openUntil = time.Time{}
	}
	if now.Before(state.openUntil) ||
		state.used+state.reserved >= m.accounts[index].DailyQuotaLimit {
		m.mu.Unlock()
		return false, nil
	}
	state.reserved++
	m.mu.Unlock()
	if m.quotaStore == nil {
		return true, nil
	}
	reserved, err := m.quotaStore.ReserveMailQuota(
		ctx,
		m.accounts[index].ID,
		day,
		m.accounts[index].DailyQuotaLimit,
	)
	if err != nil {
		m.mu.Lock()
		if m.states[index].reserved > 0 && m.states[index].day == day {
			m.states[index].reserved--
		}
		m.mu.Unlock()
		return false, ErrQuotaUnavailable
	}
	if !reserved {
		m.mu.Lock()
		state = &m.states[index]
		if state.day == day {
			if state.reserved > 0 {
				state.reserved--
			}
			state.used = m.accounts[index].DailyQuotaLimit
			state.openUntil = nextUTCMidnight(now)
		}
		m.mu.Unlock()
		return false, nil
	}
	return true, nil
}

func (m *MultiAccountManager) release(
	ctx context.Context,
	index int,
	success bool,
	quota bool,
	now time.Time,
) error {
	m.mu.Lock()
	state := &m.states[index]
	if state.reserved > 0 {
		state.reserved--
	}
	if success {
		state.used++
		state.openUntil = time.Time{}
		m.mu.Unlock()
		return nil
	}
	if quota {
		state.used = m.accounts[index].DailyQuotaLimit
		state.openUntil = nextUTCMidnight(now)
		m.mu.Unlock()
		if m.quotaStore != nil {
			if err := m.quotaStore.ExhaustMailQuota(
				ctx,
				m.accounts[index].ID,
				now.Format("2006-01-02"),
				m.accounts[index].DailyQuotaLimit,
			); err != nil {
				return ErrQuotaUnavailable
			}
		}
		return nil
	}
	state.openUntil = now.Add(m.circuitOpenFor)
	m.mu.Unlock()
	if m.quotaStore != nil {
		if err := m.quotaStore.ReleaseMailQuota(ctx, m.accounts[index].ID, now.Format("2006-01-02")); err != nil {
			return ErrQuotaUnavailable
		}
	}
	return nil
}

func (m *MultiAccountManager) openUntilNextDay(index int, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[index].openUntil = nextUTCMidnight(now)
}

func nextUTCMidnight(now time.Time) time.Time {
	year, month, day := now.UTC().Date()
	return time.Date(year, month, day+1, 0, 0, 0, 0, time.UTC)
}
