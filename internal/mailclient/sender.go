package mailclient

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/storage"
)

type MailOutbox interface {
	ListPendingMailOutbox(context.Context, int) ([]storage.OutboxItem, error)
	UpdateOutbox(context.Context, int64, int, time.Time, storage.OutboxStatus) error
	AddQuarantine(context.Context, []byte, string) (int64, error)
}

type SenderConfig struct {
	PollInterval time.Duration
	BatchSize    int
	MaxAttempts  int
	BaseBackoff  time.Duration
	MaxBackoff   time.Duration
}

type Sender struct {
	store   MailOutbox
	manager *MultiAccountManager
	config  SenderConfig
	mu      sync.Mutex
}

func NewSender(store MailOutbox, manager *MultiAccountManager, config SenderConfig) (*Sender, error) {
	if store == nil || manager == nil {
		return nil, errors.New("mailclient: outbox and account manager are required")
	}
	if config.PollInterval <= 0 {
		config.PollInterval = time.Second
	}
	if config.BatchSize <= 0 {
		config.BatchSize = 32
	}
	if config.MaxAttempts <= 0 {
		config.MaxAttempts = 8
	}
	if config.BaseBackoff <= 0 {
		config.BaseBackoff = time.Second
	}
	if config.MaxBackoff <= 0 {
		config.MaxBackoff = time.Minute
	}
	if config.MaxBackoff < config.BaseBackoff {
		return nil, errors.New("mailclient: maximum backoff cannot be less than base backoff")
	}
	return &Sender{store: store, manager: manager, config: config}, nil
}

func (s *Sender) Run(ctx context.Context) error {
	if s == nil || ctx == nil {
		return errors.New("mailclient: sender and context are required")
	}
	if err := s.ProcessDue(ctx); err != nil {
		return err
	}
	ticker := time.NewTicker(s.config.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := s.ProcessDue(ctx); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
		}
	}
}

func (s *Sender) ProcessDue(ctx context.Context) error {
	if s == nil || ctx == nil {
		return errors.New("mailclient: sender and context are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	items, err := s.store.ListPendingMailOutbox(ctx, s.config.BatchSize)
	if err != nil {
		return fmt.Errorf("mailclient: list pending mail: %w", err)
	}
	now := time.Now().UTC()
	for _, item := range items {
		if item.DeliveryChannel != "mail" ||
			(item.Status != storage.OutboxQueued && item.Status != storage.OutboxRetrying) ||
			item.NextRetryAt.After(now) {
			continue
		}
		if item.Track != framing.TrackPrivateRelay && item.Track != framing.TrackPublicBroadcast {
			if err := s.quarantineAndFail(ctx, item, ErrInvalidMail); err != nil {
				return err
			}
			continue
		}
		if err := s.manager.SendMail(ctx, item.Track, item.Payload); err == nil {
			if err := s.store.UpdateOutbox(
				ctx,
				item.ID,
				item.RetryCount,
				now,
				storage.OutboxSent,
			); err != nil {
				return fmt.Errorf("mailclient: mark sent message: %w", err)
			}
			continue
		} else if errors.Is(err, ErrInvalidMail) {
			if quarantineErr := s.quarantineAndFail(ctx, item, err); quarantineErr != nil {
				return quarantineErr
			}
			continue
		} else if errors.Is(err, ErrPrivateTunnelDisabled) {
			return err
		} else if ctx.Err() != nil {
			return ctx.Err()
		}

		retryCount := item.RetryCount + 1
		status := storage.OutboxRetrying
		if retryCount >= s.config.MaxAttempts {
			status = storage.OutboxFailed
		}
		nextRetry := now.Add(s.backoff(retryCount))
		if err := s.store.UpdateOutbox(ctx, item.ID, retryCount, nextRetry, status); err != nil {
			return fmt.Errorf("mailclient: schedule mail retry: %w", err)
		}
	}
	return nil
}

func (s *Sender) quarantineAndFail(ctx context.Context, item storage.OutboxItem, cause error) error {
	if _, err := s.store.AddQuarantine(ctx, item.Payload, cause.Error()); err != nil {
		return fmt.Errorf("mailclient: quarantine invalid queued mail: %w", err)
	}
	if err := s.store.UpdateOutbox(
		ctx,
		item.ID,
		item.RetryCount,
		time.Now().UTC(),
		storage.OutboxFailed,
	); err != nil {
		return fmt.Errorf("mailclient: mark quarantined mail as failed: %w", err)
	}
	return nil
}

func (s *Sender) backoff(retry int) time.Duration {
	delay := s.config.BaseBackoff
	for attempt := 1; attempt < retry; attempt++ {
		if delay >= s.config.MaxBackoff/2 {
			return s.config.MaxBackoff
		}
		delay *= 2
	}
	if delay > s.config.MaxBackoff {
		return s.config.MaxBackoff
	}
	return delay
}
