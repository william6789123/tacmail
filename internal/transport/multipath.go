package transport

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/relay"
)

var (
	ErrInvalidMultiPathConfig = errors.New("transport: invalid multipath configuration")
	ErrNoAvailableUplink      = errors.New("transport: no available uplink")
)

const maxMultipathAttempts = 10

type BroadcastUplink interface {
	Send(context.Context, framing.Envelope, cryptocore.BroadcastSignature) error
}

type PrivateRelayUplink interface {
	SendPrivateRelay(context.Context, []byte) error
}

type MultiPathUplink struct {
	Name             string
	BandwidthProfile string
	Broadcast        BroadcastUplink
	PrivateRelay     PrivateRelayUplink
}

type RetryPolicy struct {
	MaxAttempts       int
	FailureThreshold  int
	CircuitOpenPeriod time.Duration
	BaseBackoff       time.Duration
	MaxBackoff        time.Duration
}

type UplinkStatus struct {
	Name             string
	BandwidthProfile string
	Failures         int
	CircuitOpenUntil time.Time
}

type multiPathEntry struct {
	MultiPathUplink
	mu       sync.Mutex
	failures int
	openTill time.Time
}

type MultiPathSender struct {
	paths  []*multiPathEntry
	policy RetryPolicy

	mu              sync.RWMutex
	activeUplink    string
	activeBandwidth string
}

func NewMultiPathSender(uplinks []MultiPathUplink, policy RetryPolicy) (*MultiPathSender, error) {
	if len(uplinks) == 0 || policy.MaxAttempts <= 0 ||
		policy.MaxAttempts > maxMultipathAttempts ||
		policy.FailureThreshold <= 0 || policy.CircuitOpenPeriod <= 0 ||
		policy.BaseBackoff <= 0 || policy.MaxBackoff < policy.BaseBackoff {
		return nil, ErrInvalidMultiPathConfig
	}
	seen := make(map[string]struct{}, len(uplinks))
	paths := make([]*multiPathEntry, 0, len(uplinks))
	for _, uplink := range uplinks {
		if strings.TrimSpace(uplink.Name) == "" {
			return nil, ErrInvalidMultiPathConfig
		}
		if _, exists := seen[uplink.Name]; exists {
			return nil, fmt.Errorf("%w: duplicate uplink name %q", ErrInvalidMultiPathConfig, uplink.Name)
		}
		if uplink.Broadcast == nil && uplink.PrivateRelay == nil {
			return nil, fmt.Errorf("%w: uplink %q has no sender", ErrInvalidMultiPathConfig, uplink.Name)
		}
		seen[uplink.Name] = struct{}{}
		paths = append(paths, &multiPathEntry{MultiPathUplink: uplink})
	}
	return &MultiPathSender{paths: paths, policy: policy}, nil
}

func (s *MultiPathSender) SendBroadcast(
	ctx context.Context,
	envelope framing.Envelope,
	signature cryptocore.BroadcastSignature,
) error {
	if s == nil || ctx == nil {
		return ErrInvalidMultiPathConfig
	}
	if envelope.Track != framing.TrackPublicBroadcast {
		return errors.New("transport: multipath broadcast sender only accepts public broadcasts")
	}
	return s.send(ctx, func(uplink MultiPathUplink) error {
		if uplink.Broadcast == nil {
			return ErrNoAvailableUplink
		}
		return uplink.Broadcast.Send(ctx, envelope, signature)
	}, func(uplink MultiPathUplink) bool {
		return uplink.Broadcast != nil
	})
}

func (s *MultiPathSender) SendPrivateRelay(ctx context.Context, packet []byte) error {
	if s == nil || ctx == nil {
		return ErrInvalidMultiPathConfig
	}
	if len(packet) != relay.PacketSize {
		return fmt.Errorf("transport: private relay packet must be exactly %d bytes", relay.PacketSize)
	}
	return s.send(ctx, func(uplink MultiPathUplink) error {
		if uplink.PrivateRelay == nil {
			return ErrNoAvailableUplink
		}
		return uplink.PrivateRelay.SendPrivateRelay(ctx, append([]byte(nil), packet...))
	}, func(uplink MultiPathUplink) bool {
		return uplink.PrivateRelay != nil
	})
}

func (s *MultiPathSender) Status() []UplinkStatus {
	if s == nil {
		return nil
	}
	statuses := make([]UplinkStatus, 0, len(s.paths))
	for _, path := range s.paths {
		path.mu.Lock()
		statuses = append(statuses, UplinkStatus{
			Name:             path.Name,
			BandwidthProfile: path.BandwidthProfile,
			Failures:         path.failures,
			CircuitOpenUntil: path.openTill,
		})
		path.mu.Unlock()
	}
	return statuses
}

func (s *MultiPathSender) ActiveBandwidthProfile() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeBandwidth
}

func (s *MultiPathSender) ActiveUplink() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeUplink
}

func (s *MultiPathSender) send(
	ctx context.Context,
	send func(MultiPathUplink) error,
	supports func(MultiPathUplink) bool,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < s.policy.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		attempted := false
		for _, path := range s.paths {
			if !supports(path.MultiPathUplink) || !path.acquire(time.Now()) {
				continue
			}
			attempted = true
			if err := send(path.MultiPathUplink); err == nil {
				path.success()
				s.mu.Lock()
				s.activeUplink = path.Name
				s.activeBandwidth = path.BandwidthProfile
				s.mu.Unlock()
				return nil
			} else {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				path.failure(time.Now(), s.policy)
				lastErr = errors.Join(lastErr, fmt.Errorf("uplink %s: %w", path.Name, err))
			}
		}
		if !attempted && lastErr == nil {
			lastErr = ErrNoAvailableUplink
		}
		if attempt+1 < s.policy.MaxAttempts {
			if err := waitContext(ctx, s.backoff(attempt)); err != nil {
				return err
			}
		}
	}
	if lastErr == nil {
		lastErr = ErrNoAvailableUplink
	}
	return fmt.Errorf("transport: all configured uplinks failed: %w", lastErr)
}

func (s *MultiPathSender) backoff(attempt int) time.Duration {
	delay := s.policy.BaseBackoff
	for step := 0; step < attempt; step++ {
		if delay >= s.policy.MaxBackoff/2 {
			return s.policy.MaxBackoff
		}
		delay *= 2
	}
	if delay > s.policy.MaxBackoff {
		return s.policy.MaxBackoff
	}
	return delay
}

func (p *multiPathEntry) acquire(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.openTill.IsZero() {
		return true
	}
	if now.Before(p.openTill) {
		return false
	}
	p.openTill = time.Time{}
	p.failures = 0
	return true
}

func (p *multiPathEntry) failure(now time.Time, policy RetryPolicy) {
	p.mu.Lock()
	p.failures++
	if p.failures >= policy.FailureThreshold {
		p.openTill = now.Add(policy.CircuitOpenPeriod)
	}
	p.mu.Unlock()
}

func (p *multiPathEntry) success() {
	p.mu.Lock()
	p.failures = 0
	p.openTill = time.Time{}
	p.mu.Unlock()
}

func waitContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
