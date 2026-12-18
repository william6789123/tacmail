package mixnet

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrInvalidNodeConfig = errors.New("mixnet: invalid relay node configuration")
	ErrRelayQuarantined  = errors.New("mixnet: relay packet quarantined")
	ErrForwardDeferred   = errors.New("mixnet: relay packet requeued after forwarding failure")
)

type RelayForwarder interface {
	SendToNextHop(context.Context, string, []byte) error
}

type RelayQuarantine interface {
	QuarantineRelay(context.Context, []byte, error) error
}

type MixNodeConfig struct {
	PrivateKey        *ecdh.PrivateKey
	AllowedDeadDrops  []string
	AllowedNextHops   []string
	ReplayGuard       *OnionReplayGuard
	BatchPool         *BatchPool
	BatchPollInterval time.Duration
	Forwarder         RelayForwarder
	Quarantine        RelayQuarantine
}

type MixNode struct {
	privateKey        *ecdh.PrivateKey
	allowedDeadDrops  map[string]struct{}
	allowedNextHops   map[string]struct{}
	replayGuard       *OnionReplayGuard
	batchPool         *BatchPool
	batchPollInterval time.Duration
	forwarder         RelayForwarder
	quarantine        RelayQuarantine
	mu                sync.Mutex
	forwardFailures   uint64
}

func NewMixNode(config MixNodeConfig) (*MixNode, error) {
	if config.PrivateKey == nil || len(config.AllowedDeadDrops) == 0 ||
		config.ReplayGuard == nil || config.BatchPool == nil ||
		config.BatchPollInterval <= 0 || config.Forwarder == nil || config.Quarantine == nil {
		return nil, ErrInvalidNodeConfig
	}
	allowedDrops := make(map[string]struct{}, len(config.AllowedDeadDrops))
	for _, endpoint := range config.AllowedDeadDrops {
		if endpoint == "" {
			return nil, ErrInvalidNodeConfig
		}
		if _, exists := allowedDrops[endpoint]; exists {
			return nil, ErrInvalidNodeConfig
		}
		allowedDrops[endpoint] = struct{}{}
	}
	allowed := make(map[string]struct{}, len(config.AllowedNextHops))
	for _, address := range config.AllowedNextHops {
		if address == "" {
			return nil, ErrInvalidNodeConfig
		}
		if _, exists := allowed[address]; exists {
			return nil, ErrInvalidNodeConfig
		}
		allowed[address] = struct{}{}
	}
	return &MixNode{
		privateKey:        config.PrivateKey,
		allowedDeadDrops:  allowedDrops,
		allowedNextHops:   allowed,
		replayGuard:       config.ReplayGuard,
		batchPool:         config.BatchPool,
		batchPollInterval: config.BatchPollInterval,
		forwarder:         config.Forwarder,
		quarantine:        config.Quarantine,
	}, nil
}

func (n *MixNode) ReceivePacket(ctx context.Context, packet []byte) error {
	if n == nil || ctx == nil {
		return ErrInvalidNodeConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(packet) != PacketSize {
		return n.quarantinePacket(ctx, packet, ErrInvalidBatchPacket)
	}
	peeled, err := PeelLayer(packet, n.privateKey, n.replayGuard)
	if err != nil {
		return n.quarantinePacket(ctx, packet, err)
	}
	if peeled.DeadDrop != "" {
		if _, ok := n.allowedDeadDrops[peeled.DeadDrop]; !ok || len(peeled.Payload) != PacketSize {
			return n.quarantinePacket(ctx, packet, errors.New("relay packet targets an unknown Dead Drop"))
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		batch, err := n.batchPool.AddRouted(DeadDropRoute(peeled.DeadDrop), peeled.Payload, time.Now())
		if err != nil {
			return fmt.Errorf("queue final Dead Drop packet: %w", err)
		}
		err = n.forwardBatch(ctx, batch)
		if errors.Is(err, ErrForwardDeferred) {
			return nil
		}
		return err
	}
	if _, ok := n.allowedNextHops[peeled.NextHop]; !ok || len(peeled.Packet) != PacketSize {
		return n.quarantinePacket(ctx, packet, errors.New("relay packet targets an unconfigured next hop"))
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	batch, err := n.batchPool.AddRouted(peeled.NextHop, peeled.Packet, time.Now())
	if err != nil {
		return fmt.Errorf("queue peeled relay packet: %w", err)
	}
	err = n.forwardBatch(ctx, batch)
	if errors.Is(err, ErrForwardDeferred) {
		return nil
	}
	return err
}

func DeadDropRoute(endpoint string) string {
	return "dead-drop:" + endpoint
}

func (n *MixNode) Run(ctx context.Context) error {
	if n == nil || ctx == nil {
		return ErrInvalidNodeConfig
	}
	ticker := time.NewTicker(n.batchPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			n.mu.Lock()
			batch, err := n.batchPool.FlushRoutedDue(now)
			if err == nil {
				err = n.forwardBatch(ctx, batch)
			}
			n.mu.Unlock()
			if errors.Is(err, ErrForwardDeferred) {
				continue
			}
			if err != nil {
				return fmt.Errorf("flush relay batch: %w", err)
			}
		}
	}
}

func (n *MixNode) forwardBatch(ctx context.Context, batch []RoutedPacket) error {
	for index, item := range batch {
		if err := n.forwarder.SendToNextHop(ctx, item.Destination, item.Packet); err != nil {
			n.forwardFailures++
			requeueErr := n.batchPool.Requeue(batch[index:], time.Now())
			if requeueErr != nil {
				return errors.Join(errors.New("mixnet: forwarding packet failed"), requeueErr)
			}
			return ErrForwardDeferred
		}
	}
	return nil
}

func (n *MixNode) ForwardFailures() uint64 {
	if n == nil {
		return 0
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.forwardFailures
}

func (n *MixNode) quarantinePacket(ctx context.Context, raw []byte, cause error) error {
	if err := n.quarantine.QuarantineRelay(ctx, raw, cause); err != nil {
		return fmt.Errorf("quarantine invalid relay packet: %w", err)
	}
	return errors.Join(ErrRelayQuarantined, cause)
}
