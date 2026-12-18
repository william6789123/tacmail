package mixnet

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

type CoverMode string

const (
	CoverModeStandard   CoverMode = "standard"
	CoverModeNarrowband CoverMode = "narrowband"
)

var (
	ErrInvalidCoverConfig = errors.New("mixnet: invalid cover traffic configuration")
	ErrCoverQueueFull     = errors.New("mixnet: cover traffic queue is full")
	ErrInvalidCoverPacket = errors.New("mixnet: cover traffic packet must be exactly 8192 bytes")
)

type CoverPacketFactory func() ([]byte, error)

type CoverTrafficConfig struct {
	StandardMeanInterval   time.Duration
	NarrowbandMeanInterval time.Duration
	QueueCapacity          int
	InitialMode            CoverMode
}

type CoverTrafficGenerator struct {
	mu        sync.Mutex
	config    CoverTrafficConfig
	mode      CoverMode
	packets   [][]byte
	makeDummy CoverPacketFactory
}

func NewCoverTrafficGenerator(config CoverTrafficConfig, makeDummy CoverPacketFactory) (*CoverTrafficGenerator, error) {
	if config.StandardMeanInterval <= 0 ||
		config.NarrowbandMeanInterval < config.StandardMeanInterval ||
		config.QueueCapacity <= 0 ||
		(config.InitialMode != CoverModeStandard && config.InitialMode != CoverModeNarrowband) ||
		makeDummy == nil {
		return nil, ErrInvalidCoverConfig
	}
	return &CoverTrafficGenerator{
		config:    config,
		mode:      config.InitialMode,
		makeDummy: makeDummy,
	}, nil
}

func (g *CoverTrafficGenerator) Submit(packet []byte) error {
	if g == nil || len(packet) != PacketSize {
		return ErrInvalidCoverPacket
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.packets) >= g.config.QueueCapacity {
		return ErrCoverQueueFull
	}
	g.packets = append(g.packets, append([]byte(nil), packet...))
	return nil
}

func (g *CoverTrafficGenerator) SetMode(mode CoverMode) error {
	if g == nil || (mode != CoverModeStandard && mode != CoverModeNarrowband) {
		return ErrInvalidCoverConfig
	}
	g.mu.Lock()
	g.mode = mode
	g.mu.Unlock()
	return nil
}

func (g *CoverTrafficGenerator) Mode() CoverMode {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.mode
}

func (g *CoverTrafficGenerator) MeanInterval() time.Duration {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.mode == CoverModeNarrowband {
		return g.config.NarrowbandMeanInterval
	}
	return g.config.StandardMeanInterval
}

func (g *CoverTrafficGenerator) NextSlot() ([]byte, bool, error) {
	if g == nil {
		return nil, false, ErrInvalidCoverConfig
	}
	g.mu.Lock()
	if len(g.packets) > 0 {
		packet := append([]byte(nil), g.packets[0]...)
		copy(g.packets, g.packets[1:])
		g.packets[len(g.packets)-1] = nil
		g.packets = g.packets[:len(g.packets)-1]
		g.mu.Unlock()
		return packet, false, nil
	}
	g.mu.Unlock()

	packet, err := g.makeDummy()
	if err != nil {
		return nil, false, fmt.Errorf("create dummy cover packet: %w", err)
	}
	if len(packet) != PacketSize {
		return nil, false, ErrInvalidCoverPacket
	}
	return append([]byte(nil), packet...), true, nil
}

func (g *CoverTrafficGenerator) Run(ctx context.Context, send func(context.Context, []byte) error) error {
	if g == nil || ctx == nil || send == nil {
		return ErrInvalidCoverConfig
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		delay, err := poissonDelay(g.MeanInterval())
		if err != nil {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil
		case <-timer.C:
		}

		packet, dummy, err := g.NextSlot()
		if err != nil {
			return err
		}
		if err := send(ctx, append([]byte(nil), packet...)); err != nil {
			if !dummy {
				if restoreErr := g.restoreFront(packet); restoreErr != nil {
					return errors.Join(fmt.Errorf("send cover traffic slot: %w", err), restoreErr)
				}
			}
			return fmt.Errorf("send cover traffic slot: %w", err)
		}
	}
}

func (g *CoverTrafficGenerator) restoreFront(packet []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.packets) >= g.config.QueueCapacity {
		return ErrCoverQueueFull
	}
	g.packets = append(g.packets, nil)
	copy(g.packets[1:], g.packets[:len(g.packets)-1])
	g.packets[0] = append([]byte(nil), packet...)
	return nil
}
