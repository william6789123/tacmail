package mixnet

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sync"
	"time"
)

var (
	ErrInvalidBatchConfig = errors.New("mixnet: invalid batch configuration")
	ErrInvalidBatchPacket = errors.New("mixnet: batch packet must be exactly 8192 bytes")
)

type BatchPool struct {
	mu       sync.Mutex
	capacity int
	meanWait time.Duration
	packets  [][]byte
	deadline time.Time
}

func NewBatchPool(capacity int, meanWait time.Duration) (*BatchPool, error) {
	if capacity <= 0 || meanWait <= 0 {
		return nil, ErrInvalidBatchConfig
	}
	return &BatchPool{capacity: capacity, meanWait: meanWait}, nil
}

func (p *BatchPool) Add(packet []byte, now time.Time) ([][]byte, error) {
	if p == nil || now.IsZero() {
		return nil, ErrInvalidBatchConfig
	}
	if len(packet) != PacketSize {
		return nil, ErrInvalidBatchPacket
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.packets) == 0 {
		delay, err := poissonDelay(p.meanWait)
		if err != nil {
			return nil, err
		}
		p.deadline = now.Add(delay)
	}
	p.packets = append(p.packets, append([]byte(nil), packet...))
	if len(p.packets) < p.capacity {
		return nil, nil
	}
	return p.flushLocked()
}

func (p *BatchPool) FlushDue(now time.Time) ([][]byte, error) {
	if p == nil || now.IsZero() {
		return nil, ErrInvalidBatchConfig
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.packets) == 0 || now.Before(p.deadline) {
		return nil, nil
	}
	return p.flushLocked()
}

func (p *BatchPool) Flush() ([][]byte, error) {
	if p == nil {
		return nil, ErrInvalidBatchConfig
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.flushLocked()
}

func (p *BatchPool) flushLocked() ([][]byte, error) {
	if len(p.packets) == 0 {
		return nil, nil
	}
	if err := shufflePackets(p.packets); err != nil {
		return nil, err
	}
	batch := p.packets
	p.packets = nil
	p.deadline = time.Time{}
	return batch, nil
}

func shufflePackets(packets [][]byte) error {
	for index := len(packets) - 1; index > 0; index-- {
		choice, err := rand.Int(rand.Reader, big.NewInt(int64(index+1)))
		if err != nil {
			return fmt.Errorf("shuffle relay batch: %w", err)
		}
		other := int(choice.Int64())
		packets[index], packets[other] = packets[other], packets[index]
	}
	return nil
}

func poissonDelay(mean time.Duration) (time.Duration, error) {
	if mean <= 0 {
		return 0, ErrInvalidBatchConfig
	}
	randomValue, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 53))
	if err != nil {
		return 0, fmt.Errorf("sample relay delay: %w", err)
	}
	u := (float64(randomValue.Uint64()) + 1) / (float64(1<<53) + 1)
	if u >= 1 {
		u = math.Nextafter(1, 0)
	}
	delay := -float64(mean) * math.Log(u)
	if delay >= float64(int64(^uint64(0)>>1)) {
		return time.Duration(int64(^uint64(0) >> 1)), nil
	}
	return time.Duration(delay), nil
}
