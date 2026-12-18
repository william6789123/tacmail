package mixnet

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestBatchPoolFlushesBySizeAndDelay(t *testing.T) {
	now := time.Now()
	pool, err := NewBatchPool(2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	first := bytes.Repeat([]byte{1}, PacketSize)
	second := bytes.Repeat([]byte{2}, PacketSize)

	batch, err := pool.Add(first, now)
	if err != nil || len(batch) != 0 {
		t.Fatalf("first Add() = (%d packets, %v), want no batch", len(batch), err)
	}
	batch, err = pool.Add(second, now)
	if err != nil {
		t.Fatalf("second Add() error = %v", err)
	}
	if len(batch) != 2 || !containsPacket(batch, first) || !containsPacket(batch, second) {
		t.Fatalf("size-triggered batch does not contain both original packets")
	}

	if _, err := pool.Add(first, now); err != nil {
		t.Fatal(err)
	}
	if batch, err := pool.FlushDue(now); err != nil || len(batch) != 0 {
		t.Fatalf("early FlushDue() = (%d packets, %v), want no batch", len(batch), err)
	}
	batch, err = pool.FlushDue(now.Add(time.Hour))
	if err != nil {
		t.Fatalf("due FlushDue() error = %v", err)
	}
	if len(batch) != 1 || !bytes.Equal(batch[0], first) {
		t.Fatalf("delay-triggered batch = %d packets, want original packet", len(batch))
	}
}

func TestCoverTrafficReplacesDummySlotWithQueuedMessage(t *testing.T) {
	dummy := bytes.Repeat([]byte{0xD0}, PacketSize)
	real := bytes.Repeat([]byte{0x71}, PacketSize)
	dummyCalls := 0
	generator, err := NewCoverTrafficGenerator(CoverTrafficConfig{
		StandardMeanInterval:   time.Second,
		NarrowbandMeanInterval: time.Minute,
		QueueCapacity:          1,
		InitialMode:            CoverModeStandard,
	}, func() ([]byte, error) {
		dummyCalls++
		return dummy, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	packet, isDummy, err := generator.NextSlot()
	if err != nil || !isDummy || !bytes.Equal(packet, dummy) {
		t.Fatalf("empty slot = (dummy=%t, err=%v), want dummy packet", isDummy, err)
	}
	if err := generator.Submit(real); err != nil {
		t.Fatal(err)
	}
	packet, isDummy, err = generator.NextSlot()
	if err != nil || isDummy || !bytes.Equal(packet, real) {
		t.Fatalf("queued slot = (dummy=%t, err=%v), want real packet", isDummy, err)
	}
	if dummyCalls != 1 {
		t.Fatalf("dummy factory calls = %d, want 1", dummyCalls)
	}

	if err := generator.SetMode(CoverModeNarrowband); err != nil {
		t.Fatal(err)
	}
	if generator.Mode() != CoverModeNarrowband || generator.MeanInterval() != time.Minute {
		t.Fatalf("narrowband profile not applied")
	}
}

func TestCoverTrafficRunRestoresFailedRealPacket(t *testing.T) {
	packet := bytes.Repeat([]byte{0x71}, PacketSize)
	generator, err := NewCoverTrafficGenerator(CoverTrafficConfig{
		StandardMeanInterval:   time.Nanosecond,
		NarrowbandMeanInterval: time.Microsecond,
		QueueCapacity:          1,
		InitialMode:            CoverModeStandard,
	}, func() ([]byte, error) {
		return bytes.Repeat([]byte{0xD0}, PacketSize), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := generator.Submit(packet); err != nil {
		t.Fatal(err)
	}
	sendFailure := errors.New("uplink unavailable")
	err = generator.Run(context.Background(), func(_ context.Context, outgoing []byte) error {
		if !bytes.Equal(outgoing, packet) {
			t.Fatal("Run() did not prioritize the queued real packet")
		}
		return sendFailure
	})
	if !errors.Is(err, sendFailure) {
		t.Fatalf("Run() error = %v, want %v", err, sendFailure)
	}
	requeued, isDummy, err := generator.NextSlot()
	if err != nil || isDummy || !bytes.Equal(requeued, packet) {
		t.Fatalf("failed packet was not restored: dummy=%t error=%v", isDummy, err)
	}
}

func TestBatchAndCoverRejectNonFixedPackets(t *testing.T) {
	pool, err := NewBatchPool(1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Add([]byte("short"), time.Now()); !errors.Is(err, ErrInvalidBatchPacket) {
		t.Fatalf("BatchPool.Add() error = %v, want %v", err, ErrInvalidBatchPacket)
	}

	generator, err := NewCoverTrafficGenerator(CoverTrafficConfig{
		StandardMeanInterval:   time.Second,
		NarrowbandMeanInterval: time.Minute,
		QueueCapacity:          1,
		InitialMode:            CoverModeStandard,
	}, func() ([]byte, error) {
		return []byte("short"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := generator.Submit([]byte("short")); !errors.Is(err, ErrInvalidCoverPacket) {
		t.Fatalf("CoverTrafficGenerator.Submit() error = %v, want %v", err, ErrInvalidCoverPacket)
	}
	if _, _, err := generator.NextSlot(); !errors.Is(err, ErrInvalidCoverPacket) {
		t.Fatalf("CoverTrafficGenerator.NextSlot() error = %v, want %v", err, ErrInvalidCoverPacket)
	}
}

func containsPacket(packets [][]byte, wanted []byte) bool {
	for _, packet := range packets {
		if bytes.Equal(packet, wanted) {
			return true
		}
	}
	return false
}
