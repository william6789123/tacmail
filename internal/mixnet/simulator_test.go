package mixnet_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/william6789123/tacmail/internal/mixnet"
)

func TestFixedPacketAndDummyHaveConstantWireSize(t *testing.T) {
	real, err := mixnet.NewFixedPacket([]byte("synthetic message"))
	if err != nil {
		t.Fatal(err)
	}
	dummy, err := mixnet.NewDummyPacket()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(real.Bytes()); got != mixnet.PacketSize {
		t.Fatalf("real packet size = %d, want %d", got, mixnet.PacketSize)
	}
	if got := len(dummy.Bytes()); got != mixnet.PacketSize {
		t.Fatalf("dummy packet size = %d, want %d", got, mixnet.PacketSize)
	}
	if !bytes.Equal(real.Payload(), []byte("synthetic message")) {
		t.Fatalf("real packet payload = %q", real.Payload())
	}
}

func TestOnionSimulationPeelsConfiguredLayers(t *testing.T) {
	packet, err := mixnet.NewFixedPacket([]byte("synthetic message"))
	if err != nil {
		t.Fatal(err)
	}
	onion, err := mixnet.WrapOnionSimulation(packet, 3)
	if err != nil {
		t.Fatal(err)
	}
	for remaining := 2; remaining >= 0; remaining-- {
		peeled, gotRemaining, err := onion.PeelLayer()
		if err != nil {
			t.Fatal(err)
		}
		if gotRemaining != remaining {
			t.Fatalf("remaining layers = %d, want %d", gotRemaining, remaining)
		}
		if !bytes.Equal(peeled.Payload(), packet.Payload()) {
			t.Fatal("simulated peel changed the payload")
		}
	}
	if _, _, err := onion.PeelLayer(); !errors.Is(err, mixnet.ErrOnionExhausted) {
		t.Fatalf("PeelLayer after completion error = %v, want ErrOnionExhausted", err)
	}
	if _, err := mixnet.WrapOnionSimulation(packet, 2); !errors.Is(err, mixnet.ErrInvalidLayerCount) {
		t.Fatalf("WrapOnionSimulation with two layers error = %v, want ErrInvalidLayerCount", err)
	}
}

func TestReplayGuardRejectsDuplicateAndDoesNotEvict(t *testing.T) {
	packet, err := mixnet.NewFixedPacket([]byte("synthetic message"))
	if err != nil {
		t.Fatal(err)
	}
	guard, err := mixnet.NewReplayGuard(1)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := guard.SeenOrRecord(packet); err != nil || duplicate {
		t.Fatalf("first SeenOrRecord() = (%t, %v), want (false, nil)", duplicate, err)
	}
	if duplicate, err := guard.SeenOrRecord(packet); err != nil || !duplicate {
		t.Fatalf("second SeenOrRecord() = (%t, %v), want (true, nil)", duplicate, err)
	}
	other, err := mixnet.NewFixedPacket([]byte("another synthetic message"))
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := guard.SeenOrRecord(other); duplicate || !errors.Is(err, mixnet.ErrReplayCacheFull) {
		t.Fatalf("full-cache SeenOrRecord() = (%t, %v), want (false, ErrReplayCacheFull)", duplicate, err)
	}
}

func TestShuffleBatchPreservesEveryPacket(t *testing.T) {
	batch := make([]mixnet.FixedPacket, 5)
	expected := make(map[[mixnet.PacketSize]byte]int, len(batch))
	for i := range batch {
		packet, err := mixnet.NewFixedPacket([]byte{byte(i + 1)})
		if err != nil {
			t.Fatal(err)
		}
		batch[i] = packet
		expected[packet.Bytes()]++
	}
	if err := mixnet.ShuffleBatchSimulation(batch); err != nil {
		t.Fatal(err)
	}
	for _, packet := range batch {
		key := packet.Bytes()
		if expected[key] == 0 {
			t.Fatal("shuffled batch contains an unknown or duplicate packet")
		}
		expected[key]--
	}
	for packet, count := range expected {
		if count != 0 {
			t.Fatalf("packet %x occurred %d fewer times than expected", packet[:1], count)
		}
	}
}
