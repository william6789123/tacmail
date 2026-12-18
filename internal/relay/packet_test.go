package relay

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestWrapAndPeelLayers(t *testing.T) {
	for _, hopCount := range []int{3, 5} {
		t.Run(fmt.Sprintf("%d hops", hopCount), func(t *testing.T) {
			testWrapAndPeel(t, hopCount)
		})
	}
}

func testWrapAndPeel(t *testing.T, hopCount int) {
	t.Helper()
	hops, privateKeys := testHops(t, hopCount)
	payload := []byte("inner ciphertext")
	packet, err := WrapLayers(hops, "https://mailbox.example/pull", payload)
	if err != nil {
		t.Fatalf("WrapLayers() error = %v", err)
	}
	if len(packet) != PacketSize {
		t.Fatalf("packet length = %d, want %d", len(packet), PacketSize)
	}

	guard, err := NewReplayGuard(10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for index, privateKey := range privateKeys {
		result, err := PeelLayer(packet, privateKey, guard)
		if err != nil {
			t.Fatalf("PeelLayer() hop %d error = %v", index, err)
		}
		if index < len(privateKeys)-1 {
			if result.NextHop != hops[index+1].Address {
				t.Fatalf("hop %d next hop = %q, want %q", index, result.NextHop, hops[index+1].Address)
			}
			if len(result.Packet) != PacketSize {
				t.Fatalf("hop %d forwarded packet length = %d, want %d", index, len(result.Packet), PacketSize)
			}
			packet = result.Packet
			continue
		}
		if result.DeadDrop != "https://mailbox.example/pull" {
			t.Fatalf("dead drop = %q", result.DeadDrop)
		}
		if len(result.Payload) != PacketSize {
			t.Fatalf("dead drop packet length = %d, want %d", len(result.Payload), PacketSize)
		}
		unpadded, err := UnpadDeadDropPayload(result.Payload)
		if err != nil || !bytes.Equal(unpadded, payload) {
			t.Fatalf("dead drop payload = %q, %v; want %q", unpadded, err, payload)
		}
	}
}

func TestPeelLayerRejectsReplayAndTampering(t *testing.T) {
	hops, privateKeys := testHops(t, 3)
	packet, err := WrapLayers(hops, "https://mailbox.example/pull", []byte("inner ciphertext"))
	if err != nil {
		t.Fatal(err)
	}
	guard, err := NewReplayGuard(10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PeelLayer(packet, privateKeys[0], guard); err != nil {
		t.Fatalf("first PeelLayer() error = %v", err)
	}
	if _, err := PeelLayer(packet, privateKeys[0], guard); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed PeelLayer() error = %v, want %v", err, ErrReplay)
	}

	tampered := append([]byte(nil), packet...)
	tampered[layerHeaderSize] ^= 0x01
	newGuard, err := NewReplayGuard(10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PeelLayer(tampered, privateKeys[0], newGuard); !errors.Is(err, ErrTamperedPacket) {
		t.Fatalf("tampered PeelLayer() error = %v, want %v", err, ErrTamperedPacket)
	}
}

func TestReplayGuardRejectsWhenFull(t *testing.T) {
	hops, privateKeys := testHops(t, 3)
	guard, err := NewReplayGuard(1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		packet, err := WrapLayers(hops, "https://mailbox.example/pull", []byte("inner ciphertext"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = PeelLayer(packet, privateKeys[0], guard)
		if attempt == 0 && err != nil {
			t.Fatalf("first PeelLayer() error = %v", err)
		}
		if attempt == 1 && !errors.Is(err, ErrReplayCacheFull) {
			t.Fatalf("full-cache PeelLayer() error = %v, want %v", err, ErrReplayCacheFull)
		}
	}
}

func TestWrapLayersRejectsInvalidHopCount(t *testing.T) {
	if _, err := WrapLayers(nil, "https://mailbox.example/pull", []byte("ciphertext")); !errors.Is(err, ErrInvalidHopCount) {
		t.Fatalf("WrapLayers() error = %v, want %v", err, ErrInvalidHopCount)
	}
}

func testHops(t *testing.T, count int) ([]Hop, []*ecdh.PrivateKey) {
	t.Helper()
	hops := make([]Hop, count)
	privateKeys := make([]*ecdh.PrivateKey, count)
	for index := range hops {
		privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey() error = %v", err)
		}
		privateKeys[index] = privateKey
		hops[index] = Hop{
			Address:   "relay" + string(rune('1'+index)) + ".example:465",
			PublicKey: privateKey.PublicKey().Bytes(),
		}
	}
	return hops, privateKeys
}
