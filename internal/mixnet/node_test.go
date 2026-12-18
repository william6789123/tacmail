package mixnet_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/william6789123/tacmail/internal/mixnet"
	"github.com/william6789123/tacmail/internal/relay"
)

const testDeadDrop = "smtps://drop.example:465/pull"

func TestMixNodePeelsBatchesForwardsAndStoresFinalDeadDrop(t *testing.T) {
	privateKeys := make([]*ecdh.PrivateKey, 3)
	hops := make([]mixnet.Hop, 3)
	addresses := []string{"mix-1.example:465", "mix-2.example:465", "mix-3.example:465"}
	for index := range privateKeys {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey() error = %v", err)
		}
		privateKeys[index] = key
		hops[index] = mixnet.Hop{Address: addresses[index], PublicKey: key.PublicKey().Bytes()}
	}

	packet, err := mixnet.WrapOnion(hops, testDeadDrop, []byte("recipient-encrypted-content"))
	if err != nil {
		t.Fatalf("WrapOnion() error = %v", err)
	}
	forwarders := []*recordingForwarder{{}, {}}
	for index := range privateKeys {
		guard, err := mixnet.NewOnionReplayGuard(32, time.Minute)
		if err != nil {
			t.Fatalf("NewOnionReplayGuard() error = %v", err)
		}
		pool, err := mixnet.NewBatchPool(1, time.Second)
		if err != nil {
			t.Fatalf("NewBatchPool() error = %v", err)
		}
		var forwarder mixnet.RelayForwarder = forwarders[0]
		var allowed []string
		if index == len(privateKeys)-1 {
			forwarder = forwarders[1]
		} else {
			allowed = []string{addresses[index+1]}
		}
		node, err := mixnet.NewMixNode(mixnet.MixNodeConfig{
			PrivateKey:        privateKeys[index],
			AllowedDeadDrops:  []string{testDeadDrop},
			AllowedNextHops:   allowed,
			ReplayGuard:       guard,
			BatchPool:         pool,
			BatchPollInterval: time.Millisecond,
			Forwarder:         forwarder,
			Quarantine:        &recordingQuarantine{},
		})
		if err != nil {
			t.Fatalf("NewMixNode(%d) error = %v", index, err)
		}
		if err := node.ReceivePacket(context.Background(), packet); err != nil {
			t.Fatalf("ReceivePacket(%d) error = %v", index, err)
		}
		if index < len(privateKeys)-1 {
			if forwarders[0].destination != addresses[index+1] ||
				len(forwarders[0].packet) != mixnet.PacketSize {
				t.Fatalf("forwarded packet = (%q, %d bytes), want next hop and fixed size",
					forwarders[0].destination, len(forwarders[0].packet))
			}
			packet = forwarders[0].packet
		}
	}
	if forwarders[1].destination != mixnet.DeadDropRoute(testDeadDrop) ||
		len(forwarders[1].packet) != mixnet.PacketSize {
		t.Fatalf("final Dead Drop route = (%q, %d bytes), want configured endpoint and fixed size",
			forwarders[1].destination, len(forwarders[1].packet))
	}
	plaintext, err := relay.UnpadDeadDropPayload(forwarders[1].packet)
	if err != nil {
		t.Fatalf("UnpadDeadDropPayload() error = %v", err)
	}
	if string(plaintext) != "recipient-encrypted-content" {
		t.Fatalf("Dead Drop content = %q", plaintext)
	}
}

func TestMixNodeQuarantinesReplayAndUnknownNextHop(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	hops := []mixnet.Hop{
		{Address: "mix-1.example:465", PublicKey: key.PublicKey().Bytes()},
	}
	packet, err := mixnet.WrapOnion(
		[]mixnet.Hop{
			hops[0],
			{Address: "mix-2.example:465", PublicKey: testPublicKey(t)},
			{Address: "mix-3.example:465", PublicKey: testPublicKey(t)},
		},
		testDeadDrop,
		[]byte("content"),
	)
	if err != nil {
		t.Fatalf("WrapOnion() error = %v", err)
	}
	guard, err := mixnet.NewOnionReplayGuard(32, time.Minute)
	if err != nil {
		t.Fatalf("NewOnionReplayGuard() error = %v", err)
	}
	pool, err := mixnet.NewBatchPool(1, time.Second)
	if err != nil {
		t.Fatalf("NewBatchPool() error = %v", err)
	}
	quarantine := &recordingQuarantine{}
	node, err := mixnet.NewMixNode(mixnet.MixNodeConfig{
		PrivateKey:        key,
		AllowedDeadDrops:  []string{testDeadDrop},
		AllowedNextHops:   []string{"allowed.example:465"},
		ReplayGuard:       guard,
		BatchPool:         pool,
		BatchPollInterval: time.Millisecond,
		Forwarder:         &recordingForwarder{},
		Quarantine:        quarantine,
	})
	if err != nil {
		t.Fatalf("NewMixNode() error = %v", err)
	}
	if err := node.ReceivePacket(context.Background(), packet); !errors.Is(err, mixnet.ErrRelayQuarantined) {
		t.Fatalf("ReceivePacket(unknown next hop) error = %v, want quarantine", err)
	}
	if err := node.ReceivePacket(context.Background(), packet); !errors.Is(err, mixnet.ErrRelayQuarantined) {
		t.Fatalf("ReceivePacket(replay) error = %v, want quarantine", err)
	}
	if quarantine.count != 2 {
		t.Fatalf("quarantine count = %d, want 2", quarantine.count)
	}
}

func testPublicKey(t *testing.T) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	return key.PublicKey().Bytes()
}

type recordingForwarder struct {
	destination string
	packet      []byte
}

func (f *recordingForwarder) SendToNextHop(_ context.Context, destination string, packet []byte) error {
	f.destination = destination
	f.packet = append([]byte(nil), packet...)
	return nil
}

type recordingQuarantine struct {
	count int
}

func (q *recordingQuarantine) QuarantineRelay(_ context.Context, _ []byte, _ error) error {
	q.count++
	return nil
}
