package transport_test

import (
	"context"
	"errors"
	"testing"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/transport"
)

func TestMultiPathSenderFailsOverAndOpensCircuit(t *testing.T) {
	var order []string
	primary := &testBroadcastUplink{
		name:  "primary",
		order: &order,
		err:   errors.New("primary unavailable"),
	}
	backup := &testBroadcastUplink{name: "backup", order: &order}
	sender, err := transport.NewMultiPathSender([]transport.MultiPathUplink{
		{Name: "primary_telecom", BandwidthProfile: "standard", Broadcast: primary},
		{Name: "backup_5g", BandwidthProfile: "standard", Broadcast: backup},
	}, transport.RetryPolicy{
		MaxAttempts:       1,
		FailureThreshold:  1,
		CircuitOpenPeriod: time.Minute,
		BaseBackoff:       time.Millisecond,
		MaxBackoff:        time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope := framing.Envelope{Track: framing.TrackPublicBroadcast}
	if err := sender.SendBroadcast(context.Background(), envelope, cryptocore.BroadcastSignature{}); err != nil {
		t.Fatalf("SendBroadcast() error = %v", err)
	}
	if len(order) != 2 || order[0] != "primary" || order[1] != "backup" {
		t.Fatalf("uplink attempt order = %v, want primary then backup", order)
	}
	status := sender.Status()
	if len(status) != 2 || status[0].CircuitOpenUntil.IsZero() || status[1].Failures != 0 {
		t.Fatalf("uplink circuit status = %+v", status)
	}
	order = nil
	if err := sender.SendBroadcast(context.Background(), envelope, cryptocore.BroadcastSignature{}); err != nil {
		t.Fatalf("SendBroadcast(after circuit open) error = %v", err)
	}
	if len(order) != 1 || order[0] != "backup" {
		t.Fatalf("uplink order with open circuit = %v, want backup only", order)
	}
	if sender.ActiveUplink() != "backup_5g" || sender.ActiveBandwidthProfile() != "standard" {
		t.Fatalf("active uplink/profile = %q/%q", sender.ActiveUplink(), sender.ActiveBandwidthProfile())
	}
}

func TestMultiPathSenderRoutesFixedPrivateRelayPackets(t *testing.T) {
	packet := make([]byte, 8192)
	var sent []byte
	privatePath := privateRelayUplinkFunc(func(_ context.Context, payload []byte) error {
		sent = append([]byte(nil), payload...)
		return nil
	})
	sender, err := transport.NewMultiPathSender([]transport.MultiPathUplink{
		{Name: "fallback_leo_satellite", BandwidthProfile: "narrowband", PrivateRelay: privatePath},
	}, transport.RetryPolicy{
		MaxAttempts:       1,
		FailureThreshold:  1,
		CircuitOpenPeriod: time.Minute,
		BaseBackoff:       time.Millisecond,
		MaxBackoff:        time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.SendPrivateRelay(context.Background(), packet); err != nil {
		t.Fatalf("SendPrivateRelay() error = %v", err)
	}
	if len(sent) != 8192 {
		t.Fatalf("sent private relay packet length = %d, want 8192", len(sent))
	}
	if err := sender.SendPrivateRelay(context.Background(), []byte("short")); err == nil {
		t.Fatal("SendPrivateRelay accepted a non-fixed-size packet")
	}
}

type testBroadcastUplink struct {
	name  string
	order *[]string
	err   error
}

func (u *testBroadcastUplink) Send(
	_ context.Context,
	_ framing.Envelope,
	_ cryptocore.BroadcastSignature,
) error {
	*u.order = append(*u.order, u.name)
	return u.err
}

type privateRelayUplinkFunc func(context.Context, []byte) error

func (f privateRelayUplinkFunc) SendPrivateRelay(ctx context.Context, packet []byte) error {
	return f(ctx, packet)
}
