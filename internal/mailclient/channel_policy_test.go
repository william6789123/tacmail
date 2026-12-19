package mailclient

import (
	"errors"
	"testing"
)

func TestChannelPolicyValidatesPerTrackProtectionWithoutDowngrade(t *testing.T) {
	tests := []struct {
		name    string
		policy  ChannelPolicy
		wantErr bool
	}{
		{
			name:   "default Mixnet Hybrid policy",
			policy: DefaultChannelPolicy(),
		},
		{
			name: "external mailbox CMS policy",
			policy: ChannelPolicy{
				G2GDelivery:    G2GDeliveryMailbox,
				G2GProtection:  PrivateTunnelCMS,
				BroadcastSMIME: BroadcastHybridClearSigned,
			},
		},
		{
			name: "CMS wrapping is not valid for Mixnet",
			policy: ChannelPolicy{
				G2GDelivery:    G2GDeliveryMixnet,
				G2GProtection:  PrivateTunnelCMS,
				BroadcastSMIME: BroadcastHybridClearSigned,
			},
			wantErr: true,
		},
		{
			name: "classical broadcast downgrade is rejected",
			policy: ChannelPolicy{
				G2GDelivery:    G2GDeliveryMixnet,
				G2GProtection:  PrivateTunnelHybridOnly,
				BroadcastSMIME: "classical-clear-signed",
			},
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.policy.Validate()
			if test.wantErr {
				if !errors.Is(err, ErrInvalidChannelPolicy) {
					t.Fatalf("Validate() error = %v, want ErrInvalidChannelPolicy", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
}
