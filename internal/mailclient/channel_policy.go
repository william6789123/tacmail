package mailclient

import (
	"errors"
	"fmt"
)

type G2GDeliveryMode string

const (
	G2GDeliveryMixnet  G2GDeliveryMode = "mixnet"
	G2GDeliveryMailbox G2GDeliveryMode = "mailbox"
)

type PrivateTunnelProtection string

const (
	PrivateTunnelHybridOnly PrivateTunnelProtection = "hybrid-only"
	PrivateTunnelCMS        PrivateTunnelProtection = "cms-smime"
)

type BroadcastSMIMEFormat string

const (
	BroadcastHybridClearSigned BroadcastSMIMEFormat = "hybrid-clear-signed"
)

var ErrInvalidChannelPolicy = errors.New("mailclient: invalid channel policy")

type ChannelPolicy struct {
	G2GDelivery    G2GDeliveryMode         `json:"g2g_delivery"`
	G2GProtection  PrivateTunnelProtection `json:"g2g_protection"`
	BroadcastSMIME BroadcastSMIMEFormat    `json:"broadcast_smime"`
}

func DefaultChannelPolicy() ChannelPolicy {
	return ChannelPolicy{
		G2GDelivery:    G2GDeliveryMixnet,
		G2GProtection:  PrivateTunnelHybridOnly,
		BroadcastSMIME: BroadcastHybridClearSigned,
	}
}

func (p ChannelPolicy) Validate() error {
	if p.G2GDelivery != G2GDeliveryMixnet && p.G2GDelivery != G2GDeliveryMailbox {
		return fmt.Errorf("%w: unsupported G2G delivery mode", ErrInvalidChannelPolicy)
	}
	if p.G2GProtection != PrivateTunnelHybridOnly && p.G2GProtection != PrivateTunnelCMS {
		return fmt.Errorf("%w: unsupported private tunnel protection", ErrInvalidChannelPolicy)
	}
	if p.G2GDelivery == G2GDeliveryMixnet && p.G2GProtection != PrivateTunnelHybridOnly {
		return fmt.Errorf("%w: CMS/S/MIME wrapping is only available for mailbox delivery", ErrInvalidChannelPolicy)
	}
	if p.BroadcastSMIME != BroadcastHybridClearSigned {
		return fmt.Errorf("%w: bundle policy requires Hybrid clear-signed S/MIME for broadcasts", ErrInvalidChannelPolicy)
	}
	return nil
}
