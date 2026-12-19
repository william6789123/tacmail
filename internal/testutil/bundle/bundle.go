package bundle

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/provisioning"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

func Runtime(options testpki.Options) (provisioning.BundleV2, error) {
	chain, err := testpki.GenerateChain(options)
	if err != nil {
		return provisioning.BundleV2{}, fmt.Errorf("generate test PKI: %w", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(chain.LeafPrivateKey)
	if err != nil {
		return provisioning.BundleV2{}, fmt.Errorf("marshal test identity key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.LeafCertificate.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	caBundle := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.RootCertificate.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.IntermediateCertificate.Raw})...,
	)
	identity, publicKey, fingerprint, err := provisioning.GeneratePQCIdentity()
	if err != nil {
		return provisioning.BundleV2{}, fmt.Errorf("generate test PQC identity: %w", err)
	}
	localMixnetKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return provisioning.BundleV2{}, fmt.Errorf("generate local test Mixnet key: %w", err)
	}
	nodes := []provisioning.MixNode{{
		NodeID:          "gov-01",
		Address:         "gov-01.invalid:465",
		Recipient:       "relay-gov-01@routes.invalid",
		X25519PublicB64: base64.StdEncoding.EncodeToString(localMixnetKey.PublicKey().Bytes()),
	}}
	for index := 1; index <= 3; index++ {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return provisioning.BundleV2{}, fmt.Errorf("generate test Mixnet key: %w", err)
		}
		nodes = append(nodes, provisioning.MixNode{
			NodeID:          fmt.Sprintf("mix-%d", index),
			Address:         fmt.Sprintf("mix-%d.invalid:465", index),
			Recipient:       fmt.Sprintf("relay-mix-%d@routes.invalid", index),
			X25519PublicB64: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		})
	}
	return provisioning.BundleV2{
		Version: provisioning.BundleVersion,
		NodeID:  "gov-01",
		Classical: provisioning.ClassicalBundle{
			UserCertPEM:   string(certPEM),
			UserKeyPEM:    string(keyPEM),
			CABundlePEM:   string(caBundle),
			InitialCRLPEM: string(chain.CRLPEM()),
		},
		PQCIdentity:      identity,
		MixnetPrivateB64: base64.StdEncoding.EncodeToString(localMixnetKey.Bytes()),
		TrustStore: []provisioning.TrustEntry{{
			NodeID:        "gov-02",
			Fingerprint:   fingerprint,
			PublicKey:     publicKey,
			SignerCertPEM: string(certPEM),
		}},
		MixnetDirectory: provisioning.MixnetDirectory{
			Nodes: nodes,
			DeadDrops: []provisioning.Endpoint{
				{NodeID: "gov-01", URL: "smtps://gov-01.invalid:465/dead-drop", Recipient: "gov-01-drop@routes.invalid"},
				{NodeID: "gov-02", URL: "smtps://gov-02.invalid:465/dead-drop", Recipient: "gov-02-drop@routes.invalid"},
			},
		},
		Policy: provisioning.BundlePolicy{
			MinCipherSuite:          string(cryptocore.SuiteV2HybridPQC),
			AllowedSuites:           []string{string(cryptocore.SuiteV2HybridPQC)},
			ClockSkewSeconds:        120,
			DefaultCoverTrafficMode: "standard",
		},
		Uplinks: []provisioning.Uplink{{
			ID: "primary", Address: "relay.invalid:465", Transport: "smtps-465", RouteDomain: "routes.invalid",
		}},
	}, nil
}
