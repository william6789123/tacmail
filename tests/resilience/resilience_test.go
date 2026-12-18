package resilience_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	appcore "github.com/william6789123/tacmail/internal/app"
	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/storage"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
	"github.com/william6789123/tacmail/internal/transport"
)

const (
	relayName       = "broadcast-smtp"
	relayListen     = "0.0.0.0:587"
	receiverAddress = "announcements@example.test"
	messageCount    = 20
)

func TestPublicBroadcastRecoversThroughDegradedRelay(t *testing.T) {
	apiURL := strings.TrimRight(strings.TrimSpace(os.Getenv("TOXIPROXY_API_URL")), "/")
	if apiURL == "" {
		t.Skip("run through tests/resilience/docker-compose.yml to enable Toxiproxy")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Minute)
	defer cancel()

	store, processor, provider := newProcessor(t, ctx)
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()

	serverCertificate, roots := newServerCertificate(t)
	server, err := transport.NewBroadcastSMTPServer(transport.BroadcastReceiverConfig{
		Domain:          "resilience.local",
		Recipient:       receiverAddress,
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{serverCertificate}},
		MaxMessageBytes: 1 << 20,
		ReadTimeout:     15 * time.Second,
		WriteTimeout:    15 * time.Second,
		Processor:       processor,
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "0.0.0.0:2587")
	if err != nil {
		t.Fatal(err)
	}
	serverResult := make(chan error, 1)
	go func() {
		serverResult <- server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-serverResult; err != nil {
			t.Errorf("SMTP server: %v", err)
		}
	})

	client := &http.Client{Timeout: 3 * time.Second}
	waitForToxiproxy(t, ctx, client, apiURL)
	createProxy(t, ctx, client, apiURL)
	addToxic(t, ctx, client, apiURL, "loss-up", "packet_loss", "upstream", 0.3, map[string]any{
		"loss_rate":   0.3,
		"correlation": 0.0,
	})
	addToxic(t, ctx, client, apiURL, "loss-down", "packet_loss", "downstream", 0.3, map[string]any{
		"loss_rate":   0.3,
		"correlation": 0.0,
	})
	addToxic(t, ctx, client, apiURL, "latency-up", "latency", "upstream", 0.1, map[string]any{
		"latency": 500,
		"jitter":  0,
	})
	addToxic(t, ctx, client, apiURL, "latency-down", "latency", "downstream", 0.1, map[string]any{
		"latency": 500,
		"jitter":  0,
	})

	_, dkimKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := transport.NewBroadcastSender(transport.BroadcastSMTPConfig{
		RelayAddress:    "toxiproxy:587",
		TLSMode:         transport.TLSStartTLS,
		TLSConfig:       &tls.Config{RootCAs: roots, ServerName: "toxiproxy"},
		ClientName:      "resilience.local",
		From:            "policy@example.test",
		Recipient:       receiverAddress,
		Subject:         "Public resilience drill",
		MessageIDDomain: "example.test",
		DKIMDomain:      "example.test",
		DKIMSelector:    "resilience",
		DKIMSigner:      dkimKey,
		DialTimeout:     3 * time.Second,
		WriteTimeout:    10 * time.Second,
		MaxMessageBytes: 1 << 20,
	}, provider)
	if err != nil {
		t.Fatal(err)
	}

	envelopes := make([]framing.Envelope, messageCount)
	signatures := make([]cryptocore.BroadcastSignature, messageCount)
	for i := range envelopes {
		envelopes[i], signatures[i] = signEnvelope(t, provider, i+1)
	}

	setProxyEnabled(t, ctx, client, apiURL, false)
	if err := sender.Send(ctx, envelopes[0], signatures[0]); err == nil {
		t.Fatal("send succeeded while the SMTP proxy was disabled")
	}
	setProxyEnabled(t, ctx, client, apiURL, true)

	for i := range envelopes {
		if i == messageCount/2 {
			setProxyEnabled(t, ctx, client, apiURL, false)
			if err := sender.Send(ctx, envelopes[i], signatures[i]); err == nil {
				t.Fatalf("send %d succeeded during the simulated outage", i+1)
			}
			setProxyEnabled(t, ctx, client, apiURL, true)
		}
		sendUntilStored(t, ctx, sender, store, envelopes[i], signatures[i])
	}

	messages, err := store.ListMessages(ctx, messageCount+1)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != messageCount {
		t.Fatalf("stored messages = %d, want %d", len(messages), messageCount)
	}

	for _, toxic := range []string{"loss-up", "loss-down", "latency-up", "latency-down"} {
		deleteToxic(t, ctx, client, apiURL, toxic)
	}
	if err := sender.Send(ctx, envelopes[0], signatures[0]); err == nil {
		t.Fatal("duplicate message send succeeded")
	}
	messages, err = store.ListMessages(ctx, messageCount+1)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != messageCount {
		t.Fatalf("stored messages after duplicate = %d, want %d", len(messages), messageCount)
	}
}

func sendUntilStored(
	t *testing.T,
	ctx context.Context,
	sender *transport.BroadcastSender,
	store *storage.Store,
	envelope framing.Envelope,
	signature cryptocore.BroadcastSignature,
) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for attempt := 1; attempt <= 40 && time.Now().Before(deadline); attempt++ {
		seen, err := store.HasSeenMessage(ctx, envelope.MsgID)
		if err != nil {
			t.Fatalf("check message %s: %v", envelope.MsgID, err)
		}
		if seen {
			return
		}
		sendCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		err = sender.Send(sendCtx, envelope, signature)
		cancel()
		if err != nil {
			t.Logf("message %s send attempt %d failed; retrying", envelope.MsgID, attempt)
		}
		time.Sleep(200 * time.Millisecond)
	}
	seen, err := store.HasSeenMessage(ctx, envelope.MsgID)
	if err != nil {
		t.Fatalf("check final message state: %v", err)
	}
	if !seen {
		t.Fatalf("message %s was not stored after retry attempts", envelope.MsgID)
	}
}

func newProcessor(t *testing.T, ctx context.Context) (*storage.Store, *appcore.Processor, *cryptocore.ClassicalProvider) {
	t.Helper()
	chain, err := testpki.GenerateChain(testpki.Options{Now: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	offlinePKI, err := cryptocore.NewOfflinePKI(cryptocore.OfflinePKIConfig{
		Roots:         []*x509.Certificate{chain.RootCertificate},
		Intermediates: []*x509.Certificate{chain.IntermediateCertificate},
		CRLs:          []*x509.RevocationList{chain.RootCRL, chain.IntermediateCRL},
	})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := cryptocore.NewTrustStore(offlinePKI)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := cryptocore.NewClassicalProvider(chain.ClassicalIdentity(), trust, cryptocore.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	processor, err := appcore.NewProcessor(
		store,
		map[cryptocore.CipherSuiteID]cryptocore.CryptoProvider{provider.CipherSuite(): provider},
		cryptocore.Policy{},
	)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	return store, processor, provider
}

func signEnvelope(
	t *testing.T,
	provider *cryptocore.ClassicalProvider,
	sequence int,
) (framing.Envelope, cryptocore.BroadcastSignature) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	envelope := framing.Envelope{
		MsgID:         framing.UUID(fmt.Sprintf("6ba7b810-9dad-4d7b-8000-%012d", sequence)),
		ThreadID:      "public-resilience-drill",
		Track:         framing.TrackPublicBroadcast,
		CipherSuiteID: framing.CipherSuiteV1ClassicalSMIME,
		Seq:           uint64(sequence),
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
		SenderID:      "public-authority",
		Body:          []byte(fmt.Sprintf("Public test announcement %d", sequence)),
	}
	signingBytes, err := envelope.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := provider.SignBroadcast(signingBytes)
	if err != nil {
		t.Fatal(err)
	}
	return envelope, signature
}

func newServerCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "toxiproxy"},
		DNSNames:              []string{"toxiproxy"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privateKey,
		Leaf:        certificate,
	}, roots
}

func waitForToxiproxy(t *testing.T, ctx context.Context, client *http.Client, apiURL string) {
	t.Helper()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+"/version", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, requestErr := client.Do(request)
		if requestErr == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("Toxiproxy API did not become ready: %v", ctx.Err())
		case <-ticker.C:
		}
	}
}

func createProxy(t *testing.T, ctx context.Context, client *http.Client, apiURL string) {
	t.Helper()
	requestJSON(t, ctx, client, http.MethodPost, apiURL+"/proxies", map[string]any{
		"name":     relayName,
		"listen":   relayListen,
		"upstream": "resilience:2587",
		"enabled":  true,
	}, http.StatusCreated)
}

func addToxic(
	t *testing.T,
	ctx context.Context,
	client *http.Client,
	apiURL string,
	name, kind, stream string,
	toxicity float64,
	attributes map[string]any,
) {
	t.Helper()
	requestJSON(t, ctx, client, http.MethodPost, apiURL+"/proxies/"+relayName+"/toxics", map[string]any{
		"name":       name,
		"type":       kind,
		"stream":     stream,
		"toxicity":   toxicity,
		"attributes": attributes,
	}, http.StatusOK)
}

func setProxyEnabled(
	t *testing.T,
	ctx context.Context,
	client *http.Client,
	apiURL string,
	enabled bool,
) {
	t.Helper()
	requestJSON(t, ctx, client, http.MethodPatch, apiURL+"/proxies/"+relayName, map[string]any{
		"enabled": enabled,
	}, http.StatusOK)
}

func deleteToxic(t *testing.T, ctx context.Context, client *http.Client, apiURL, name string) {
	t.Helper()
	requestJSON(
		t,
		ctx,
		client,
		http.MethodDelete,
		apiURL+"/proxies/"+relayName+"/toxics/"+name,
		nil,
		http.StatusNoContent,
	)
}

func requestJSON(
	t *testing.T,
	ctx context.Context,
	client *http.Client,
	method, endpoint string,
	value any,
	wantStatus int,
) {
	t.Helper()
	var body io.Reader
	if value != nil {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		t.Fatal(err)
	}
	if value != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Toxiproxy API %s %s: %v", method, endpoint, err)
	}
	defer response.Body.Close()
	if response.StatusCode != wantStatus {
		responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
		if readErr != nil {
			t.Fatalf("read Toxiproxy API error response: %v", readErr)
		}
		t.Fatalf("Toxiproxy API %s %s returned %d, want %d: %s",
			method, endpoint, response.StatusCode, wantStatus, strings.TrimSpace(string(responseBody)))
	}
}
