package web

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	cryptocore "github.com/william6789123/tacmail/internal/crypto"
	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/provisioning"
	"github.com/william6789123/tacmail/internal/storage"
	testpki "github.com/william6789123/tacmail/internal/testutil/pki"
)

var csrfInputPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

const testLocalPassword = "test-local-admin-password-2026"

func TestInternalErrorEscapesNewlinesInLoggedErrors(t *testing.T) {
	ui, _ := newTestServer(t)
	var output bytes.Buffer
	previousWriter, previousFlags := log.Writer(), log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})

	response := httptest.NewRecorder()
	ui.internalError(response, "test operation", errors.New("bad input\nforged log entry"))
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("internal error status = %d, want %d", response.Code, http.StatusInternalServerError)
	}
	if strings.Contains(output.String(), "\nforged log entry") {
		t.Fatalf("logged error contains an unescaped injected line: %q", output.String())
	}
}

func TestUnauthenticatedDashboardRedirectsToLogin(t *testing.T) {
	ui, _ := newTestServer(t)
	response := serve(t, ui, http.MethodGet, "/broadcasts", "", nil, "")
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login" {
		t.Fatalf("GET /broadcasts = %d, Location %q; want redirect to /login",
			response.Code, response.Header().Get("Location"))
	}
}

func TestFirstUseCreatesLocalAccountAndRejectsTamperedPackage(t *testing.T) {
	store, err := storage.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	bundlePath := filepath.Join(t.TempDir(), "node.resil")
	ui, err := New(Config{Store: store, ProvisioningPath: bundlePath})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	loginPage := serve(t, ui, http.MethodGet, "/login", "", nil, "")
	if loginPage.Code != http.StatusSeeOther || loginPage.Header().Get("Location") != "/register" {
		t.Fatalf("first GET /login = %d, Location %q; want /register",
			loginPage.Code, loginPage.Header().Get("Location"))
	}
	registerPage := serve(t, ui, http.MethodGet, "/register", "", nil, "")
	cookie := registerPage.Result().Cookies()[0]
	registerForm := url.Values{
		"csrf":             {extractCSRF(t, registerPage.Body.String())},
		"username":         {"local-admin"},
		"password":         {testLocalPassword},
		"password_confirm": {testLocalPassword},
	}
	registerResponse := serve(t, ui, http.MethodPost, "/register", registerForm.Encode(),
		cookie, "application/x-www-form-urlencoded")
	if registerResponse.Code != http.StatusSeeOther || registerResponse.Header().Get("Location") != "/setup" {
		t.Fatalf("first account creation = %d, Location %q; want /setup",
			registerResponse.Code, registerResponse.Header().Get("Location"))
	}
	cookie = registerResponse.Result().Cookies()[0]
	setupPage := serve(t, ui, http.MethodGet, "/setup", "", cookie, "")
	if setupPage.Code != http.StatusOK || !strings.Contains(setupPage.Body.String(), "研究原型") {
		t.Fatalf("setup page did not clearly state prototype boundaries")
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("csrf", extractCSRF(t, setupPage.Body.String())); err != nil {
		t.Fatalf("write CSRF field: %v", err)
	}
	if err := writer.WriteField("pin", "123456"); err != nil {
		t.Fatalf("write bundle PIN field: %v", err)
	}
	part, err := writer.CreateFormFile("bundle", "tampered.resil")
	if err != nil {
		t.Fatalf("create upload part: %v", err)
	}
	if _, err := io.WriteString(part, "not-an-authenticated-resil-package"); err != nil {
		t.Fatalf("write upload part: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/setup", &body)
	request.Host = "127.0.0.1"
	request.Header.Set("Origin", "http://127.0.0.1")
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ui.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("POST /setup(tampered file) = %d, want %d", response.Code, http.StatusBadRequest)
	}
	if _, err := os.Stat(bundlePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tampered upload created bundle file: %v", err)
	}
	operator, err := store.GetLocalOperator(context.Background())
	if err != nil || operator.Username != "local-admin" || len(operator.PasswordVerifier) != 32 {
		t.Fatalf("stored first local account = (%+v, %v)", operator, err)
	}
}

func TestStoredIdentityBundleUnlocksThroughWebControlCenter(t *testing.T) {
	_, store := newTestServer(t)
	bundle := makeWebTestBundle(t)
	encrypted, err := provisioning.SealBundle(bundle, []byte("123456"))
	if err != nil {
		t.Fatalf("SealBundle() error = %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "node.resil")
	if err := os.WriteFile(bundlePath, encrypted, 0600); err != nil {
		t.Fatalf("WriteFile(bundle) error = %v", err)
	}
	runtime := &testPrivateRelayRuntime{}
	ui, err := New(Config{Store: store, PrivateRelay: runtime, ProvisioningPath: bundlePath})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	cookie := login(t, ui)
	setupPage := serve(t, ui, http.MethodGet, "/setup", "", cookie, "")
	if setupPage.Code != http.StatusOK ||
		!strings.Contains(setupPage.Body.String(), "解鎖並啟用") ||
		strings.Contains(setupPage.Body.String(), `type="file"`) {
		t.Fatal("stored identity bundle page did not render the unlock-only flow")
	}
	form := url.Values{
		"csrf": {extractCSRF(t, setupPage.Body.String())},
		"pin":  {"123456"},
	}
	response := serve(t, ui, http.MethodPost, "/setup", form.Encode(), cookie, "application/x-www-form-urlencoded")
	if response.Code != http.StatusOK || !runtime.active ||
		!strings.Contains(response.Body.String(), "身分與節點設定已載入") {
		t.Fatalf("POST /setup unlock = %d, active %t; body %s", response.Code, runtime.active, response.Body.String())
	}
	stored, err := os.ReadFile(bundlePath)
	if err != nil || !bytes.Equal(stored, encrypted) {
		t.Fatalf("unlock changed or removed the encrypted identity package: %v", err)
	}
}

func TestFiveIncorrectLocalPasswordsLockForFiveMinutes(t *testing.T) {
	ui, _ := newTestServer(t)
	loginPage := serve(t, ui, http.MethodGet, "/login", "", nil, "")
	cookie := loginPage.Result().Cookies()[0]
	csrf := extractCSRF(t, loginPage.Body.String())
	for attempt := 1; attempt <= 5; attempt++ {
		form := url.Values{
			"csrf":     {csrf},
			"username": {"local-admin"},
			"password": {"wrong-local-password"},
		}
		response := serve(t, ui, http.MethodPost, "/login", form.Encode(), cookie, "application/x-www-form-urlencoded")
		want := http.StatusUnauthorized
		if attempt == 5 {
			want = http.StatusTooManyRequests
		}
		if response.Code != want {
			t.Fatalf("failed login attempt %d = %d, want %d", attempt, response.Code, want)
		}
	}
	form := url.Values{"csrf": {csrf}, "username": {"local-admin"}, "password": {testLocalPassword}}
	response := serve(t, ui, http.MethodPost, "/login", form.Encode(), cookie, "application/x-www-form-urlencoded")
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("login during lockout = %d, want %d", response.Code, http.StatusTooManyRequests)
	}
}

func TestG2GSendIsRejectedUntilRuntimeIsActive(t *testing.T) {
	ui, store := newTestServer(t)
	cookie := login(t, ui)

	page := serve(t, ui, http.MethodGet, "/g2g", "", cookie, "")
	if !strings.Contains(page.Body.String(), "身分與路由尚未啟用") ||
		strings.Contains(page.Body.String(), "後量子加密保護中") {
		t.Fatalf("G2G page did not clearly present the unavailable capability")
	}
	csrf := extractCSRF(t, page.Body.String())
	form := url.Values{"csrf": {csrf}, "message": {"must not be queued"}}
	response := serve(t, ui, http.MethodPost, "/g2g/send", form.Encode(), cookie, "application/x-www-form-urlencoded")
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /g2g/send = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	if !strings.Contains(response.Body.String(), "未送出、未排隊且未保存") {
		t.Fatalf("G2G rejection did not state that the message was not processed")
	}
	count, err := store.CountOutbox(context.Background())
	if err != nil {
		t.Fatalf("CountOutbox() error = %v", err)
	}
	if count != 0 {
		t.Fatalf("outbox count = %d, want 0", count)
	}
}

func TestActiveG2GRuntimeQueuesWithoutEchoingPlaintext(t *testing.T) {
	store, err := storage.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	runtime := &testPrivateRelayRuntime{recipients: []string{"gov-02"}, messageID: "test-message-id", active: true}
	ui, err := New(Config{Store: store, PrivateRelay: runtime})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	cookie := login(t, ui)
	page := serve(t, ui, http.MethodGet, "/g2g", "", cookie, "")
	if !strings.Contains(page.Body.String(), "研究原型功能已啟用") ||
		!strings.Contains(page.Body.String(), "gov-02") {
		t.Fatal("active G2G form did not show the configured recipient")
	}
	form := url.Values{
		"csrf":      {extractCSRF(t, page.Body.String())},
		"recipient": {"gov-02"},
		"message":   {"sensitive plaintext marker"},
	}
	response := serve(t, ui, http.MethodPost, "/g2g/send", form.Encode(), cookie, "application/x-www-form-urlencoded")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), runtime.messageID) {
		t.Fatalf("POST /g2g/send = %d, body %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "sensitive plaintext marker") {
		t.Fatal("G2G response echoed plaintext")
	}
	if runtime.recipient != "gov-02" || runtime.body != "sensitive plaintext marker" {
		t.Fatalf("queued request = (%q, %q)", runtime.recipient, runtime.body)
	}
}

func TestStaticAssetsAreEmbeddedAndOffline(t *testing.T) {
	ui, _ := newTestServer(t)
	for _, path := range []string{"/static/app.css", "/static/app.js"} {
		response := serve(t, ui, http.MethodGet, path, "", nil, "")
		if response.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want %d", path, response.Code, http.StatusOK)
		}
		if strings.Contains(response.Body.String(), "https://") || strings.Contains(response.Body.String(), "http://") {
			t.Errorf("%s contains an external URL", path)
		}
	}
}

func TestStatusShowsCountsWithoutRenderingQueueOrQuarantineContent(t *testing.T) {
	ui, store := newTestServer(t)
	ctx := context.Background()
	msgID := framing.UUID("33333333-3333-4333-8333-333333333333")
	if _, err := store.Enqueue(ctx, msgID, framing.TrackPrivateRelay, []byte("private-payload-marker"), time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}
	if _, err := store.AddQuarantine(ctx, []byte("raw-quarantine-marker"), "test parser failure"); err != nil {
		t.Fatalf("AddQuarantine() error = %v", err)
	}

	cookie := login(t, ui)
	response := serve(t, ui, http.MethodGet, "/status", "", cookie, "")
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("GET /status = %d, want %d", response.Code, http.StatusOK)
	}
	if strings.Contains(body, "private-payload-marker") || strings.Contains(body, "raw-quarantine-marker") {
		t.Fatal("status page rendered queued or quarantined content")
	}
	if strings.Count(body, `class="metric">1</p>`) != 2 {
		t.Fatal("status page did not show both aggregate counts")
	}
}

func TestBroadcastsShowVerifiedPublicMessagesAndCollapseSuperseded(t *testing.T) {
	ui, store := newTestServer(t)
	now := time.Now().UTC()
	first := testEnvelope("11111111-1111-4111-8111-111111111111", 1, now.Add(-time.Hour), now.Add(time.Hour), []byte("<script>alert(1)</script>"))
	if err := store.CommitBroadcast(context.Background(), first); err != nil {
		t.Fatalf("CommitBroadcast(first) error = %v", err)
	}
	firstID := first.MsgID
	second := testEnvelope("22222222-2222-4222-8222-222222222222", 2, now, now.Add(time.Hour), []byte("Updated policy"))
	second.Supersedes = &firstID
	if err := store.CommitBroadcast(context.Background(), second); err != nil {
		t.Fatalf("CommitBroadcast(second) error = %v", err)
	}

	cookie := login(t, ui)
	response := serve(t, ui, http.MethodGet, "/broadcasts", "", cookie, "")
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("GET /broadcasts = %d, want %d", response.Code, http.StatusOK)
	}
	if !strings.Contains(body, "官方已驗證") || !strings.Contains(body, "Updated policy") ||
		!strings.Contains(body, "已被取代") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatalf("broadcast page did not show verified and safely escaped messages")
	}
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatal("broadcast content was rendered as active HTML")
	}
}

func TestUIRejectsNonLoopbackHostAndBind(t *testing.T) {
	ui, _ := newTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/login", nil)
	request.Host = "attacker.example"
	response := httptest.NewRecorder()
	ui.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("request with non-loopback Host = %d, want %d", response.Code, http.StatusForbidden)
	}
	if err := ui.ListenAndServe("0.0.0.0:8080"); !errors.Is(err, ErrNonLoopback) {
		t.Fatalf("ListenAndServe(non-loopback) error = %v, want ErrNonLoopback", err)
	}
}

func TestLoginRequiresCSRFAndSameOrigin(t *testing.T) {
	ui, _ := newTestServer(t)
	loginPage := serve(t, ui, http.MethodGet, "/login", "", nil, "")
	cookie := loginPage.Result().Cookies()[0]
	response := serve(t, ui, http.MethodPost, "/login", "pin=123456", cookie, "application/x-www-form-urlencoded")
	if response.Code != http.StatusForbidden {
		t.Fatalf("login without CSRF token and Origin = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestLoginAcceptsOpaqueOriginOnlyForSameOriginNavigation(t *testing.T) {
	ui, _ := newTestServer(t)
	loginPage := serve(t, ui, http.MethodGet, "/login", "", nil, "")
	csrf := extractCSRF(t, loginPage.Body.String())
	cookie := loginPage.Result().Cookies()[0]
	form := url.Values{"csrf": {csrf}, "username": {"local-admin"}, "password": {testLocalPassword}}
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	request.Host = "127.0.0.1"
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "null")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ui.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("same-origin opaque-Origin login = %d, want redirect; body %s", response.Code, response.Body.String())
	}
}

func TestLogoutInvalidatesTheAuthenticatedSession(t *testing.T) {
	ui, _ := newTestServer(t)
	cookie := login(t, ui)
	page := serve(t, ui, http.MethodGet, "/g2g", "", cookie, "")
	form := url.Values{"csrf": {extractCSRF(t, page.Body.String())}}
	response := serve(t, ui, http.MethodPost, "/logout", form.Encode(), cookie, "application/x-www-form-urlencoded")
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login" {
		t.Fatalf("POST /logout = %d, Location %q; want redirect to /login",
			response.Code, response.Header().Get("Location"))
	}
	clearedCookies := response.Result().Cookies()
	if len(clearedCookies) != 1 || clearedCookies[0].MaxAge >= 0 || !clearedCookies[0].Secure {
		t.Fatal("logout did not expire the secure session cookie")
	}
	protected := serve(t, ui, http.MethodGet, "/status", "", cookie, "")
	if protected.Code != http.StatusSeeOther || protected.Header().Get("Location") != "/login" {
		t.Fatalf("GET /status after logout = %d, Location %q; want redirect to /login",
			protected.Code, protected.Header().Get("Location"))
	}
}

func newTestServer(t *testing.T) (*Server, *storage.Store) {
	t.Helper()
	store, err := storage.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Store.Close() error = %v", err)
		}
	})
	passwordSalt := make([]byte, localSaltSize)
	configSalt := make([]byte, localSaltSize)
	verifier := deriveLocalPassword(testLocalPassword, passwordSalt)
	if err := store.CreateLocalOperator(context.Background(), "local-admin", passwordSalt, verifier, configSalt); err != nil {
		t.Fatalf("CreateLocalOperator() error = %v", err)
	}
	clear(verifier)
	ui, err := New(Config{Store: store})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return ui, store
}

func login(t *testing.T, ui *Server) *http.Cookie {
	t.Helper()
	loginPage := serve(t, ui, http.MethodGet, "/login", "", nil, "")
	if loginPage.Code == http.StatusSeeOther && loginPage.Header().Get("Location") == "/register" {
		registerPage := serve(t, ui, http.MethodGet, "/register", "", nil, "")
		registerCookie := registerPage.Result().Cookies()[0]
		form := url.Values{
			"csrf":             {extractCSRF(t, registerPage.Body.String())},
			"username":         {"local-admin"},
			"password":         {testLocalPassword},
			"password_confirm": {testLocalPassword},
		}
		response := serve(
			t,
			ui,
			http.MethodPost,
			"/register",
			form.Encode(),
			registerCookie,
			"application/x-www-form-urlencoded",
		)
		if response.Code != http.StatusSeeOther {
			t.Fatalf("POST /register = %d, want redirect; body %s", response.Code, response.Body.String())
		}
		return response.Result().Cookies()[0]
	}
	if loginPage.Code != http.StatusOK {
		t.Fatalf("GET /login = %d, want %d", loginPage.Code, http.StatusOK)
	}
	csrf := extractCSRF(t, loginPage.Body.String())
	cookies := loginPage.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("GET /login returned %d cookies, want 1", len(cookies))
	}
	form := url.Values{"csrf": {csrf}, "username": {"local-admin"}, "password": {testLocalPassword}}
	response := serve(t, ui, http.MethodPost, "/login", form.Encode(), cookies[0], "application/x-www-form-urlencoded")
	if response.Code != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, want redirect; body %s", response.Code, response.Body.String())
	}
	authenticatedCookies := response.Result().Cookies()
	if len(authenticatedCookies) != 1 {
		t.Fatalf("successful login returned %d cookies, want 1", len(authenticatedCookies))
	}
	authenticatedCookie := authenticatedCookies[0]
	if !authenticatedCookie.HttpOnly || !authenticatedCookie.Secure ||
		authenticatedCookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("session cookie is missing HttpOnly, Secure, or SameSite=Strict protection")
	}
	return authenticatedCookie
}

func serve(t *testing.T, ui *Server, method, path, body string, cookie *http.Cookie, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Host = "127.0.0.1"
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if method == http.MethodPost {
		request.Header.Set("Origin", "http://127.0.0.1")
	}
	if cookie != nil {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	ui.ServeHTTP(response, request)
	return response
}

func extractCSRF(t *testing.T, body string) string {
	t.Helper()
	match := csrfInputPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatal("page did not contain a CSRF token")
	}
	return match[1]
}

func makeWebTestBundle(t *testing.T) provisioning.BundleV2 {
	t.Helper()
	chain, err := testpki.GenerateChain(testpki.Options{})
	if err != nil {
		t.Fatalf("GenerateChain() error = %v", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(chain.LeafPrivateKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey() error = %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.LeafCertificate.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	caBundle := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.RootCertificate.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.IntermediateCertificate.Raw})...,
	)
	identity, publicKey, fingerprint, err := provisioning.GeneratePQCIdentity()
	if err != nil {
		t.Fatalf("GeneratePQCIdentity() error = %v", err)
	}
	localMixnetKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Generate local Mixnet key: %v", err)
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
			t.Fatalf("Generate remote Mixnet key: %v", err)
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
			AllowedSuites:           []string{string(cryptocore.SuiteV1ClassicalSMIME), string(cryptocore.SuiteV2HybridPQC)},
			ClockSkewSeconds:        120,
			DefaultCoverTrafficMode: "standard",
		},
		Uplinks: []provisioning.Uplink{{
			ID: "primary", Address: "relay.invalid:465", Transport: "smtps-465", RouteDomain: "routes.invalid",
		}},
	}
}

func testEnvelope(id framing.UUID, sequence uint64, created, expires time.Time, body []byte) framing.Envelope {
	return framing.Envelope{
		MsgID:         id,
		ThreadID:      "public-policy",
		Track:         framing.TrackPublicBroadcast,
		CipherSuiteID: framing.CipherSuiteV1ClassicalSMIME,
		Seq:           sequence,
		CreatedAt:     created,
		ExpiresAt:     expires,
		SenderID:      "test-authority",
		Body:          body,
	}
}

type testPrivateRelayRuntime struct {
	recipients []string
	messageID  string
	recipient  string
	body       string
	active     bool
}

func (r *testPrivateRelayRuntime) Active() bool { return r.active }

func (r *testPrivateRelayRuntime) Recipients() []string { return r.recipients }

func (r *testPrivateRelayRuntime) ForwardFailures() uint64 { return 0 }

func (r *testPrivateRelayRuntime) Activate(provisioning.BundleV2) error {
	r.active = true
	return nil
}

func (r *testPrivateRelayRuntime) QueueG2G(_ context.Context, recipient string, body []byte) (string, error) {
	r.recipient = recipient
	r.body = string(body)
	return r.messageID, nil
}
