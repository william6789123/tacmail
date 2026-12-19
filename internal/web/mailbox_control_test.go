package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/william6789123/tacmail/internal/mailclient"
	"github.com/william6789123/tacmail/internal/storage"
)

func TestMailboxControlSavesEncryptedAccountsAndRunsSendReceiveActions(t *testing.T) {
	store, err := storage.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	privateRuntime := &testPrivateRelayRuntime{active: true}
	mailRuntime := &testMailboxRuntime{
		testID: "44444444-4444-4444-8444-444444444444",
		status: mailclient.WorkerStatus{Running: true},
	}
	ui, err := New(Config{Store: store, PrivateRelay: privateRuntime, Mailboxes: mailRuntime})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	cookie := login(t, ui)
	page := serve(t, ui, http.MethodGet, "/mailboxes", "", cookie, "")
	if page.Code != http.StatusOK ||
		!strings.Contains(page.Body.String(), "新增備援信箱") ||
		!strings.Contains(page.Body.String(), "G2G 匿名軌道傳輸方式") ||
		!strings.Contains(page.Body.String(), "CMS/S/MIME enveloped-data") ||
		!strings.Contains(page.Body.String(), "Hybrid PQC clear-signed S/MIME") {
		t.Fatalf("GET /mailboxes = %d; account form not rendered", page.Code)
	}
	form := url.Values{
		"csrf":                 {extractCSRF(t, page.Body.String())},
		"account_id":           {"primary_gmail", "backup_outlook"},
		"email_address":        {"primary@example.test", "backup@example.test"},
		"smtp_host_port":       {"smtp-primary.example.test:465", "smtp-backup.example.test:587"},
		"smtp_mode":            {"implicit", "starttls"},
		"imap_host_port":       {"imap-primary.example.test:993", "imap-backup.example.test:993"},
		"imap_mailbox":         {"INBOX", "Shared/Inbox"},
		"username":             {"primary-user", "backup-user"},
		"password":             {"primary-app-password", "backup-app-password"},
		"dial_timeout_seconds": {"12", "20"},
		"daily_quota_limit":    {"500", "300"},
		"g2g_delivery_mode":    {string(mailclient.G2GDeliveryMixnet)},
		"g2g_protection":       {string(mailclient.PrivateTunnelHybridOnly)},
		"broadcast_smime":      {string(mailclient.BroadcastHybridClearSigned)},
		"current_password":     {testLocalPassword},
	}
	response := serve(t, ui, http.MethodPost, "/mailboxes/save", form.Encode(), cookie, "application/x-www-form-urlencoded")
	if response.Code != http.StatusSeeOther || len(mailRuntime.accounts) != 2 {
		t.Fatalf("POST /mailboxes/save = %d, configured accounts %d; body %s",
			response.Code, len(mailRuntime.accounts), response.Body.String())
	}
	if mailRuntime.accounts[0].ID != "primary_gmail" ||
		mailRuntime.accounts[1].SMTPMode != mailclient.TLSStartTLS ||
		mailRuntime.policy.G2GDelivery != mailclient.G2GDeliveryMixnet {
		t.Fatalf("configured account order or TLS mode is incorrect")
	}
	encrypted, found, err := store.GetLocalSetting(context.Background(), mailboxConfigSettingKey)
	if err != nil || !found {
		t.Fatalf("GetLocalSetting(mailbox config) = (%t, %v)", found, err)
	}
	if strings.Contains(string(encrypted), "primary-app-password") ||
		strings.Contains(string(encrypted), "backup-app-password") {
		t.Fatal("mailbox App Password was stored without encryption")
	}
	page = serve(t, ui, http.MethodGet, "/mailboxes", "", cookie, "")
	if strings.Contains(page.Body.String(), "primary-app-password") ||
		strings.Contains(page.Body.String(), "backup-app-password") ||
		!strings.Contains(page.Body.String(), "primary@example.test") ||
		!strings.Contains(page.Body.String(), "待寄件／重試") {
		t.Fatal("mailbox page exposed a secret or omitted account and queue status")
	}
	restartedRuntime := &testMailboxRuntime{}
	restartedUI, err := New(Config{
		Store:        store,
		PrivateRelay: privateRuntime,
		Mailboxes:    restartedRuntime,
	})
	if err != nil {
		t.Fatalf("New(restarted UI) error = %v", err)
	}
	login(t, restartedUI)
	if len(restartedRuntime.accounts) != 2 ||
		restartedRuntime.policy.G2GDelivery != mailclient.G2GDeliveryMixnet ||
		restartedRuntime.accounts[0].Password != "primary-app-password" {
		t.Fatal("login did not unlock and restore the encrypted mailbox configuration")
	}

	testForm := url.Values{
		"csrf":       {extractCSRF(t, page.Body.String())},
		"account_id": {"primary_gmail"},
	}
	testResponse := serve(t, ui, http.MethodPost, "/mailboxes/test", testForm.Encode(), cookie, "application/x-www-form-urlencoded")
	if testResponse.Code != http.StatusSeeOther ||
		!strings.Contains(testResponse.Header().Get("Location"), mailRuntime.testID) ||
		mailRuntime.queuedTests != 1 {
		t.Fatalf("POST /mailboxes/test = %d, location %q, queue calls %d",
			testResponse.Code, testResponse.Header().Get("Location"), mailRuntime.queuedTests)
	}
	pollForm := url.Values{"csrf": {extractCSRF(t, page.Body.String())}}
	pollResponse := serve(t, ui, http.MethodPost, "/mailboxes/poll", pollForm.Encode(), cookie, "application/x-www-form-urlencoded")
	if pollResponse.Code != http.StatusSeeOther || mailRuntime.polls != 1 {
		t.Fatalf("POST /mailboxes/poll = %d, poll calls %d", pollResponse.Code, mailRuntime.polls)
	}
}

func TestMailboxPrivateTrackRequiresMetadataExposureConfirmation(t *testing.T) {
	store, err := storage.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mailRuntime := &testMailboxRuntime{}
	ui, err := New(Config{
		Store:        store,
		PrivateRelay: &testPrivateRelayRuntime{active: true},
		Mailboxes:    mailRuntime,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	cookie := login(t, ui)
	page := serve(t, ui, http.MethodGet, "/mailboxes", "", cookie, "")
	form := singleMailboxForm(t, page.Body.String())
	form.Set("g2g_delivery_mode", string(mailclient.G2GDeliveryMailbox))
	response := serve(t, ui, http.MethodPost, "/mailboxes/save", form.Encode(), cookie, "application/x-www-form-urlencoded")
	if response.Code != http.StatusBadRequest || mailRuntime.configureCalls != 0 {
		t.Fatalf("unconfirmed private mail config = (%d, configure calls %d)",
			response.Code, mailRuntime.configureCalls)
	}
}

func TestG2GMailboxSelectionUsesMailboxQueueAndWarnsAboutMetadata(t *testing.T) {
	ui, store := newTestServer(t)
	mailRuntime := &testMailboxRuntime{testID: "55555555-5555-4555-8555-555555555555"}
	privateRuntime := &testPrivateRelayRuntime{
		recipients: []string{"gov-02"},
		messageID:  "mixnet-message-id",
		active:     true,
	}
	ui, err := New(Config{
		Store:        store,
		PrivateRelay: privateRuntime,
		Mailboxes:    mailRuntime,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	ui.setCachedMailboxConfig(nil, mailclient.ChannelPolicy{
		G2GDelivery:    mailclient.G2GDeliveryMailbox,
		G2GProtection:  mailclient.PrivateTunnelCMS,
		BroadcastSMIME: mailclient.BroadcastHybridClearSigned,
	})
	cookie := login(t, ui)
	page := serve(t, ui, http.MethodGet, "/g2g", "", cookie, "")
	if !strings.Contains(page.Body.String(), "服務商可看見收發地址") ||
		strings.Contains(page.Body.String(), "不透過已設定的 Gmail") {
		t.Fatal("external-mail G2G page did not make provider metadata visibility clear")
	}
	form := url.Values{
		"csrf":      {extractCSRF(t, page.Body.String())},
		"recipient": {"gov-02"},
		"message":   {"test payload"},
	}
	response := serve(t, ui, http.MethodPost, "/g2g/send", form.Encode(), cookie, "application/x-www-form-urlencoded")
	if response.Code != http.StatusOK || mailRuntime.g2gCalls != 1 ||
		mailRuntime.lastProtection != mailclient.PrivateTunnelCMS ||
		privateRuntime.recipient != "" {
		t.Fatalf("G2G external-mail routing = (%d, %d calls, %v, relay recipient %q)",
			response.Code, mailRuntime.g2gCalls, mailRuntime.lastProtection, privateRuntime.recipient)
	}
}

func singleMailboxForm(t *testing.T, body string) url.Values {
	t.Helper()
	return url.Values{
		"csrf":                 {extractCSRF(t, body)},
		"account_id":           {"primary"},
		"email_address":        {"primary@example.test"},
		"smtp_host_port":       {"smtp.example.test:465"},
		"smtp_mode":            {"implicit"},
		"imap_host_port":       {"imap.example.test:993"},
		"imap_mailbox":         {"INBOX"},
		"username":             {"mail-user"},
		"password":             {"mail-app-password"},
		"dial_timeout_seconds": {"10"},
		"daily_quota_limit":    {"100"},
		"g2g_delivery_mode":    {string(mailclient.G2GDeliveryMixnet)},
		"g2g_protection":       {string(mailclient.PrivateTunnelHybridOnly)},
		"broadcast_smime":      {string(mailclient.BroadcastHybridClearSigned)},
		"current_password":     {testLocalPassword},
	}
}

type testMailboxRuntime struct {
	accounts       []mailclient.Account
	policy         mailclient.ChannelPolicy
	configureCalls int
	queuedTests    int
	polls          int
	testID         string
	status         mailclient.WorkerStatus
	g2gCalls       int
	lastProtection mailclient.PrivateTunnelProtection
}

func (r *testMailboxRuntime) ConfigureMailboxes(accounts []mailclient.Account, policy mailclient.ChannelPolicy) error {
	r.accounts = append([]mailclient.Account(nil), accounts...)
	r.policy = policy
	r.configureCalls++
	r.status.AccountCount = len(accounts)
	return nil
}

func (r *testMailboxRuntime) QueueMailboxTest(context.Context, string) (string, error) {
	r.queuedTests++
	return r.testID, nil
}

func (r *testMailboxRuntime) PollMailbox(context.Context) error {
	r.polls++
	return nil
}

func (r *testMailboxRuntime) QueueG2GMail(
	_ context.Context,
	_ string,
	_ []byte,
	protection mailclient.PrivateTunnelProtection,
) (string, error) {
	r.g2gCalls++
	r.lastProtection = protection
	return r.testID, nil
}

func (r *testMailboxRuntime) MailboxWorkerStatus() mailclient.WorkerStatus {
	return r.status
}

func (*testMailboxRuntime) SupportsCMSMail() bool { return true }
