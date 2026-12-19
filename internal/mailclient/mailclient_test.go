package mailclient

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/william6789123/tacmail/internal/framing"
	"github.com/william6789123/tacmail/internal/storage"
)

func TestAccountValidationRequiresVerifiedSMTPModeAndAppPassword(t *testing.T) {
	tests := []struct {
		name    string
		account Account
	}{
		{
			name:    "plaintext SMTP port",
			account: testAccount("primary", "smtp.example.test:25", TLSImplicit),
		},
		{
			name:    "TLS mode does not match port",
			account: testAccount("primary", "smtp.example.test:465", TLSStartTLS),
		},
		{
			name: "missing application password",
			account: func() Account {
				account := testAccount("primary", "smtp.example.test:465", TLSImplicit)
				account.Password = ""
				return account
			}(),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewMultiAccountManager([]Account{test.account}, nil, ManagerOptions{}); !errors.Is(err, ErrInvalidAccount) {
				t.Fatalf("NewMultiAccountManager() error = %v, want ErrInvalidAccount", err)
			}
		})
	}
}

func TestManagerCircuitAndPersistentDailyQuotaFailOverInOrder(t *testing.T) {
	store := openMailTestStore(t)
	accountA := testAccount("primary_gmail", "smtp-primary.test:465", TLSImplicit)
	accountB := testAccount("backup_outlook", "smtp-backup.test:587", TLSStartTLS)
	accountB.DailyQuotaLimit = 2
	var primaryAttempts, backupAttempts int
	smtp := SMTPTransportFunc(func(
		_ context.Context,
		account Account,
		_ string,
		_ []string,
		_ []byte,
	) error {
		switch account.ID {
		case accountA.ID:
			primaryAttempts++
			return ErrAuthentication
		case accountB.ID:
			backupAttempts++
			return nil
		default:
			t.Fatalf("unexpected SMTP account identifier")
			return nil
		}
	})
	manager, err := NewMultiAccountManager(
		[]Account{accountA, accountB},
		smtp,
		ManagerOptions{DailyQuotaStore: store, CircuitOpenFor: time.Hour},
	)
	if err != nil {
		t.Fatalf("NewMultiAccountManager() error = %v", err)
	}
	raw := validPublicMail()
	for attempt := 0; attempt < 2; attempt++ {
		if err := manager.SendMail(context.Background(), framing.TrackPublicBroadcast, raw); err != nil {
			t.Fatalf("SendMail(attempt %d) error = %v", attempt+1, err)
		}
	}
	if primaryAttempts != 1 || backupAttempts != 2 {
		t.Fatalf("SMTP attempts = (%d, %d), want (1, 2)", primaryAttempts, backupAttempts)
	}

	restartedManager, err := NewMultiAccountManager(
		[]Account{accountA, accountB},
		smtp,
		ManagerOptions{DailyQuotaStore: store, CircuitOpenFor: time.Hour},
	)
	if err != nil {
		t.Fatalf("NewMultiAccountManager(restarted) error = %v", err)
	}
	if err := restartedManager.SendMail(context.Background(), framing.TrackPublicBroadcast, raw); !errors.Is(err, ErrNoHealthyAccount) {
		t.Fatalf("SendMail(after persisted quota) error = %v, want ErrNoHealthyAccount", err)
	}
	if backupAttempts != 2 {
		t.Fatalf("backup SMTP attempts after daily quota = %d, want 2", backupAttempts)
	}
}

func TestSenderRetriesAndQuarantinesMalformedMail(t *testing.T) {
	store := openMailTestStore(t)
	account := testAccount("primary", "smtp-primary.test:465", TLSImplicit)
	attempts := 0
	var messageIDs []string
	manager, err := NewMultiAccountManager(
		[]Account{account},
		SMTPTransportFunc(func(
			_ context.Context,
			_ Account,
			_ string,
			_ []string,
			message []byte,
		) error {
			attempts++
			parsed, err := mail.ReadMessage(strings.NewReader(string(message)))
			if err != nil {
				t.Errorf("mail.ReadMessage() error = %v", err)
			} else {
				messageIDs = append(messageIDs, parsed.Header.Get("Message-ID"))
			}
			if attempts == 1 {
				return errors.New("temporary upstream failure")
			}
			return nil
		}),
		ManagerOptions{DailyQuotaStore: store, CircuitOpenFor: time.Nanosecond},
	)
	if err != nil {
		t.Fatalf("NewMultiAccountManager() error = %v", err)
	}
	now := time.Now().UTC()
	validID := framing.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	queueID, err := store.EnqueueMail(
		context.Background(),
		validID,
		framing.TrackPublicBroadcast,
		validPublicMail(),
		now,
	)
	if err != nil {
		t.Fatalf("EnqueueMail(valid) error = %v", err)
	}
	invalidID := framing.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
	invalidQueueID, err := store.EnqueueMail(
		context.Background(),
		invalidID,
		framing.TrackPublicBroadcast,
		[]byte("this is not an RFC 5322 message"),
		now,
	)
	if err != nil {
		t.Fatalf("EnqueueMail(invalid) error = %v", err)
	}
	sender, err := NewSender(store, manager, SenderConfig{BaseBackoff: time.Millisecond, MaxBackoff: time.Second})
	if err != nil {
		t.Fatalf("NewSender() error = %v", err)
	}
	if err := sender.ProcessDue(context.Background()); err != nil {
		t.Fatalf("ProcessDue(first) error = %v", err)
	}
	retrying, err := store.GetOutboxItem(context.Background(), queueID)
	if err != nil || retrying.Status != storage.OutboxRetrying || retrying.RetryCount != 1 {
		t.Fatalf("failed send state = (%+v, %v), want one retry", retrying, err)
	}
	if err := store.UpdateOutbox(
		context.Background(),
		queueID,
		retrying.RetryCount,
		time.Now().Add(-time.Second),
		storage.OutboxRetrying,
	); err != nil {
		t.Fatalf("make retry due: %v", err)
	}
	time.Sleep(time.Millisecond)
	if err := sender.ProcessDue(context.Background()); err != nil {
		t.Fatalf("ProcessDue(retry) error = %v", err)
	}
	sent, err := store.GetOutboxItem(context.Background(), queueID)
	if err != nil || sent.Status != storage.OutboxSent || attempts != 2 {
		t.Fatalf("successful retry = (%+v, attempts %d, %v)", sent, attempts, err)
	}
	if len(messageIDs) != 2 || messageIDs[0] == "" || messageIDs[0] != messageIDs[1] {
		t.Fatalf("Message-IDs across retry = %#v, want one stable ID", messageIDs)
	}
	quarantined, err := store.GetOutboxItem(context.Background(), invalidQueueID)
	if err != nil || quarantined.Status != storage.OutboxFailed {
		t.Fatalf("invalid mail outbox state = (%+v, %v), want failed", quarantined, err)
	}
	records, err := store.ListQuarantine(context.Background(), 10)
	if err != nil || len(records) != 1 {
		t.Fatalf("quarantine records = (%d, %v), want one malformed mail", len(records), err)
	}
}

func TestPrepareMessageAddsSafeRFCHeadersAndRedactsAccount(t *testing.T) {
	account := testAccount("backup", "smtp.example.test:587", TLSStartTLS)
	account.EmailAddress = "backup@example.test"
	raw := []byte(
		"From: original@example.test\r\n" +
			"To: recipient@example.test\r\n" +
			"Bcc: hidden@example.test\r\n" +
			"Content-Type: multipart/signed; boundary=example\r\n\r\n" +
			"--example\r\n--example--\r\n",
	)
	message, from, recipients, err := prepareMessage(
		account,
		framing.TrackPublicBroadcast,
		raw,
		time.Now(),
		1<<20,
	)
	if err != nil {
		t.Fatalf("prepareMessage() error = %v", err)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(string(message)))
	if err != nil {
		t.Fatalf("mail.ReadMessage() error = %v", err)
	}
	if from != account.EmailAddress || parsed.Header.Get("From") != "<backup@example.test>" ||
		parsed.Header.Get(ChannelHeader) != "1" ||
		parsed.Header.Get(TrackHeader) != "public_broadcast" ||
		parsed.Header.Get("Date") == "" || !validMessageID(parsed.Header.Get("Message-ID")) ||
		parsed.Header.Get("MIME-Version") != "1.0" ||
		parsed.Header.Get("Bcc") != "" || len(recipients) != 2 {
		t.Fatalf("prepared message headers/recipients are invalid")
	}
	if strings.Contains(string(message), "test-app-password") {
		t.Fatal("prepared message contains the account password")
	}
}

func openMailTestStore(t *testing.T) *storage.Store {
	t.Helper()
	store, err := storage.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func testAccount(id, smtpHostPort string, mode TLSMode) Account {
	return Account{
		ID:              id,
		EmailAddress:    "sender@example.test",
		SMTPHostPort:    smtpHostPort,
		SMTPMode:        mode,
		IMAPHostPort:    "imap.example.test:993",
		Username:        id + "-user",
		Password:        "test-app-password",
		DialTimeout:     time.Second,
		DailyQuotaLimit: 10,
	}
}

func validPublicMail() []byte {
	return []byte(
		"From: sender@example.test\r\n" +
			"To: recipient@example.test\r\n" +
			"Content-Type: multipart/signed; boundary=example\r\n\r\n" +
			"--example\r\n--example--\r\n",
	)
}
