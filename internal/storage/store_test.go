package storage

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/william6789123/tacmail/internal/framing"
)

func TestOpenEnablesWALAndBusyTimeout(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	var journalMode string
	if err := store.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", journalMode)
	}
	var busyTimeout int
	if err := store.db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatal(err)
	}
	if busyTimeout != BusyTimeoutMilliseconds {
		t.Fatalf("busy_timeout = %d, want %d", busyTimeout, BusyTimeoutMilliseconds)
	}
}

func TestOpenMigratesLegacyPrivateTrackValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacyDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	legacySchema := []string{
		`CREATE TABLE messages (
			msg_id TEXT PRIMARY KEY,
			thread_id TEXT NOT NULL,
			track TEXT NOT NULL CHECK (track IN ('g2g_anon', 'public_broadcast')),
			cipher_suite_id TEXT NOT NULL,
			seq INTEGER NOT NULL CHECK (seq >= 0),
			created_at TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			supersedes TEXT,
			superseded_by TEXT,
			sender_id TEXT NOT NULL,
			body BLOB NOT NULL,
			UNIQUE (thread_id, track, seq)
		)`,
		`CREATE INDEX messages_thread_idx ON messages (thread_id, track, seq)`,
		`CREATE TABLE outbox_queue (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			msg_id TEXT NOT NULL UNIQUE,
			track TEXT NOT NULL CHECK (track IN ('g2g_anon', 'public_broadcast')),
			payload BLOB NOT NULL,
			retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
			next_retry_at TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('queued', 'retrying', 'sent', 'failed')),
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX outbox_due_idx ON outbox_queue (status, next_retry_at)`,
	}
	for _, statement := range legacySchema {
		if _, err := legacyDB.Exec(statement); err != nil {
			t.Fatalf("create legacy schema: %v", err)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := legacyDB.Exec(
		`INSERT INTO messages
			(msg_id, thread_id, track, cipher_suite_id, seq, created_at, expires_at, sender_id, body)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "private-thread", "g2g_anon",
		string(framing.CipherSuiteV2HybridPQC), 1, now, time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		"legacy-sender", []byte("ciphertext"),
	); err != nil {
		t.Fatalf("insert legacy message: %v", err)
	}
	if _, err := legacyDB.Exec(
		`INSERT INTO outbox_queue
			(msg_id, track, payload, retry_count, next_retry_at, status, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "g2g_anon", []byte("queued ciphertext"),
		0, now, string(OutboxQueued), now,
	); err != nil {
		t.Fatalf("insert legacy outbox item: %v", err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatalf("close legacy database: %v", err)
	}

	store, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open(legacy database) error = %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close migrated database: %v", err)
		}
	})
	message, err := store.GetMessage(context.Background(), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("GetMessage(migrated) error = %v", err)
	}
	if message.Envelope.Track != framing.TrackPrivateRelay {
		t.Fatalf("migrated message track = %q, want %q", message.Envelope.Track, framing.TrackPrivateRelay)
	}
	item, err := store.GetOutboxItem(context.Background(), 1)
	if err != nil {
		t.Fatalf("GetOutboxItem(migrated) error = %v", err)
	}
	if item.Track != framing.TrackPrivateRelay || string(item.Payload) != "queued ciphertext" {
		t.Fatalf("migrated outbox item = %+v", item)
	}
	if _, err := store.db.Exec(
		`INSERT INTO outbox_queue (msg_id, track, payload, next_retry_at, status, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		"cccccccc-cccc-4ccc-8ccc-cccccccccccc", "g2g_anon", []byte("legacy"), now, string(OutboxQueued), now,
	); err == nil {
		t.Fatal("new schema accepted legacy g2g_anon track")
	}
}

func TestOpenAddsMailDeliveryChannelToExistingOutbox(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mail-channel-legacy.db")
	legacyDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacyDB.Exec(`CREATE TABLE outbox_queue (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		msg_id TEXT NOT NULL UNIQUE,
		track TEXT NOT NULL CHECK (track IN ('private_relay', 'public_broadcast')),
		payload BLOB NOT NULL,
		retry_count INTEGER NOT NULL DEFAULT 0,
		next_retry_at TEXT NOT NULL,
		status TEXT NOT NULL CHECK (status IN ('queued', 'retrying', 'sent', 'failed')),
		created_at TEXT NOT NULL
	)`)
	if err != nil {
		t.Fatalf("create legacy outbox schema: %v", err)
	}
	now := time.Now().UTC()
	_, err = legacyDB.Exec(
		`INSERT INTO outbox_queue
			(msg_id, track, payload, retry_count, next_retry_at, status, created_at)
		 VALUES (?, ?, ?, 0, ?, ?, ?)`,
		"cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		string(framing.TrackPrivateRelay),
		[]byte(`{"legacy":"relay"}`),
		now.Format(time.RFC3339Nano),
		string(OutboxQueued),
		now.Format(time.RFC3339Nano),
	)
	if err != nil {
		t.Fatalf("insert legacy outbox item: %v", err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open(legacy database) error = %v", err)
	}
	defer store.Close()
	item, err := store.GetOutboxItem(context.Background(), 1)
	if err != nil {
		t.Fatalf("GetOutboxItem(legacy item) error = %v", err)
	}
	if item.DeliveryChannel != "relay" {
		t.Fatalf("legacy delivery channel = %q, want relay", item.DeliveryChannel)
	}
	if mailItems, err := store.ListPendingMailOutbox(context.Background(), 10); err != nil || len(mailItems) != 0 {
		t.Fatalf("ListPendingMailOutbox() = (%d, %v), want no migrated mail", len(mailItems), err)
	}
}

func TestCommitBroadcastDeduplicatesAndProtectsSupersedingPolicies(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	first := testEnvelope("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 1, nil)
	if err := store.CommitBroadcast(ctx, first); err != nil {
		t.Fatalf("CommitBroadcast(first) error = %v", err)
	}
	if err := store.CommitBroadcast(ctx, first); !errors.Is(err, ErrDuplicateMessage) {
		t.Fatalf("CommitBroadcast(duplicate) error = %v, want ErrDuplicateMessage", err)
	}

	firstID := first.MsgID
	second := testEnvelope("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 2, &firstID)
	if err := store.CommitBroadcast(ctx, second); err != nil {
		t.Fatalf("CommitBroadcast(superseding) error = %v", err)
	}
	storedFirst, err := store.GetMessage(ctx, first.MsgID)
	if err != nil {
		t.Fatal(err)
	}
	if storedFirst.SupersededBy == nil || *storedFirst.SupersededBy != second.MsgID {
		t.Fatalf("first policy superseded_by = %v, want %s", storedFirst.SupersededBy, second.MsgID)
	}

	stale := testEnvelope("cccccccc-cccc-4ccc-8ccc-cccccccccccc", 3, &firstID)
	if err := store.CommitBroadcast(ctx, stale); !errors.Is(err, ErrInvalidSupersedes) {
		t.Fatalf("CommitBroadcast(stale replacement) error = %v, want ErrInvalidSupersedes", err)
	}
	if seen, err := store.HasSeenMessage(ctx, stale.MsgID); err != nil || seen {
		t.Fatalf("stale policy seen = %t, error = %v; want false, nil", seen, err)
	}
	messages, err := store.ListMessages(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 2 {
		t.Fatalf("stored message count = %d, want 2", len(messages))
	}
}

func TestOutboxAndQuarantineCRUD(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	msgID := framing.UUID("dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	queueID, err := store.Enqueue(ctx, msgID, framing.TrackPublicBroadcast, []byte("signed payload"), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	item, err := store.GetOutboxItem(ctx, queueID)
	if err != nil {
		t.Fatal(err)
	}
	if item.Status != OutboxQueued || item.RetryCount != 0 {
		t.Fatalf("initial outbox item = %+v", item)
	}
	if err := store.UpdateOutbox(ctx, queueID, 2, now.Add(2*time.Minute), OutboxRetrying); err != nil {
		t.Fatal(err)
	}
	items, err := store.ListOutbox(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].RetryCount != 2 || items[0].Status != OutboxRetrying {
		t.Fatalf("updated outbox items = %+v", items)
	}
	pending, err := store.ListPendingOutbox(ctx, 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("ListPendingOutbox() = (%d, %v), want one retrying item", len(pending), err)
	}
	if err := store.UpdateOutbox(ctx, queueID, 20, now.Add(time.Hour), OutboxFailed); err != nil {
		t.Fatal(err)
	}
	pending, err = store.ListPendingOutbox(ctx, 10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("ListPendingOutbox(failed) = (%d, %v), want empty", len(pending), err)
	}
	if err := store.DeleteOutbox(ctx, queueID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetOutboxItem(ctx, queueID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetOutboxItem(deleted) error = %v, want ErrNotFound", err)
	}

	raw := []byte{0x00, 0x01, 0xff}
	quarantineID, err := store.AddQuarantine(ctx, raw, "invalid test signature")
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.ListQuarantine(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || string(records[0].RawData) != string(raw) || records[0].Reason != "invalid test signature" {
		t.Fatalf("quarantine records = %+v", records)
	}
	if err := store.DeleteQuarantine(ctx, quarantineID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddQuarantine(ctx, nil, "empty malformed input"); err != nil {
		t.Fatalf("AddQuarantine(empty raw input) error = %v", err)
	}
	records, err = store.ListQuarantine(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || len(records[0].RawData) != 0 {
		t.Fatalf("quarantine after empty insert = %+v, want one empty raw record", records)
	}
}

func TestMailOutboxAndRelayOutboxRemainSeparate(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := store.Enqueue(ctx,
		"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		framing.TrackPrivateRelay,
		[]byte(`{"relay":true}`),
		now,
	); err != nil {
		t.Fatalf("Enqueue(relay) error = %v", err)
	}
	mailID, err := store.EnqueueMail(ctx,
		"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		framing.TrackPublicBroadcast,
		[]byte("Content-Type: multipart/signed\r\n\r\nbody"),
		now,
	)
	if err != nil {
		t.Fatalf("EnqueueMail() error = %v", err)
	}
	mailItems, err := store.ListPendingMailOutbox(ctx, 10)
	if err != nil {
		t.Fatalf("ListPendingMailOutbox() error = %v", err)
	}
	if len(mailItems) != 1 || mailItems[0].ID != mailID ||
		mailItems[0].DeliveryChannel != "mail" || mailItems[0].Track != framing.TrackPublicBroadcast {
		t.Fatalf("pending mail items = %#v", mailItems)
	}
	state, channel, err := store.GetOutboxDeliveryState(ctx, mailItems[0].MsgID)
	if err != nil || state != OutboxQueued || channel != "mail" {
		t.Fatalf("GetOutboxDeliveryState() = (%s, %q, %v)", state, channel, err)
	}
	mailCounts, err := store.CountMailOutbox(ctx)
	if err != nil || mailCounts.Queued != 1 || mailCounts.Sent != 0 {
		t.Fatalf("CountMailOutbox() = (%+v, %v)", mailCounts, err)
	}
	pending, err := store.ListPendingOutbox(ctx, 10)
	if err != nil {
		t.Fatalf("ListPendingOutbox() error = %v", err)
	}
	if len(pending) != 2 || pending[0].DeliveryChannel != "relay" {
		t.Fatalf("all outbox items = %#v", pending)
	}
	relayItems, err := store.ListPendingRelayOutbox(ctx, 10)
	if err != nil || len(relayItems) != 1 || relayItems[0].DeliveryChannel != "relay" {
		t.Fatalf("ListPendingRelayOutbox() = (%d, %v), want one relay item", len(relayItems), err)
	}
}

func TestIMAPSyncUIDIsMonotonicAndScopedByMailbox(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	if uid, err := store.GetIMAPLastUID(ctx, "account-a", "Shared/Inbox"); err != nil || uid != 0 {
		t.Fatalf("initial GetIMAPLastUID() = (%d, %v), want (0, nil)", uid, err)
	}
	if err := store.SetIMAPLastUID(ctx, "account-a", "Shared/Inbox", 9); err != nil {
		t.Fatalf("SetIMAPLastUID(9) error = %v", err)
	}
	if err := store.SetIMAPLastUID(ctx, "account-a", "Shared/Inbox", 4); err != nil {
		t.Fatalf("SetIMAPLastUID(4) error = %v", err)
	}
	if uid, err := store.GetIMAPLastUID(ctx, "account-a", "Shared/Inbox"); err != nil || uid != 9 {
		t.Fatalf("GetIMAPLastUID() = (%d, %v), want (9, nil)", uid, err)
	}
	if uid, err := store.GetIMAPLastUID(ctx, "account-b", "Shared/Inbox"); err != nil || uid != 0 {
		t.Fatalf("different account UID = (%d, %v), want (0, nil)", uid, err)
	}
}

func TestPersistentMailQuotaCanBeReservedAndReleased(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	date := time.Now().UTC().Format("2006-01-02")
	reserved, err := store.ReserveMailQuota(ctx, "primary", date, 1)
	if err != nil || !reserved {
		t.Fatalf("ReserveMailQuota(first) = (%t, %v), want (true, nil)", reserved, err)
	}
	reserved, err = store.ReserveMailQuota(ctx, "primary", date, 1)
	if err != nil || reserved {
		t.Fatalf("ReserveMailQuota(at limit) = (%t, %v), want (false, nil)", reserved, err)
	}
	if err := store.ReleaseMailQuota(ctx, "primary", date); err != nil {
		t.Fatalf("ReleaseMailQuota() error = %v", err)
	}
	reserved, err = store.ReserveMailQuota(ctx, "primary", date, 1)
	if err != nil || !reserved {
		t.Fatalf("ReserveMailQuota(after release) = (%t, %v), want (true, nil)", reserved, err)
	}
	if err := store.ExhaustMailQuota(ctx, "primary", date, 1); err != nil {
		t.Fatalf("ExhaustMailQuota() error = %v", err)
	}
	reserved, err = store.ReserveMailQuota(ctx, "primary", date, 1)
	if err != nil || reserved {
		t.Fatalf("ReserveMailQuota(after quota exhaustion) = (%t, %v), want (false, nil)", reserved, err)
	}
}

func TestLocalOperatorIsCreatedOnlyOnceAndSettingsAreStored(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	salt := make([]byte, 16)
	verifier := make([]byte, 32)
	configSalt := make([]byte, 16)
	if err := store.CreateLocalOperator(ctx, "local-admin", salt, verifier, configSalt); err != nil {
		t.Fatalf("CreateLocalOperator() error = %v", err)
	}
	if err := store.CreateLocalOperator(ctx, "other-admin", salt, verifier, configSalt); !errors.Is(err, ErrLocalOperatorExists) {
		t.Fatalf("second CreateLocalOperator() error = %v, want ErrLocalOperatorExists", err)
	}
	operator, err := store.GetLocalOperator(ctx)
	if err != nil || operator.Username != "local-admin" || len(operator.PasswordVerifier) != 32 {
		t.Fatalf("GetLocalOperator() = (%+v, %v)", operator, err)
	}
	if err := store.SetLocalSetting(ctx, "mailbox-config", []byte("encrypted-mail-config")); err != nil {
		t.Fatalf("SetLocalSetting() error = %v", err)
	}
	value, found, err := store.GetLocalSetting(ctx, "mailbox-config")
	if err != nil || !found || string(value) != "encrypted-mail-config" {
		t.Fatalf("GetLocalSetting() = (%q, %t, %v)", value, found, err)
	}
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(context.Background(), filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	return store
}

func testEnvelope(id framing.UUID, seq uint64, supersedes *framing.UUID) framing.Envelope {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return framing.Envelope{
		MsgID:         id,
		ThreadID:      "policy-thread",
		Track:         framing.TrackPublicBroadcast,
		CipherSuiteID: framing.CipherSuiteV2HybridPQC,
		Seq:           seq,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
		Supersedes:    supersedes,
		SenderID:      "test-authority",
		Body:          []byte("signed synthetic broadcast"),
	}
}
