package storage

import (
	"context"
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
