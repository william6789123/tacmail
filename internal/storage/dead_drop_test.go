package storage

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestDeadDropStoresFixedPacketsAndCleansExpiredEntries(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	packet := bytes.Repeat([]byte{0x5A}, 8192)
	expiresAt := time.Now().UTC().Add(time.Hour)

	id, err := store.StoreDeadDrop(ctx, packet, expiresAt)
	if err != nil {
		t.Fatalf("StoreDeadDrop() error = %v", err)
	}
	entries, err := store.ListDeadDrop(ctx, 10)
	if err != nil {
		t.Fatalf("ListDeadDrop() error = %v", err)
	}
	if len(entries) != 1 || entries[0].ID != id || !bytes.Equal(entries[0].Packet, packet) {
		t.Fatalf("ListDeadDrop() = %+v, want the stored packet", entries)
	}

	deleted, err := store.CleanupExpiredDeadDrop(ctx, expiresAt.Add(time.Second))
	if err != nil || deleted != 1 {
		t.Fatalf("CleanupExpiredDeadDrop() = (%d, %v), want (1, nil)", deleted, err)
	}
	entries, err = store.ListDeadDrop(ctx, 10)
	if err != nil || len(entries) != 0 {
		t.Fatalf("ListDeadDrop() after cleanup = (%d packets, %v), want empty", len(entries), err)
	}
}

func TestDeadDropRejectsNonFixedPacketsAndUnknownIDs(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	if _, err := store.StoreDeadDrop(ctx, []byte("short"), time.Now().Add(time.Hour)); !errors.Is(err, ErrInvalidDeadDropEntry) {
		t.Fatalf("StoreDeadDrop(short) error = %v, want %v", err, ErrInvalidDeadDropEntry)
	}
	if err := store.DeleteDeadDrop(ctx, 99); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteDeadDrop(unknown) error = %v, want %v", err, ErrNotFound)
	}
}

func TestRunDeadDropCleanupRemovesExpiredEntries(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	if _, err := store.StoreDeadDrop(
		ctx,
		bytes.Repeat([]byte{0x2A}, 8192),
		time.Now().Add(25*time.Millisecond),
	); err != nil {
		t.Fatal(err)
	}
	cleanupContext, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if err := store.RunDeadDropCleanup(cleanupContext, 5*time.Millisecond); err != nil {
		t.Fatalf("RunDeadDropCleanup() error = %v", err)
	}
	var remaining int
	if err := store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM dead_drop_box").Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("expired dead drop rows = %d, want 0", remaining)
	}
}

func TestCommitPrivateRelayDeduplicatesAndRejectsPolicyFields(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	envelope := testEnvelope("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 1, nil)
	envelope.Track = "private_relay"
	envelope.ThreadID = "private-thread"
	if err := store.CommitPrivateRelay(ctx, envelope); err != nil {
		t.Fatalf("CommitPrivateRelay() error = %v", err)
	}
	if err := store.CommitPrivateRelay(ctx, envelope); !errors.Is(err, ErrDuplicateMessage) {
		t.Fatalf("CommitPrivateRelay(duplicate) error = %v, want %v", err, ErrDuplicateMessage)
	}
	stored, err := store.GetMessage(ctx, envelope.MsgID)
	if err != nil || stored.Envelope.Track != envelope.Track {
		t.Fatalf("GetMessage(private relay) = (%+v, %v)", stored, err)
	}

	withSupersedes := testEnvelope(
		"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		2,
		&envelope.MsgID,
	)
	withSupersedes.Track = "private_relay"
	withSupersedes.ThreadID = "private-thread"
	if err := store.CommitPrivateRelay(ctx, withSupersedes); !errors.Is(err, ErrInvalidPrivateRelay) {
		t.Fatalf("CommitPrivateRelay(supersedes) error = %v, want %v", err, ErrInvalidPrivateRelay)
	}
}
