package audit

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newFileLogger(t *testing.T) (*AuditLogger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	store, err := NewFileStorage(path)
	if err != nil {
		t.Fatalf("NewFileStorage: %v", err)
	}
	logger, err := NewAuditLogger(context.Background(), store)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	return logger, path
}

func TestLogger_AppendChain(t *testing.T) {
	logger, _ := newFileLogger(t)
	ctx := context.Background()
	defer logger.Close()

	e1 := NewEvent(EventKeyCreated, "system:serviceaccount:qveil-system:cert-rotator",
		"sha256:aaa", map[string]string{"alg": "ML-DSA-65"})
	if err := logger.LogEvent(ctx, &e1); err != nil {
		t.Fatalf("log e1: %v", err)
	}
	if e1.PreviousEventHash != "" {
		t.Fatalf("genesis must have empty previous_event_hash, got %q", e1.PreviousEventHash)
	}
	if !strings.HasPrefix(e1.EventHash, "sha256:") {
		t.Fatalf("missing event_hash on e1")
	}

	e2 := NewEvent(EventKeyRotated, "system:serviceaccount:qveil-system:cert-rotator",
		"sha256:bbb", nil)
	e2.OldKeyFingerprint = "sha256:aaa"
	if err := logger.LogEvent(ctx, &e2); err != nil {
		t.Fatalf("log e2: %v", err)
	}
	if e2.PreviousEventHash != e1.EventHash {
		t.Fatalf("expected e2.previous = e1.hash; got %q vs %q", e2.PreviousEventHash, e1.EventHash)
	}
}

func TestLogger_TamperDetection(t *testing.T) {
	logger, _ := newFileLogger(t)
	ctx := context.Background()
	defer logger.Close()

	e1 := NewEvent(EventKeyCreated, "actor", "sha256:aaa", nil)
	_ = logger.LogEvent(ctx, &e1)
	e2 := NewEvent(EventKeyCreated, "actor", "sha256:bbb", nil)
	_ = logger.LogEvent(ctx, &e2)

	all, err := logger.Storage().ReadAll(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if broken, err := VerifyChain(all); err != nil || broken != -1 {
		t.Fatalf("clean chain should verify, got broken=%d err=%v", broken, err)
	}

	// Tamper: change the actor of event 0.
	all[0].Actor = "evil"
	if broken, err := VerifyChain(all); err == nil || broken != 0 {
		t.Fatalf("tampered event should be detected at index 0, got broken=%d err=%v", broken, err)
	}
}

func TestLogger_PersistsAcrossOpens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	ctx := context.Background()

	store1, err := NewFileStorage(path)
	if err != nil {
		t.Fatal(err)
	}
	logger1, err := NewAuditLogger(ctx, store1)
	if err != nil {
		t.Fatal(err)
	}
	e1 := NewEvent(EventKeyCreated, "actor", "sha256:aaa", nil)
	_ = logger1.LogEvent(ctx, &e1)
	_ = logger1.Close()

	store2, err := NewFileStorage(path)
	if err != nil {
		t.Fatal(err)
	}
	logger2, err := NewAuditLogger(ctx, store2)
	if err != nil {
		t.Fatal(err)
	}
	defer logger2.Close()

	e2 := NewEvent(EventKeyCreated, "actor", "sha256:bbb", nil)
	if err := logger2.LogEvent(ctx, &e2); err != nil {
		t.Fatalf("log after reopen: %v", err)
	}
	if e2.PreviousEventHash != e1.EventHash {
		t.Fatalf("chain broken across reopen: got prev %q want %q", e2.PreviousEventHash, e1.EventHash)
	}
}

func TestQuery_Filters(t *testing.T) {
	logger, _ := newFileLogger(t)
	ctx := context.Background()
	defer logger.Close()

	now := time.Now().UTC()
	for i, fp := range []string{"sha256:a", "sha256:b", "sha256:c"} {
		e := NewEvent(EventKeyCreated, "alice", fp, nil)
		e.Timestamp = now.Add(time.Duration(i) * time.Second)
		if err := logger.LogEvent(ctx, &e); err != nil {
			t.Fatal(err)
		}
	}
	bob := NewEvent(EventCertIssued, "bob", "sha256:d", nil)
	if err := logger.LogEvent(ctx, &bob); err != nil {
		t.Fatal(err)
	}

	got, err := Query(ctx, logger.Storage(), EventFilter{Actor: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Actor != "bob" {
		t.Fatalf("expected 1 bob event, got %#v", got)
	}

	got, err = Query(ctx, logger.Storage(), EventFilter{
		EventTypes: []EventType{EventKeyCreated},
		Limit:      2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("limit=2 produced %d events", len(got))
	}

	got, err = Query(ctx, logger.Storage(), EventFilter{KeyFingerprint: "sha256:b"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("fingerprint filter mismatch: %#v", got)
	}
}

func TestEvent_Validate(t *testing.T) {
	cases := []struct {
		name string
		e    AuditEvent
		ok   bool
	}{
		{
			"missing actor",
			AuditEvent{EventID: "x", Timestamp: time.Now(), EventType: EventKeyCreated, KeyFingerprint: "sha256:a"},
			false,
		},
		{
			"key-rotated needs old fp",
			AuditEvent{EventID: "x", Timestamp: time.Now(), EventType: EventKeyRotated, Actor: "a", KeyFingerprint: "sha256:n"},
			false,
		},
		{
			"valid creation",
			AuditEvent{EventID: "x", Timestamp: time.Now(), EventType: EventKeyCreated, Actor: "a", KeyFingerprint: "sha256:a"},
			true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.e.Validate()
			if c.ok && err != nil {
				t.Fatalf("expected ok, got %v", err)
			}
			if !c.ok && err == nil {
				t.Fatalf("expected error, got none")
			}
		})
	}
}

func TestLogger_RejectsInvalid(t *testing.T) {
	logger, _ := newFileLogger(t)
	ctx := context.Background()
	defer logger.Close()
	e := AuditEvent{EventID: "x"} // missing tons of fields
	if err := logger.LogEvent(ctx, &e); err == nil {
		t.Fatalf("expected validation error for empty event")
	}
}

func TestIntegrationHelpers(t *testing.T) {
	logger, _ := newFileLogger(t)
	ctx := context.Background()
	defer logger.Close()

	if err := LogKeyCreated(ctx, logger, "actor", "sha256:zz", "ML-DSA-65"); err != nil {
		t.Fatalf("LogKeyCreated: %v", err)
	}
	if err := LogKeyRotated(ctx, logger, "actor", "sha256:new", "sha256:old", nil); err != nil {
		t.Fatalf("LogKeyRotated: %v", err)
	}
	if err := LogKeyRetired(ctx, logger, "actor", "sha256:old", "scheduled"); err != nil {
		t.Fatalf("LogKeyRetired: %v", err)
	}
	if err := LogSignatureProduced(ctx, logger, "actor", "sha256:zz", "ML-DSA-65", "envoy.crt"); err != nil {
		t.Fatalf("LogSignatureProduced: %v", err)
	}
	if err := LogCertRevoked(ctx, logger, "actor", "sha256:zz", "0x1", "compromise"); err != nil {
		t.Fatalf("LogCertRevoked: %v", err)
	}

	all, err := logger.Storage().ReadAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 5 {
		t.Fatalf("expected 5 events, got %d", len(all))
	}
	if broken, err := VerifyChain(all); err != nil || broken != -1 {
		t.Fatalf("chain after integration helpers should verify; broken=%d err=%v", broken, err)
	}
}
