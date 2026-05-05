// Package audit — public AuditLogger entry point.
package audit

import (
	"context"
	"fmt"
	"sync"
)

// AuditLogger is the high-level API used by CertManager, the operator, and
// the qveil CLI. It owns the hash chain — callers only build AuditEvent
// instances with the relevant fields, and LogEvent fills in PreviousEventHash
// + EventHash before persisting.
type AuditLogger struct {
	storage Storage

	mu       sync.Mutex
	lastHash string
}

// NewAuditLogger wires a Storage backend and primes the chain head.
func NewAuditLogger(ctx context.Context, s Storage) (*AuditLogger, error) {
	if s == nil {
		return nil, fmt.Errorf("storage is required")
	}
	last, err := s.LastEventHash(ctx)
	if err != nil {
		return nil, fmt.Errorf("read last hash: %w", err)
	}
	return &AuditLogger{storage: s, lastHash: last}, nil
}

// LogEvent finalises and persists an event. The event is mutated in-place to
// reflect the assigned hash (callers may inspect the result).
//
// Concurrency: LogEvent serializes appenders so that PreviousEventHash always
// references the latest persisted record.
func (l *AuditLogger) LogEvent(ctx context.Context, e *AuditEvent) error {
	if e == nil {
		return fmt.Errorf("nil event")
	}
	if err := e.Validate(); err != nil {
		return fmt.Errorf("invalid event: %w", err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	e.PreviousEventHash = l.lastHash
	e.EventHash = "" // recomputed below
	hash, err := HashEvent(*e)
	if err != nil {
		return fmt.Errorf("hash event: %w", err)
	}
	e.EventHash = hash

	if err := l.storage.AppendEvent(ctx, *e); err != nil {
		return fmt.Errorf("append: %w", err)
	}
	l.lastHash = hash
	return nil
}

// Close flushes and releases the backing storage.
func (l *AuditLogger) Close() error { return l.storage.Close() }

// Storage exposes the underlying store, primarily for the Query API.
func (l *AuditLogger) Storage() Storage { return l.storage }
