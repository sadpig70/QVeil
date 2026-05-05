// Package audit — event types for the QVeil PQC key-lifecycle audit log.
//
// Every event is immutable once written and is linked to its predecessor via
// PreviousEventHash to form a tamper-evident hash chain (see hash_chain.go).
package audit

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// EventType enumerates the lifecycle events the audit log captures.
type EventType string

const (
	EventKeyCreated        EventType = "KeyCreated"
	EventKeyRotated        EventType = "KeyRotated"
	EventKeyRetired        EventType = "KeyRetired"
	EventSignatureProduced EventType = "SignatureProduced"
	EventCertIssued        EventType = "CertIssued"
	EventCertRevoked       EventType = "CertRevoked"
)

// AllEventTypes is convenient for filter validation.
var AllEventTypes = []EventType{
	EventKeyCreated,
	EventKeyRotated,
	EventKeyRetired,
	EventSignatureProduced,
	EventCertIssued,
	EventCertRevoked,
}

// AuditEvent is one immutable record in the chain.
//
// The on-disk layout is JSON-line per event. EventHash is computed as
// sha256( canonicalJSON(event-without-EventHash) ) and links the next event.
type AuditEvent struct {
	// EventID is a globally unique identifier; format `evt-YYYY-MM-DD-<rand>`.
	EventID string `json:"event_id"`

	// Timestamp is the wall-clock time when the event was recorded.
	Timestamp time.Time `json:"timestamp"`

	// EventType — see the Event* constants.
	EventType EventType `json:"event_type"`

	// Actor identifies who initiated the event. For Kubernetes-driven flows
	// this is the service account, e.g.
	// "system:serviceaccount:qveil-system:cert-rotator".
	Actor string `json:"actor"`

	// KeyFingerprint — `sha256:<hex>` of the SubjectPublicKeyInfo of the key
	// the event refers to (the new key, in rotation events).
	KeyFingerprint string `json:"key_fingerprint,omitempty"`

	// OldKeyFingerprint is set only on KeyRotated / KeyRetired events.
	OldKeyFingerprint string `json:"old_key_fingerprint,omitempty"`

	// Metadata is event-type specific. Examples: cert_serial, ca, alg, csr_id.
	Metadata map[string]string `json:"metadata,omitempty"`

	// PreviousEventHash links to the previous event's EventHash. Empty for
	// the genesis event.
	PreviousEventHash string `json:"previous_event_hash,omitempty"`

	// EventHash is computed and set by the AuditLogger before persisting.
	// Consumers MUST verify it via VerifyChain.
	EventHash string `json:"event_hash,omitempty"`
}

// NewEvent constructs an event with EventID and Timestamp populated.
// EventHash is left empty; the logger fills it in during LogEvent.
func NewEvent(t EventType, actor, fingerprint string, metadata map[string]string) AuditEvent {
	return AuditEvent{
		EventID:        generateEventID(),
		Timestamp:      time.Now().UTC(),
		EventType:      t,
		Actor:          actor,
		KeyFingerprint: fingerprint,
		Metadata:       metadata,
	}
}

// generateEventID returns `evt-YYYY-MM-DD-<8-hex>`.
func generateEventID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Fall back to a timestamp-only ID; never panic on audit path.
		return fmt.Sprintf("evt-%s-fallback", time.Now().UTC().Format("2006-01-02-150405"))
	}
	return fmt.Sprintf("evt-%s-%s", time.Now().UTC().Format("2006-01-02"), hex.EncodeToString(b[:]))
}

// Validate returns nil if the event has the minimum required fields.
func (e *AuditEvent) Validate() error {
	if e.EventID == "" {
		return fmt.Errorf("event_id is required")
	}
	if e.Timestamp.IsZero() {
		return fmt.Errorf("timestamp is required")
	}
	if e.EventType == "" {
		return fmt.Errorf("event_type is required")
	}
	if e.Actor == "" {
		return fmt.Errorf("actor is required")
	}
	switch e.EventType {
	case EventKeyRotated, EventKeyRetired:
		if e.OldKeyFingerprint == "" {
			return fmt.Errorf("%s requires old_key_fingerprint", e.EventType)
		}
	case EventSignatureProduced, EventCertIssued, EventCertRevoked, EventKeyCreated:
		if e.KeyFingerprint == "" {
			return fmt.Errorf("%s requires key_fingerprint", e.EventType)
		}
	}
	return nil
}
