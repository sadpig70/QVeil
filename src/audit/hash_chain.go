// Package audit — Merkle-style hash chain helpers.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

const hashPrefix = "sha256:"

// HashEvent computes the canonical hash of an event. The EventHash field is
// excluded from the input so that hashes are stable regardless of whether the
// caller already populated it.
//
// Canonicalisation:
//   - Field order is fixed by the JSON struct tags (Go's json package writes
//     in struct order), but to harden against future struct reordering we
//     re-marshal through a sorted map.
//   - Times are formatted as RFC3339 with nanosecond precision.
func HashEvent(e AuditEvent) (string, error) {
	m := map[string]interface{}{
		"event_id":            e.EventID,
		"timestamp":           e.Timestamp.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"),
		"event_type":          string(e.EventType),
		"actor":               e.Actor,
		"key_fingerprint":     e.KeyFingerprint,
		"old_key_fingerprint": e.OldKeyFingerprint,
		"metadata":            sortMetadata(e.Metadata),
		"previous_event_hash": e.PreviousEventHash,
	}
	b, err := canonicalJSON(m)
	if err != nil {
		return "", fmt.Errorf("canonicalize event: %w", err)
	}
	sum := sha256.Sum256(b)
	return hashPrefix + hex.EncodeToString(sum[:]), nil
}

// canonicalJSON marshals a map with sorted keys.
func canonicalJSON(m map[string]interface{}) ([]byte, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	type kv struct {
		K string
		V interface{}
	}
	pairs := make([]kv, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, kv{k, m[k]})
	}
	// Marshal as an ordered JSON object via a buffer.
	out := []byte("{")
	for i, p := range pairs {
		if i > 0 {
			out = append(out, ',')
		}
		kb, err := json.Marshal(p.K)
		if err != nil {
			return nil, err
		}
		vb, err := json.Marshal(p.V)
		if err != nil {
			return nil, err
		}
		out = append(out, kb...)
		out = append(out, ':')
		out = append(out, vb...)
	}
	out = append(out, '}')
	return out, nil
}

func sortMetadata(in map[string]string) map[string]string {
	if in == nil {
		return map[string]string{}
	}
	// Returning the same map is fine because canonicalJSON sorts keys.
	return in
}

// VerifyChain validates that every event in chronological order links
// correctly to the previous one. It returns the index of the first broken
// link, or -1 if the chain is intact.
func VerifyChain(events []AuditEvent) (brokenAt int, err error) {
	prev := ""
	for i, e := range events {
		if e.PreviousEventHash != prev {
			return i, fmt.Errorf("event %d (%s): previous_event_hash mismatch (expected %q, got %q)",
				i, e.EventID, prev, e.PreviousEventHash)
		}
		// Recompute the hash for the event with EventHash zeroed out.
		toHash := e
		toHash.EventHash = ""
		got, hashErr := HashEvent(toHash)
		if hashErr != nil {
			return i, fmt.Errorf("event %d: hash error: %w", i, hashErr)
		}
		if e.EventHash != "" && e.EventHash != got {
			return i, fmt.Errorf("event %d (%s): event_hash mismatch (recomputed %q, stored %q)",
				i, e.EventID, got, e.EventHash)
		}
		prev = got
	}
	return -1, nil
}
