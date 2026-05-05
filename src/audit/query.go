// Package audit — query API.
package audit

import (
	"context"
	"strings"
	"time"
)

// EventFilter narrows a Query against the audit log.
//
// All non-zero fields are AND-ed together. Zero fields are ignored.
type EventFilter struct {
	StartTime      time.Time   // inclusive
	EndTime        time.Time   // inclusive
	EventTypes     []EventType // any-of
	Actor          string      // exact match
	ActorPrefix    string      // optional prefix match (e.g. "system:serviceaccount:qveil-system:")
	KeyFingerprint string      // exact match against key_fingerprint OR old_key_fingerprint
	Limit          int         // 0 = no limit
}

// Query reads from the underlying Storage and returns events that match f.
// Events are returned in chronological order.
func Query(ctx context.Context, s Storage, f EventFilter) ([]AuditEvent, error) {
	all, err := s.ReadAll(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]AuditEvent, 0, len(all))
	for _, e := range all {
		if !f.matches(e) {
			continue
		}
		out = append(out, e)
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	return out, nil
}

func (f EventFilter) matches(e AuditEvent) bool {
	if !f.StartTime.IsZero() && e.Timestamp.Before(f.StartTime) {
		return false
	}
	if !f.EndTime.IsZero() && e.Timestamp.After(f.EndTime) {
		return false
	}
	if len(f.EventTypes) > 0 {
		hit := false
		for _, t := range f.EventTypes {
			if t == e.EventType {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if f.Actor != "" && e.Actor != f.Actor {
		return false
	}
	if f.ActorPrefix != "" && !strings.HasPrefix(e.Actor, f.ActorPrefix) {
		return false
	}
	if f.KeyFingerprint != "" {
		if e.KeyFingerprint != f.KeyFingerprint && e.OldKeyFingerprint != f.KeyFingerprint {
			return false
		}
	}
	return true
}
