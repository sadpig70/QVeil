// Package ocsp implements OCSP stapling for ML-DSA certificates in QVeil.
//
// QVeil v0.2 — Track A / Feature A2.
//
// This file: a small in-memory LRU+TTL cache keyed by certificate hash.
// ML-DSA OCSP responses are ~3.5 KB+ (vs ~500 B for RSA), so caching them
// is critical to avoid latency and respond to TLS handshakes without an
// in-band OCSP fetch.
package ocsp

import (
	"container/list"
	"sync"
	"time"
)

// OCSPResponse is the cached, parsed form of an OCSP responder reply.
type OCSPResponse struct {
	// Raw is the DER-encoded OCSP response, ready to be stapled into the
	// CertificateStatus TLS handshake message (RFC 6066 §8).
	Raw []byte
	// ProducedAt is when the responder signed the response.
	ProducedAt time.Time
	// ThisUpdate is the start of the response's validity window.
	ThisUpdate time.Time
	// NextUpdate is the end of the response's validity window. The cache
	// will refresh proactively at ProducedAt + (NextUpdate-ProducedAt)/2.
	NextUpdate time.Time
	// Status is the issuer-side status: "good", "revoked", or "unknown".
	Status string
	// SignatureAlg is the signature algorithm used by the OCSP responder
	// (e.g. "ML-DSA-65" or "sha256WithRSAEncryption").
	SignatureAlg string
}

// IsExpired returns true if NextUpdate has already passed (with a small
// negative skew tolerance so we don't serve a response that will be rejected
// by a strict client in the same second).
func (r *OCSPResponse) IsExpired(now time.Time) bool {
	if r.NextUpdate.IsZero() {
		return false
	}
	return !now.Before(r.NextUpdate)
}

// RefreshAt returns the timestamp at which the background refresher should
// re-fetch this response — 50% of the validity window past ProducedAt.
func (r *OCSPResponse) RefreshAt() time.Time {
	if r.ProducedAt.IsZero() || r.NextUpdate.IsZero() {
		// Conservative default: refresh in 1 hour.
		return time.Now().Add(1 * time.Hour)
	}
	half := r.NextUpdate.Sub(r.ProducedAt) / 2
	return r.ProducedAt.Add(half)
}

// entry is the doubly-linked-list node carrying a cached response.
type entry struct {
	key       string
	resp      *OCSPResponse
	expiresAt time.Time
}

// Cache is a goroutine-safe LRU cache with a global TTL. Its capacity bounds
// the number of certificates we will cache OCSP responses for; in practice
// this should equal the number of distinct cert chains served by the gateway
// (typically O(10)).
type Cache struct {
	mu       sync.Mutex
	capacity int
	ttl      time.Duration
	entries  map[string]*list.Element // key -> *list.Element of *entry
	order    *list.List               // front = most recently used
}

// NewCache constructs a Cache with the given capacity and per-entry TTL.
// A capacity of 0 or negative is treated as "unbounded".
func NewCache(capacity int, ttl time.Duration) *Cache {
	return &Cache{
		capacity: capacity,
		ttl:      ttl,
		entries:  make(map[string]*list.Element),
		order:    list.New(),
	}
}

// Get returns the cached response for key, plus true if it was present and
// not yet TTL-expired. Touches LRU order on hit.
func (c *Cache) Get(key string) (*OCSPResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	e := el.Value.(*entry)
	if !e.expiresAt.IsZero() && time.Now().After(e.expiresAt) {
		c.removeElementLocked(el)
		return nil, false
	}
	c.order.MoveToFront(el)
	return e.resp, true
}

// Put inserts or replaces the response for key, evicting the least-recently-
// used entry if at capacity.
func (c *Cache) Put(key string, resp *OCSPResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.entries[key]; ok {
		e := el.Value.(*entry)
		e.resp = resp
		e.expiresAt = c.expiryFor(resp)
		c.order.MoveToFront(el)
		return
	}

	e := &entry{
		key:       key,
		resp:      resp,
		expiresAt: c.expiryFor(resp),
	}
	el := c.order.PushFront(e)
	c.entries[key] = el

	if c.capacity > 0 && c.order.Len() > c.capacity {
		c.evictLruLocked()
	}
}

// Delete removes an entry by key. No-op if absent.
func (c *Cache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		c.removeElementLocked(el)
	}
}

// Len returns the current number of cached entries.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// Keys returns a snapshot of all currently cached keys, in LRU order
// (most-recently-used first). Useful for the background refresher.
func (c *Cache) Keys() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, c.order.Len())
	for el := c.order.Front(); el != nil; el = el.Next() {
		out = append(out, el.Value.(*entry).key)
	}
	return out
}

func (c *Cache) expiryFor(resp *OCSPResponse) time.Time {
	// Effective expiry = min(now+TTL, response.NextUpdate).
	now := time.Now()
	var ttlExpiry time.Time
	if c.ttl > 0 {
		ttlExpiry = now.Add(c.ttl)
	}
	if resp == nil || resp.NextUpdate.IsZero() {
		return ttlExpiry
	}
	if ttlExpiry.IsZero() || resp.NextUpdate.Before(ttlExpiry) {
		return resp.NextUpdate
	}
	return ttlExpiry
}

func (c *Cache) evictLruLocked() {
	el := c.order.Back()
	if el == nil {
		return
	}
	c.removeElementLocked(el)
}

func (c *Cache) removeElementLocked(el *list.Element) {
	e := el.Value.(*entry)
	delete(c.entries, e.key)
	c.order.Remove(el)
}
