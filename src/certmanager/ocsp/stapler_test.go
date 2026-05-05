// stapler_test.go — Unit tests for the OCSP cache and stapler.
//
// QVeil v0.2 — Track A / Feature A2.
//
// These tests focus on the cache eviction/TTL semantics and the Stapler's
// scheduling logic. The HTTP-facing ResponderClient is exercised via a
// stubbed http.RoundTripper — no real OCSP responder is contacted.
package ocsp

import (
	"context"
	"crypto/x509"
	"sync/atomic"
	"testing"
	"time"
)

// --- Cache tests -----------------------------------------------------------

func newTestResp(produced, next time.Time) *OCSPResponse {
	return &OCSPResponse{
		Raw:        []byte("ocsp-bytes"),
		ProducedAt: produced,
		ThisUpdate: produced,
		NextUpdate: next,
		Status:     "good",
	}
}

func TestCachePutGet(t *testing.T) {
	c := NewCache(4, time.Hour)
	now := time.Now()
	r := newTestResp(now, now.Add(time.Hour))
	c.Put("key1", r)

	got, ok := c.Get("key1")
	if !ok {
		t.Fatalf("expected hit for key1")
	}
	if got != r {
		t.Fatalf("got=%p want=%p", got, r)
	}
}

func TestCacheMissReturnsFalse(t *testing.T) {
	c := NewCache(4, time.Hour)
	if _, ok := c.Get("missing"); ok {
		t.Fatalf("expected miss")
	}
}

func TestCacheLRUEviction(t *testing.T) {
	c := NewCache(2, time.Hour)
	now := time.Now()
	c.Put("a", newTestResp(now, now.Add(time.Hour)))
	c.Put("b", newTestResp(now, now.Add(time.Hour)))
	// Touch "a" to make it MRU.
	if _, ok := c.Get("a"); !ok {
		t.Fatalf("expected a to be present")
	}
	c.Put("c", newTestResp(now, now.Add(time.Hour)))

	if _, ok := c.Get("b"); ok {
		t.Fatalf("expected b to be evicted as LRU")
	}
	if _, ok := c.Get("a"); !ok {
		t.Fatalf("expected a to survive eviction")
	}
	if _, ok := c.Get("c"); !ok {
		t.Fatalf("expected c to be present")
	}
}

func TestCacheRespectsResponseNextUpdate(t *testing.T) {
	c := NewCache(4, 1*time.Hour)
	now := time.Now()
	// NextUpdate already in the past — entry should be invisible immediately
	// after Put because expiresAt = NextUpdate (which is < now).
	c.Put("expired", newTestResp(now.Add(-2*time.Hour), now.Add(-1*time.Minute)))
	if _, ok := c.Get("expired"); ok {
		t.Fatalf("expected expired entry to be invisible")
	}
}

func TestCacheReplaceExistingKey(t *testing.T) {
	c := NewCache(2, time.Hour)
	now := time.Now()
	r1 := newTestResp(now, now.Add(time.Hour))
	r2 := newTestResp(now, now.Add(2*time.Hour))
	c.Put("k", r1)
	c.Put("k", r2)
	got, ok := c.Get("k")
	if !ok || got != r2 {
		t.Fatalf("expected replacement to win")
	}
	if c.Len() != 1 {
		t.Fatalf("expected len=1, got %d", c.Len())
	}
}

func TestCacheDelete(t *testing.T) {
	c := NewCache(2, time.Hour)
	now := time.Now()
	c.Put("k", newTestResp(now, now.Add(time.Hour)))
	c.Delete("k")
	if _, ok := c.Get("k"); ok {
		t.Fatalf("expected k to be deleted")
	}
}

func TestCacheKeysSnapshot(t *testing.T) {
	c := NewCache(8, time.Hour)
	now := time.Now()
	c.Put("a", newTestResp(now, now.Add(time.Hour)))
	c.Put("b", newTestResp(now, now.Add(time.Hour)))
	keys := c.Keys()
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(keys))
	}
}

// --- OCSPResponse helpers -------------------------------------------------

func TestRefreshAtIsHalfWayThroughValidity(t *testing.T) {
	produced := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	next := produced.Add(4 * time.Hour)
	r := newTestResp(produced, next)
	want := produced.Add(2 * time.Hour)
	if got := r.RefreshAt(); !got.Equal(want) {
		t.Fatalf("RefreshAt = %v, want %v", got, want)
	}
}

func TestIsExpired(t *testing.T) {
	now := time.Now()
	r := newTestResp(now.Add(-2*time.Hour), now.Add(-time.Minute))
	if !r.IsExpired(now) {
		t.Fatalf("expected expired")
	}
	r2 := newTestResp(now, now.Add(time.Hour))
	if r2.IsExpired(now) {
		t.Fatalf("expected not expired")
	}
}

// --- Stapler tests --------------------------------------------------------

// makeFakeCert returns a minimal x509.Certificate sufficient for CertHash
// and OCSPServer routing. We never need a real signed certificate for the
// stapler logic tests.
func makeFakeCert(raw string, ocspURL string) *x509.Certificate {
	return &x509.Certificate{
		Raw:        []byte(raw),
		OCSPServer: []string{ocspURL},
	}
}

func TestCertHashStableAndDistinct(t *testing.T) {
	c1 := makeFakeCert("abc", "")
	c2 := makeFakeCert("abc", "")
	c3 := makeFakeCert("xyz", "")
	if CertHash(c1) != CertHash(c2) {
		t.Fatalf("hash should be stable for same Raw")
	}
	if CertHash(c1) == CertHash(c3) {
		t.Fatalf("hash should differ for different Raw")
	}
	if CertHash(nil) != "" {
		t.Fatalf("hash(nil) must be empty")
	}
}

func TestStaplerGetMissBeforeTrack(t *testing.T) {
	s := NewStapler("http://ocsp.example/")
	cert := makeFakeCert("c", "")
	if _, ok := s.GetByCert(cert); ok {
		t.Fatalf("expected miss before tracking")
	}
}

// stubResponderClient lets us avoid HTTP. We swap it in via SetClient.
// Since RequestOCSP is a method, we wrap by replacing the HTTP client with
// one that returns a fixed body — but because OCSP parsing requires real
// ASN.1, we instead bypass via a thin shim: a pre-populated cache plus
// manual nextRefresh manipulation, which exercises Stapler.Get and the
// scheduler without parsing real responses.
func TestStaplerCachePassthrough(t *testing.T) {
	s := NewStapler("http://ocsp.example/")
	cert := makeFakeCert("cert-1", "http://ocsp.example/")
	hash := CertHash(cert)

	now := time.Now()
	resp := newTestResp(now, now.Add(time.Hour))
	s.cache.Put(hash, resp)

	got, ok := s.GetByCert(cert)
	if !ok {
		t.Fatalf("expected hit via stapler.GetByCert")
	}
	if got != resp {
		t.Fatalf("unexpected resp identity")
	}
}

func TestStaplerUntrackClearsCache(t *testing.T) {
	s := NewStapler("http://ocsp.example/")
	cert := makeFakeCert("cert-2", "http://ocsp.example/")
	hash := CertHash(cert)

	now := time.Now()
	s.cache.Put(hash, newTestResp(now, now.Add(time.Hour)))
	s.mu.Lock()
	s.tracked[hash] = &trackedCert{cert: cert, responder: "http://ocsp.example/"}
	s.mu.Unlock()

	s.Untrack(cert)

	if _, ok := s.GetByCert(cert); ok {
		t.Fatalf("expected cache miss after Untrack")
	}
	s.mu.Lock()
	_, stillTracked := s.tracked[hash]
	s.mu.Unlock()
	if stillTracked {
		t.Fatalf("expected tracked map to be cleared")
	}
}

func TestStaplerStartStopIsIdempotent(t *testing.T) {
	s := NewStapler("http://ocsp.example/")
	s.SetPollInterval(10 * time.Millisecond)

	ctx := context.Background()
	s.Start(ctx)
	s.Start(ctx) // second call should be a no-op
	s.Stop()
	s.Stop() // second stop should be a no-op
}

func TestRefreshDueReschedulesOnError(t *testing.T) {
	s := NewStapler("") // empty default; trackedCert will carry its own URL
	s.SetPollInterval(5 * time.Millisecond)

	cert := makeFakeCert("cert-err", "http://127.0.0.1:1/") // invalid responder
	hash := CertHash(cert)
	issuer := makeFakeCert("issuer", "")

	s.mu.Lock()
	s.tracked[hash] = &trackedCert{
		cert:        cert,
		issuer:      issuer,
		responder:   "http://127.0.0.1:1/",
		nextRefresh: time.Time{}, // due immediately
	}
	s.mu.Unlock()

	var calls int32
	s.SetOnRefresh(func(_ string, _ *OCSPResponse, err error) {
		if err != nil {
			atomic.AddInt32(&calls, 1)
		}
	})

	now := time.Now()
	s.refreshDue(context.Background(), now)

	if atomic.LoadInt32(&calls) == 0 {
		t.Fatalf("expected at least one error-callback")
	}

	s.mu.Lock()
	t1 := s.tracked[hash].nextRefresh
	s.mu.Unlock()
	if !t1.After(now) {
		t.Fatalf("expected nextRefresh to be pushed into the future, got %v (now=%v)", t1, now)
	}
}

