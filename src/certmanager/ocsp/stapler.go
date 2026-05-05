// stapler.go — OCSP stapling pre-fetch and refresh for ML-DSA certificates.
//
// QVeil v0.2 — Track A / Feature A2.
//
// The Stapler owns a Cache and a ResponderClient and runs a background
// goroutine that proactively refreshes cached responses at 50% of their
// validity window. TLS handshakes can then read responses synchronously
// from the cache via Get() without ever touching the network.
package ocsp

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Defaults for the background refresher.
const (
	defaultPollInterval = 30 * time.Second
	defaultCacheCap     = 64
	defaultCacheTTL     = 24 * time.Hour
)

// trackedCert is what we know about a certificate enrolled for stapling.
type trackedCert struct {
	cert       *x509.Certificate
	issuer     *x509.Certificate
	responder  string // OCSP responder URL (per-cert; falls back to Stapler.OcspURL).
	nextRefresh time.Time
}

// Stapler pre-fetches and caches OCSP responses for ML-DSA certificates.
type Stapler struct {
	cache    *Cache
	client   *ResponderClient
	OcspURL  string // default responder URL when a cert has no AIA OCSP URL

	mu       sync.Mutex
	tracked  map[string]*trackedCert // key = certHash(cert)

	pollInterval time.Duration

	cancel context.CancelFunc
	wg     sync.WaitGroup

	// onRefresh is an optional hook for tests to observe refreshes.
	onRefresh func(certHash string, resp *OCSPResponse, err error)
}

// NewStapler builds a Stapler with the given default OCSP URL. If ocspURL is
// empty, only certs that carry an AIA-OCSP extension can be stapled.
func NewStapler(ocspURL string) *Stapler {
	return &Stapler{
		cache:        NewCache(defaultCacheCap, defaultCacheTTL),
		client:       NewResponderClient(),
		OcspURL:      ocspURL,
		tracked:      make(map[string]*trackedCert),
		pollInterval: defaultPollInterval,
	}
}

// SetClient replaces the underlying ResponderClient. Mainly for tests.
func (s *Stapler) SetClient(rc *ResponderClient) { s.client = rc }

// SetCache replaces the underlying Cache. Mainly for tests.
func (s *Stapler) SetCache(c *Cache) { s.cache = c }

// SetPollInterval changes how often the background refresher wakes up.
// Must be called before Start.
func (s *Stapler) SetPollInterval(d time.Duration) { s.pollInterval = d }

// SetOnRefresh registers a hook called after each background refresh.
func (s *Stapler) SetOnRefresh(f func(certHash string, resp *OCSPResponse, err error)) {
	s.onRefresh = f
}

// Track enrolls a (cert, issuer) pair for OCSP stapling. The first refresh
// runs synchronously so the caller knows immediately whether the responder
// is reachable. Subsequent refreshes happen in the background.
func (s *Stapler) Track(ctx context.Context, cert, issuer *x509.Certificate) error {
	if cert == nil || issuer == nil {
		return errors.New("ocsp.Stapler: cert and issuer must both be non-nil")
	}
	hash := CertHash(cert)
	responder := s.responderFor(cert)
	if responder == "" {
		return fmt.Errorf("ocsp.Stapler: no OCSP responder URL for cert %s", hash)
	}

	s.mu.Lock()
	s.tracked[hash] = &trackedCert{
		cert:      cert,
		issuer:    issuer,
		responder: responder,
	}
	s.mu.Unlock()

	resp, err := s.Refresh(ctx, cert)
	if err != nil {
		return err
	}

	s.mu.Lock()
	if t, ok := s.tracked[hash]; ok {
		t.nextRefresh = resp.RefreshAt()
	}
	s.mu.Unlock()
	return nil
}

// Untrack removes a cert from the refresh schedule and drops its cached
// response. No-op if the cert was not tracked.
func (s *Stapler) Untrack(cert *x509.Certificate) {
	if cert == nil {
		return
	}
	hash := CertHash(cert)
	s.mu.Lock()
	delete(s.tracked, hash)
	s.mu.Unlock()
	s.cache.Delete(hash)
}

// Refresh performs a synchronous OCSP fetch for cert and stores the result
// in the cache. Returns the freshly fetched response.
func (s *Stapler) Refresh(ctx context.Context, cert *x509.Certificate) (*OCSPResponse, error) {
	if cert == nil {
		return nil, errors.New("ocsp.Stapler: cert is nil")
	}
	hash := CertHash(cert)

	s.mu.Lock()
	t, ok := s.tracked[hash]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("ocsp.Stapler: cert %s is not tracked; call Track first", hash)
	}

	resp, err := s.client.RequestOCSP(ctx, t.responder, t.cert, t.issuer)
	if err != nil {
		return nil, fmt.Errorf("ocsp.Stapler: refresh %s: %w", hash, err)
	}
	s.cache.Put(hash, resp)
	return resp, nil
}

// Get returns a cached OCSP response by certificate hash. The bool is true
// iff the entry is present and unexpired.
func (s *Stapler) Get(certHash string) (*OCSPResponse, bool) {
	return s.cache.Get(certHash)
}

// GetByCert is a convenience wrapper around Get that hashes the cert for you.
func (s *Stapler) GetByCert(cert *x509.Certificate) (*OCSPResponse, bool) {
	if cert == nil {
		return nil, false
	}
	return s.Get(CertHash(cert))
}

// Start launches the background refresher goroutine. Idempotent — calling
// Start while already running is a no-op.
func (s *Stapler) Start(ctx context.Context) {
	s.mu.Lock()
	if s.cancel != nil {
		s.mu.Unlock()
		return
	}
	loopCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.mu.Unlock()

	s.wg.Add(1)
	go s.refreshLoop(loopCtx)
}

// Stop signals the background refresher to exit and waits for it to return.
func (s *Stapler) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	s.cancel = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
		s.wg.Wait()
	}
}

// refreshLoop wakes on pollInterval and refreshes any tracked cert whose
// nextRefresh has elapsed.
func (s *Stapler) refreshLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(s.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.refreshDue(ctx, now)
		}
	}
}

func (s *Stapler) refreshDue(ctx context.Context, now time.Time) {
	// Snapshot tracked certs that are due. Hold the lock briefly.
	s.mu.Lock()
	due := make([]*trackedCert, 0, len(s.tracked))
	for _, t := range s.tracked {
		if t.nextRefresh.IsZero() || !now.Before(t.nextRefresh) {
			due = append(due, t)
		}
	}
	s.mu.Unlock()

	for _, t := range due {
		resp, err := s.Refresh(ctx, t.cert)
		hash := CertHash(t.cert)
		if s.onRefresh != nil {
			s.onRefresh(hash, resp, err)
		}
		if err != nil {
			// Reschedule with backoff on error: try again in pollInterval.
			s.mu.Lock()
			if tt, ok := s.tracked[hash]; ok {
				tt.nextRefresh = now.Add(s.pollInterval)
			}
			s.mu.Unlock()
			continue
		}
		s.mu.Lock()
		if tt, ok := s.tracked[hash]; ok {
			tt.nextRefresh = resp.RefreshAt()
		}
		s.mu.Unlock()
	}
}

func (s *Stapler) responderFor(cert *x509.Certificate) string {
	if len(cert.OCSPServer) > 0 {
		return cert.OCSPServer[0]
	}
	return s.OcspURL
}

// CertHash returns a stable hex-encoded SHA-256 over the certificate's DER
// bytes. This is the cache key throughout the package.
func CertHash(cert *x509.Certificate) string {
	if cert == nil || len(cert.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}
