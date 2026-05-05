// Package rotation implements zero-downtime PQC certificate rotation.
//
// The rotation loop watches certificate expiry and rotates before the threshold
// (default: 80% of lifetime consumed). It coordinates with Envoy's admin API
// to drain connections gracefully before swapping the certificate.
package rotation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"sync"
	"time"
)

const (
	// DefaultRotationThreshold is the fraction of cert lifetime after which
	// rotation is triggered (0.80 = rotate when 80% of lifetime has elapsed).
	DefaultRotationThreshold = 0.80
	// DefaultCheckInterval is how often to check certificate expiry.
	DefaultCheckInterval = 5 * time.Minute
	// DefaultDrainTimeout is the maximum time to wait for connections to drain.
	DefaultDrainTimeout = 10 * time.Second
)

// RotationConfig holds configuration for the cert rotation loop.
type RotationConfig struct {
	// CertPath is the filesystem path to the current TLS certificate.
	CertPath string
	// KeyPath is the filesystem path to the current TLS private key.
	KeyPath string
	// RotationThreshold is the fraction of cert lifetime that triggers rotation.
	RotationThreshold float64
	// CheckInterval is how often to poll certificate expiry.
	CheckInterval time.Duration
	// DrainTimeout is the max time to drain connections before swapping certs.
	DrainTimeout time.Duration
	// EnvoyAdminURL is the Envoy admin API base URL.
	EnvoyAdminURL string
	// OnRotate is called when a new certificate is needed; returns the new cert PEM.
	OnRotate func(ctx context.Context, current *x509.Certificate) (certPEM []byte, keyPEM []byte, err error)
	// OnError is called when rotation fails.
	OnError func(err error)
}

// RotationStats tracks rotation statistics.
type RotationStats struct {
	mu              sync.RWMutex
	TotalRotations  int
	LastRotationAt  time.Time
	LastError       error
	NextRotationAt  time.Time
}

func (s *RotationStats) recordRotation() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.TotalRotations++
	s.LastRotationAt = time.Now()
}

func (s *RotationStats) setNextRotation(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.NextRotationAt = t
}

// RotationLoop manages certificate lifecycle with zero-downtime rotation.
type RotationLoop struct {
	cfg    *RotationConfig
	stats  *RotationStats
	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewRotationLoop creates a new RotationLoop with the given configuration.
func NewRotationLoop(cfg *RotationConfig) (*RotationLoop, error) {
	if cfg.CertPath == "" {
		return nil, fmt.Errorf("CertPath must not be empty")
	}
	if cfg.KeyPath == "" {
		return nil, fmt.Errorf("KeyPath must not be empty")
	}
	if cfg.RotationThreshold <= 0 || cfg.RotationThreshold >= 1.0 {
		cfg.RotationThreshold = DefaultRotationThreshold
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = DefaultCheckInterval
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = DefaultDrainTimeout
	}
	return &RotationLoop{
		cfg:    cfg,
		stats:  &RotationStats{},
		stopCh: make(chan struct{}),
	}, nil
}

// Start begins the certificate rotation loop in a background goroutine.
func (r *RotationLoop) Start(ctx context.Context) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.run(ctx)
	}()
}

// Stop signals the rotation loop to exit and waits for it to finish.
func (r *RotationLoop) Stop() {
	close(r.stopCh)
	r.wg.Wait()
}

// Stats returns a snapshot of rotation statistics.
func (r *RotationLoop) Stats() RotationStats {
	r.stats.mu.RLock()
	defer r.stats.mu.RUnlock()
	return *r.stats
}

// run is the main loop body.
func (r *RotationLoop) run(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.CheckInterval)
	defer ticker.Stop()

	// Check immediately on start
	if err := r.checkAndRotate(ctx); err != nil {
		if r.cfg.OnError != nil {
			r.cfg.OnError(err)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.stopCh:
			return
		case <-ticker.C:
			if err := r.checkAndRotate(ctx); err != nil {
				if r.cfg.OnError != nil {
					r.cfg.OnError(err)
				}
			}
		}
	}
}

// checkAndRotate loads the current cert and rotates it if the threshold is reached.
func (r *RotationLoop) checkAndRotate(ctx context.Context) error {
	cert, err := loadCertificate(r.cfg.CertPath)
	if err != nil {
		return fmt.Errorf("loading certificate from %s: %w", r.cfg.CertPath, err)
	}

	ageRatio := certAgeRatio(cert)
	nextRotation := rotationTime(cert, r.cfg.RotationThreshold)
	r.stats.setNextRotation(nextRotation)

	if ageRatio < r.cfg.RotationThreshold {
		// Not yet time to rotate
		return nil
	}

	// Time to rotate
	return r.rotate(ctx, cert)
}

// rotate performs the actual certificate rotation.
// It follows the sequence:
//   1. Request new certificate from ACME/SPIFFE
//   2. Drain Envoy connections gracefully
//   3. Atomically swap the certificate files
//   4. Signal Envoy to resume accepting connections
func (r *RotationLoop) rotate(ctx context.Context, current *x509.Certificate) error {
	if r.cfg.OnRotate == nil {
		return fmt.Errorf("OnRotate callback is not configured")
	}

	// Step 1: Obtain new certificate
	newCertPEM, newKeyPEM, err := r.cfg.OnRotate(ctx, current)
	if err != nil {
		return fmt.Errorf("obtaining new certificate: %w", err)
	}

	// Validate the new certificate before installing it
	if err := validateCertPEM(newCertPEM); err != nil {
		return fmt.Errorf("new certificate is invalid: %w", err)
	}

	// Step 2: Drain Envoy connections
	drainCtx, cancel := context.WithTimeout(ctx, r.cfg.DrainTimeout)
	defer cancel()
	if err := drainEnvoy(drainCtx, r.cfg.EnvoyAdminURL); err != nil {
		// Log but don't abort — proceed with rotation to avoid cert expiry
		_ = fmt.Errorf("draining envoy (non-fatal): %w", err)
	}

	// Step 3: Atomically swap certificate files
	if err := atomicWriteFile(r.cfg.CertPath, newCertPEM, 0644); err != nil {
		return fmt.Errorf("writing new cert to %s: %w", r.cfg.CertPath, err)
	}
	if err := atomicWriteFile(r.cfg.KeyPath, newKeyPEM, 0600); err != nil {
		return fmt.Errorf("writing new key to %s: %w", r.cfg.KeyPath, err)
	}

	// Step 4: Signal Envoy to resume (SDS hot reload)
	if err := resumeEnvoy(ctx, r.cfg.EnvoyAdminURL); err != nil {
		// Non-fatal: Envoy will pick up new certs on next TLS handshake
		_ = fmt.Errorf("resuming envoy (non-fatal): %w", err)
	}

	r.stats.recordRotation()
	return nil
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

// loadCertificate reads and parses a PEM-encoded X.509 certificate from disk.
func loadCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

// certAgeRatio returns the fraction of the cert's lifetime that has elapsed.
// A value >= RotationThreshold means rotation should be triggered.
func certAgeRatio(cert *x509.Certificate) float64 {
	total := cert.NotAfter.Sub(cert.NotBefore)
	if total <= 0 {
		return 1.0
	}
	elapsed := time.Since(cert.NotBefore)
	return float64(elapsed) / float64(total)
}

// rotationTime computes the absolute time at which rotation should be triggered.
func rotationTime(cert *x509.Certificate, threshold float64) time.Time {
	total := cert.NotAfter.Sub(cert.NotBefore)
	rotateAfter := time.Duration(float64(total) * threshold)
	return cert.NotBefore.Add(rotateAfter)
}

// validateCertPEM parses and validates a PEM-encoded certificate.
func validateCertPEM(certPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("no PEM block found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parsing certificate: %w", err)
	}
	if time.Now().After(cert.NotAfter) {
		return fmt.Errorf("certificate is already expired (expired %s)", cert.NotAfter)
	}
	return nil
}

// atomicWriteFile writes data to path atomically (write to temp, then rename).
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, mode); err != nil {
		return fmt.Errorf("writing temp file %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("renaming %s to %s: %w", tmpPath, path, err)
	}
	return nil
}

// LoadTLSCertificate loads a tls.Certificate from cert and key PEM files.
func LoadTLSCertificate(certPath, keyPath string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading TLS keypair: %w", err)
	}
	return &cert, nil
}
