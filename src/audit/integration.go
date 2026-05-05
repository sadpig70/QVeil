// Package audit — integration shims for CertManager, qveil sign, and the
// operator. These thin helpers keep the call-sites in the existing packages
// readable while providing a single place to evolve event taxonomy.
package audit

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"time"
)

// FingerprintFromCert returns the standard `sha256:<hex>` fingerprint of the
// SubjectPublicKeyInfo of an x509 certificate. This is the same fingerprint
// used elsewhere in QVeil for key identity.
func FingerprintFromCert(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	return FingerprintFromSPKI(cert.RawSubjectPublicKeyInfo)
}

// FingerprintFromSPKI hashes a raw SubjectPublicKeyInfo blob.
func FingerprintFromSPKI(spki []byte) string {
	sum := sha256.Sum256(spki)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// LogKeyCreated is invoked by the cert-rotator when it generates a fresh key.
func LogKeyCreated(ctx context.Context, l *AuditLogger, actor, fingerprint, alg string) error {
	e := NewEvent(EventKeyCreated, actor, fingerprint, map[string]string{
		"alg":    alg,
		"source": "cert-rotator",
	})
	return l.LogEvent(ctx, &e)
}

// LogKeyRotated is invoked when a key is replaced. The new fingerprint is
// the primary identifier; old_key_fingerprint is preserved for the chain.
func LogKeyRotated(ctx context.Context, l *AuditLogger, actor, newFP, oldFP string, meta map[string]string) error {
	e := NewEvent(EventKeyRotated, actor, newFP, meta)
	e.OldKeyFingerprint = oldFP
	return l.LogEvent(ctx, &e)
}

// LogKeyRetired is invoked when a key is removed from active use.
// The retired key's fingerprint is captured as old_key_fingerprint; the
// primary KeyFingerprint is left empty since no successor is implied.
func LogKeyRetired(ctx context.Context, l *AuditLogger, actor, oldFP, reason string) error {
	e := NewEvent(EventKeyRetired, actor, "", map[string]string{
		"reason":     reason,
		"retired_at": time.Now().UTC().Format(time.RFC3339),
	})
	e.OldKeyFingerprint = oldFP
	return l.LogEvent(ctx, &e)
}

// LogSignatureProduced is invoked by the qveil CLI signing path and by the
// HTTP handlers in src/operator/webhook/.
func LogSignatureProduced(ctx context.Context, l *AuditLogger, actor, fingerprint, alg, target string) error {
	e := NewEvent(EventSignatureProduced, actor, fingerprint, map[string]string{
		"alg":    alg,
		"target": target,
	})
	return l.LogEvent(ctx, &e)
}

// LogCertIssued is invoked by CertManager after each successful CSR signing.
func LogCertIssued(ctx context.Context, l *AuditLogger, actor string, cert *x509.Certificate, ca string) error {
	if cert == nil {
		return fmt.Errorf("nil certificate")
	}
	fp := FingerprintFromCert(cert)
	meta := map[string]string{
		"cert_serial":   fmt.Sprintf("0x%x", cert.SerialNumber),
		"ca":            ca,
		"subject":       cert.Subject.String(),
		"not_after":     cert.NotAfter.UTC().Format(time.RFC3339),
		"sig_algorithm": cert.SignatureAlgorithm.String(),
	}
	e := NewEvent(EventCertIssued, actor, fp, meta)
	return l.LogEvent(ctx, &e)
}

// LogCertRevoked is invoked by CertManager when revoking a previously
// issued certificate.
func LogCertRevoked(ctx context.Context, l *AuditLogger, actor, fingerprint, serial, reason string) error {
	e := NewEvent(EventCertRevoked, actor, fingerprint, map[string]string{
		"cert_serial": serial,
		"reason":      reason,
	})
	return l.LogEvent(ctx, &e)
}
