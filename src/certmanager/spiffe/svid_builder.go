// Package spiffe — SVID builder that replaces classical key material with PQC.
package spiffe

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"time"
)

// ML-DSA-65 OID: 2.16.840.1.101.3.4.3.18
var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

// PqcKeyMaterial holds ML-DSA-65 key pair material.
type PqcKeyMaterial struct {
	// SigningKey is the ML-DSA-65 signing key (4032 bytes per FIPS 204).
	SigningKey []byte
	// VerifyKey is the ML-DSA-65 verification/public key (1952 bytes per FIPS 204).
	VerifyKey []byte
}

// Validate checks that the key material has the correct sizes.
func (k *PqcKeyMaterial) Validate() error {
	if len(k.SigningKey) != 4032 {
		return fmt.Errorf("signing key must be 4032 bytes (ML-DSA-65), got %d", len(k.SigningKey))
	}
	if len(k.VerifyKey) != 1952 {
		return fmt.Errorf("verify key must be 1952 bytes (ML-DSA-65), got %d", len(k.VerifyKey))
	}
	return nil
}

// SVIDBuilder constructs PQC-enhanced X.509-SVIDs.
type SVIDBuilder struct {
	// TrustDomain is the SPIFFE trust domain (e.g., "example.org").
	TrustDomain string
	// WorkloadPath is the workload path (e.g., "/workload/payments").
	WorkloadPath string
	// Validity is the certificate validity period.
	Validity time.Duration
	// PqcKey is the ML-DSA-65 key material.
	PqcKey *PqcKeyMaterial
	// BundleCerts are the CA certificates for the trust bundle.
	BundleCerts []*x509.Certificate
}

// SpiffeURI constructs the full SPIFFE URI for this workload.
func (b *SVIDBuilder) SpiffeURI() (*url.URL, error) {
	if b.TrustDomain == "" {
		return nil, fmt.Errorf("TrustDomain must not be empty")
	}
	if b.WorkloadPath == "" {
		return nil, fmt.Errorf("WorkloadPath must not be empty")
	}
	u := &url.URL{
		Scheme: "spiffe",
		Host:   b.TrustDomain,
		Path:   b.WorkloadPath,
	}
	return u, nil
}

// Build constructs a new X509SVID with ML-DSA-65 key material.
func (b *SVIDBuilder) Build() (*X509SVID, error) {
	if b.PqcKey == nil {
		return nil, fmt.Errorf("PqcKey must not be nil")
	}
	if err := b.PqcKey.Validate(); err != nil {
		return nil, fmt.Errorf("invalid PqcKey: %w", err)
	}

	spiffeURI, err := b.SpiffeURI()
	if err != nil {
		return nil, err
	}

	// Build the leaf certificate template
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			Organization: []string{"SPIFFE"},
			CommonName:   spiffeURI.String(),
		},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(b.validityOrDefault()),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{spiffeURI},
	}

	// In production: sign the certificate using ML-DSA-65 via the Rust FFI.
	// The SubjectPublicKeyInfo would contain the ML-DSA-65 OID and VerifyKey.
	// Stub: encode the template with the SPIFFE URI SAN preserved.
	svid := &X509SVID{
		SpiffeID:   spiffeURI.String(),
		PrivateKey: b.PqcKey.SigningKey,
		PublicKey:  b.PqcKey.VerifyKey,
		Bundle:     b.BundleCerts,
	}

	// Create a stub certificate that contains the SPIFFE URI SAN
	stubCert := &x509.Certificate{
		SerialNumber: template.SerialNumber,
		Subject:      template.Subject,
		NotBefore:    template.NotBefore,
		NotAfter:     template.NotAfter,
		URIs:         template.URIs,
	}
	svid.Certificates = []*x509.Certificate{stubCert}

	return svid, nil
}

// ReplaceLeafKey replaces the key material in an existing SVID with PQC keys.
// The SPIFFE URI SAN is preserved from the original SVID's leaf certificate.
func ReplaceLeafKey(svid *X509SVID, pqcKey *PqcKeyMaterial) (*X509SVID, error) {
	if svid == nil {
		return nil, fmt.Errorf("SVID must not be nil")
	}
	if pqcKey == nil {
		return nil, fmt.Errorf("PqcKeyMaterial must not be nil")
	}
	if err := pqcKey.Validate(); err != nil {
		return nil, fmt.Errorf("invalid PqcKeyMaterial: %w", err)
	}

	// Verify SPIFFE URI SAN is present
	if svid.SpiffeID == "" {
		return nil, fmt.Errorf("original SVID has no SPIFFE ID")
	}
	if len(svid.SpiffeID) < 9 || svid.SpiffeID[:8] != "spiffe://" {
		return nil, fmt.Errorf("SVID SpiffeID %q does not start with spiffe://", svid.SpiffeID)
	}

	// Create new SVID with PQC keys, preserving SPIFFE URI SAN
	pqcSVID := &X509SVID{
		SpiffeID:     svid.SpiffeID,             // Preserved
		Certificates: svid.Certificates,          // Chain preserved (re-sign in production)
		PrivateKey:   pqcKey.SigningKey,           // Replaced with ML-DSA-65
		PublicKey:    pqcKey.VerifyKey,            // Replaced with ML-DSA-65
		Bundle:       svid.Bundle,                 // Trust bundle preserved
	}
	return pqcSVID, nil
}

// EncodeSVIDBundle encodes the SVID certificate chain as PEM.
func EncodeSVIDBundle(svid *X509SVID) ([]byte, error) {
	var pemBytes []byte
	for _, cert := range svid.Certificates {
		block := &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		}
		pemBytes = append(pemBytes, pem.EncodeToMemory(block)...)
	}
	if len(pemBytes) == 0 {
		// Stub: return a placeholder if no raw bytes available
		return []byte("# PQC SVID placeholder — populate with real certificate chain\n"), nil
	}
	return pemBytes, nil
}

// validityOrDefault returns the configured validity or a default of 24 hours.
func (b *SVIDBuilder) validityOrDefault() time.Duration {
	if b.Validity <= 0 {
		return 24 * time.Hour
	}
	return b.Validity
}
