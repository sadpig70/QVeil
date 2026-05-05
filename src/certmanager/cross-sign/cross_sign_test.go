package crosssign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// helper: create a self-signed CA so tests can produce real cross-signs.
func newRSARootCA(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Classical Root", Organization: []string{"QVeil"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}
	return cert, key
}

// helper: create a CSR for a fictional intermediate (we use ECDSA here as a
// stand-in for ML-DSA; the cross-signer doesn't care about the subject key
// type, only that the issuer can sign over it).
func newIntermediateCSR(t *testing.T) *x509.CertificateRequest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ec keygen: %v", err)
	}
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "Test PQC Intermediate", Organization: []string{"QVeil"}},
		DNSNames: []string{"intermediate.qveil.io"},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	return csr
}

func TestCrossSign_HappyPath(t *testing.T) {
	root, rootKey := newRSARootCA(t)
	csr := newIntermediateCSR(t)

	der, err := CrossSign(&CrossSignRequest{
		SubjectCSR:         csr,
		IssuerCert:         root,
		IssuerKey:          rootKey,
		SignatureAlgorithm: x509.SHA256WithRSA,
		IsCA:               true,
		PathLen:            1,
	})
	if err != nil {
		t.Fatalf("CrossSign: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cert.Subject.CommonName != "Test PQC Intermediate" {
		t.Fatalf("subject CN mismatch: %q", cert.Subject.CommonName)
	}
	if !cert.IsCA {
		t.Fatalf("expected IsCA=true")
	}
	if cert.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Fatalf("sig alg mismatch: got %s", cert.SignatureAlgorithm)
	}

	// Verify against the issuer.
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Fatalf("verify against root: %v", err)
	}

	pem := PEMEncode(der)
	if len(pem) == 0 || string(pem[:11]) != "-----BEGIN " {
		t.Fatalf("PEMEncode produced unexpected output")
	}
}

func TestCrossSign_RejectsNilInputs(t *testing.T) {
	if _, err := CrossSign(nil); err == nil {
		t.Fatalf("expected error for nil request")
	}
	if _, err := CrossSign(&CrossSignRequest{}); err == nil {
		t.Fatalf("expected error for empty request")
	}
}

func TestCrossSign_RejectsTamperedCSR(t *testing.T) {
	root, rootKey := newRSARootCA(t)
	csr := newIntermediateCSR(t)

	// Flip a bit in the signature so CheckSignature fails.
	if len(csr.Signature) == 0 {
		t.Fatalf("csr has no signature")
	}
	csr.Signature[0] ^= 0xFF

	_, err := CrossSign(&CrossSignRequest{
		SubjectCSR:         csr,
		IssuerCert:         root,
		IssuerKey:          rootKey,
		SignatureAlgorithm: x509.SHA256WithRSA,
		IsCA:               true,
	})
	if err == nil {
		t.Fatalf("expected CSR signature error")
	}
}

func TestParseHelpers(t *testing.T) {
	root, _ := newRSARootCA(t)
	pemCert := PEMEncode(root.Raw)
	parsed, err := ParseCertificate(pemCert)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if parsed.Subject.CommonName != "Test Classical Root" {
		t.Fatalf("unexpected CN: %q", parsed.Subject.CommonName)
	}

	if _, err := ParseCertificate([]byte("not pem")); err == nil {
		t.Fatalf("expected error on garbage input")
	}
	if _, err := ParseCSR([]byte("not pem")); err == nil {
		t.Fatalf("expected error on garbage CSR input")
	}
}
