// Package crosssign produces a cross-signed certificate chain that bridges
// an existing classical (RSA / ECDSA) trust root to a new PQC (ML-DSA)
// intermediate.
//
// Two supported flows:
//
//  1. Cross-sign the PQC intermediate's public key with the classical root.
//     The resulting cert has classical signature, PQC subject key. Browsers
//     that trust the classical root accept the chain; clients that only
//     trust the PQC root use the parallel chain.
//
//  2. Cross-sign the classical intermediate's public key with the PQC root
//     for the inverse direction during rip-and-replace migrations.
package crosssign

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// CrossSignRequest captures the inputs for one cross-sign operation.
type CrossSignRequest struct {
	// SubjectCSR is the CSR for the certificate to cross-sign. Its public
	// key is used as-is; the signature on the CSR is verified by the caller
	// before invoking CrossSign.
	SubjectCSR *x509.CertificateRequest

	// IssuerCert is the cross-signing CA's certificate (e.g. the existing
	// classical root, or its dedicated cross-signing intermediate).
	IssuerCert *x509.Certificate

	// IssuerKey is the cross-signing CA's private key. Must implement
	// crypto.Signer. For ML-DSA roots this is a liboqs-backed signer; the
	// crypto.Signer interface alone is insufficient, see SignerWithAlg.
	IssuerKey crypto.Signer

	// SignatureAlgorithm overrides the signature algorithm. Required when
	// IssuerKey is a PQC signer because Go's stdlib will not auto-pick.
	SignatureAlgorithm x509.SignatureAlgorithm

	// NotBefore / NotAfter define the validity window. Defaults to
	// (now, now + 1 year) if zero.
	NotBefore time.Time
	NotAfter  time.Time

	// Serial number override. If nil a random 128-bit serial is generated.
	Serial *big.Int

	// IsCA marks the cross-signed certificate as a CA. Almost always true
	// for cross-signing scenarios.
	IsCA bool

	// PathLen is forwarded to BasicConstraints when IsCA is true.
	PathLen int

	// ExtraExtensions allows the caller to attach hybrid-chain markers,
	// CA Issuers AIA pointers, etc.
	ExtraExtensions []pkix.Extension
}

// SignerWithAlg lets non-stdlib (PQC) signers report which signature
// algorithm they actually produce. The `crypto.Signer` interface alone is
// agnostic to algorithm.
type SignerWithAlg interface {
	crypto.Signer
	X509SignatureAlgorithm() x509.SignatureAlgorithm
}

// CrossSign produces a cross-signed certificate from the request.
//
// The returned bytes are the DER-encoded certificate. Use PEMEncode for
// pretty-printing.
func CrossSign(req *CrossSignRequest) ([]byte, error) {
	if req == nil || req.SubjectCSR == nil {
		return nil, errors.New("CrossSignRequest and SubjectCSR are required")
	}
	if req.IssuerCert == nil {
		return nil, errors.New("issuer certificate is required")
	}
	if req.IssuerKey == nil {
		return nil, errors.New("issuer private key is required")
	}
	if req.SubjectCSR.PublicKey == nil {
		return nil, errors.New("CSR has no public key")
	}

	// Verify the CSR's self-signature (defence in depth — the operator
	// script verifies first as well).
	if err := req.SubjectCSR.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature: %w", err)
	}

	notBefore := req.NotBefore
	if notBefore.IsZero() {
		notBefore = time.Now().Add(-5 * time.Minute)
	}
	notAfter := req.NotAfter
	if notAfter.IsZero() {
		notAfter = notBefore.Add(365 * 24 * time.Hour)
	}

	serial := req.Serial
	if serial == nil {
		s, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return nil, fmt.Errorf("generate serial: %w", err)
		}
		serial = s
	}

	sigAlg := req.SignatureAlgorithm
	if sigAlg == x509.UnknownSignatureAlgorithm {
		if sa, ok := req.IssuerKey.(SignerWithAlg); ok {
			sigAlg = sa.X509SignatureAlgorithm()
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               req.SubjectCSR.Subject,
		DNSNames:              req.SubjectCSR.DNSNames,
		EmailAddresses:        req.SubjectCSR.EmailAddresses,
		IPAddresses:           req.SubjectCSR.IPAddresses,
		URIs:                  req.SubjectCSR.URIs,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  req.IsCA,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		SignatureAlgorithm: sigAlg,
		ExtraExtensions:    req.ExtraExtensions,
	}
	if req.IsCA {
		tmpl.MaxPathLen = req.PathLen
		tmpl.MaxPathLenZero = req.PathLen == 0
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		tmpl,
		req.IssuerCert,
		req.SubjectCSR.PublicKey,
		req.IssuerKey,
	)
	if err != nil {
		return nil, fmt.Errorf("create cross-signed certificate: %w", err)
	}
	return der, nil
}

// PEMEncode returns the PEM-encoded form of a DER certificate.
func PEMEncode(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// ParseCSR is a convenience wrapper that decodes a PEM-encoded CSR.
func ParseCSR(pemBytes []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found in input")
	}
	if block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("unexpected PEM type %q", block.Type)
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

// ParseCertificate is a convenience wrapper that decodes a PEM-encoded cert.
func ParseCertificate(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found in input")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("unexpected PEM type %q", block.Type)
	}
	return x509.ParseCertificate(block.Bytes)
}
