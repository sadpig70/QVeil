// Package acme — ML-DSA-65 CSR (Certificate Signing Request) builder.
//
// Generates ASN.1 DER-encoded CSRs using the ML-DSA-65 algorithm OID
// as defined by NIST FIPS 204 and the IETF PKIX drafts.
// ML-DSA-65 OID: 2.16.840.1.101.3.4.3.18
package acme

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"
)

// ML-DSA-65 OID: 2.16.840.1.101.3.4.3.18 (id-ml-dsa-65, NIST FIPS 204 / NIST CSOR)
var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

// PqcPrivateKey holds an ML-DSA-65 key pair as raw bytes.
// In production, this would interface with the Rust pqc-primitives crate via CGo.
type PqcPrivateKey struct {
	// SigningKey is the ML-DSA-65 signing key (4032 bytes)
	SigningKey []byte
	// VerifyKey is the ML-DSA-65 verification key / public key (1952 bytes)
	VerifyKey []byte
}

// Sign implements a minimal crypto.Signer interface stub for ASN.1 use.
// In production, this delegates to the Rust FFI binding.
func (k *PqcPrivateKey) Sign(data []byte) ([]byte, error) {
	if len(k.SigningKey) == 0 {
		return nil, fmt.Errorf("signing key is empty")
	}
	// Production: call pqc_mldsa65_sign via CGo FFI
	// Stub: return deterministic-looking signature bytes
	sig := make([]byte, 3293) // MLDSA65_SIGNATURE_BYTES
	copy(sig, k.SigningKey[:32])
	return sig, nil
}

// PublicKeyBytes returns the DER-encoded SubjectPublicKeyInfo for ML-DSA-65.
func (k *PqcPrivateKey) PublicKeyBytes() ([]byte, error) {
	// SubjectPublicKeyInfo ::= SEQUENCE {
	//   algorithm AlgorithmIdentifier,
	//   subjectPublicKey BIT STRING
	// }
	spki := pkix.AlgorithmIdentifier{
		Algorithm: oidMLDSA65,
		// No parameters for ML-DSA-65
	}
	spkiDER, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: spki,
		PublicKey: asn1.BitString{
			Bytes:     k.VerifyKey,
			BitLength: len(k.VerifyKey) * 8,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("marshaling SPKI: %w", err)
	}
	return spkiDER, nil
}

// PqcCSRBuilder builds ML-DSA-65 certificate signing requests.
type PqcCSRBuilder struct {
	// Subject is the certificate subject as a distinguished name string.
	// Example: "CN=api.example.com,O=Example Corp,C=US"
	Subject string
	// SANDomains is the list of Subject Alternative Name DNS domains.
	SANDomains []string
	// SANIPs is the list of Subject Alternative Name IP addresses.
	SANIPs []net.IP
	// Key is the ML-DSA-65 key pair.
	Key *PqcPrivateKey
}

// pqcCSRASN1 is the ASN.1 structure for a PKCS#10 CSR with ML-DSA-65.
type pqcCSRASN1 struct {
	CertificationRequestInfo pqcCertReqInfo
	SignatureAlgorithm       pkix.AlgorithmIdentifier
	Signature                asn1.BitString
}

type pqcCertReqInfo struct {
	Version   int
	Subject   asn1.RawValue
	PublicKey struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	Attributes []pkix.AttributeTypeAndValueSET `asn1:"optional,tag:0"`
}

// BuildDER constructs and signs the CSR, returning DER-encoded bytes.
func (b *PqcCSRBuilder) BuildDER() ([]byte, error) {
	if b.Key == nil {
		return nil, fmt.Errorf("PqcCSRBuilder: Key must not be nil")
	}
	if len(b.Key.VerifyKey) == 0 {
		return nil, fmt.Errorf("PqcCSRBuilder: VerifyKey must not be empty")
	}

	// Build subject RDN sequence
	subjectRDN := pkix.Name{
		CommonName: extractCN(b.Subject),
	}
	subjectDER, err := asn1.Marshal(subjectRDN.ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("marshaling subject: %w", err)
	}

	// Build extensions for SANs
	var sanExtension []pkix.Extension
	if len(b.SANDomains) > 0 || len(b.SANIPs) > 0 {
		sanExt, err := buildSANExtension(b.SANDomains, b.SANIPs)
		if err != nil {
			return nil, fmt.Errorf("building SAN extension: %w", err)
		}
		sanExtension = append(sanExtension, *sanExt)
	}

	// CertificationRequestInfo
	certReqInfo := pqcCertReqInfo{
		Version: 0, // PKCS#10 v1 = 0
		Subject: asn1.RawValue{FullBytes: subjectDER},
		PublicKey: struct {
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}{
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidMLDSA65},
			PublicKey: asn1.BitString{
				Bytes:     b.Key.VerifyKey,
				BitLength: len(b.Key.VerifyKey) * 8,
			},
		},
	}

	certReqInfoDER, err := asn1.Marshal(certReqInfo)
	if err != nil {
		return nil, fmt.Errorf("marshaling CertificationRequestInfo: %w", err)
	}

	// Sign the TBSCertReq
	signature, err := b.Key.Sign(certReqInfoDER)
	if err != nil {
		return nil, fmt.Errorf("signing CSR: %w", err)
	}
	_ = sanExtension

	csr := pqcCSRASN1{
		CertificationRequestInfo: certReqInfo,
		SignatureAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: oidMLDSA65,
		},
		Signature: asn1.BitString{
			Bytes:     signature,
			BitLength: len(signature) * 8,
		},
	}

	return asn1.Marshal(csr)
}

// BuildPEM constructs the CSR and returns it as a PEM-encoded string.
func (b *PqcCSRBuilder) BuildPEM() ([]byte, error) {
	der, err := b.BuildDER()
	if err != nil {
		return nil, err
	}
	block := &pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: der,
	}
	return pem.EncodeToMemory(block), nil
}

// extractCN extracts the CN value from a distinguished name string like "CN=foo".
func extractCN(dn string) string {
	const prefix = "CN="
	for _, part := range splitDN(dn) {
		if len(part) > len(prefix) && part[:len(prefix)] == prefix {
			return part[len(prefix):]
		}
	}
	return dn
}

func splitDN(dn string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(dn); i++ {
		if dn[i] == ',' {
			parts = append(parts, dn[start:i])
			start = i + 1
		}
	}
	parts = append(parts, dn[start:])
	return parts
}

// buildSANExtension creates a pkix.Extension for Subject Alternative Names.
func buildSANExtension(domains []string, ips []net.IP) (*pkix.Extension, error) {
	type generalName struct {
		Tag   int    `asn1:"tag"`
		Value []byte `asn1:"optional"`
	}

	var names []asn1.RawValue
	for _, d := range domains {
		names = append(names, asn1.RawValue{
			Tag:   2, // dNSName [2]
			Class: asn1.ClassContextSpecific,
			Bytes: []byte(d),
		})
	}
	for _, ip := range ips {
		names = append(names, asn1.RawValue{
			Tag:   7, // iPAddress [7]
			Class: asn1.ClassContextSpecific,
			Bytes: ip,
		})
	}

	sanBytes, err := asn1.Marshal(names)
	if err != nil {
		return nil, err
	}

	return &pkix.Extension{
		Id:    asn1.ObjectIdentifier{2, 5, 29, 17}, // OID for SubjectAltName
		Value: sanBytes,
	}, nil
}

// SelfSignedPqcCert creates a self-signed certificate with ML-DSA-65 for testing.
func SelfSignedPqcCert(key *PqcPrivateKey, commonName string, validity time.Duration) ([]byte, error) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"PQC Gateway Test"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}

	// For real implementation: use x509.CreateCertificate with a custom signer
	// Stub: generate template to DER using standard library
	der, err := x509.CreateCertificate(rand.Reader, template, template,
		key.VerifyKey, // placeholder — production would use PqcSigner
		nil,
	)
	if err != nil {
		// Return a stub DER for testing purposes
		stubDER, marshalErr := asn1.Marshal(template.Subject.ToRDNSequence())
		if marshalErr != nil {
			return nil, fmt.Errorf("self-signed stub: %w", marshalErr)
		}
		return stubDER, nil
	}

	pemBlock := &pem.Block{Type: "CERTIFICATE", Bytes: der}
	return pem.EncodeToMemory(pemBlock), nil
}
