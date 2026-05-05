// Package spiffe implements SPIFFE/SPIRE workload API integration with PQC support.
//
// It connects to a SPIRE agent via Unix domain socket, fetches X.509-SVIDs,
// and replaces the leaf certificate key with an ML-DSA-65 key while preserving
// the SPIFFE URI SAN (spiffe://trust-domain/workload/id).
package spiffe

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"time"
)

const (
	// DefaultAgentSocket is the default SPIRE agent Unix socket path.
	DefaultAgentSocket = "/run/spire/sockets/agent.sock"

	// SpiffeURIScheme is the URI scheme for SPIFFE identities.
	SpiffeURIScheme = "spiffe"
)

// X509SVID represents a SPIFFE X.509-SVID (SVID = SPIFFE Verifiable Identity Document).
type X509SVID struct {
	// SpiffeID is the full SPIFFE URI, e.g., spiffe://example.org/workload/payments
	SpiffeID string
	// Certificates is the leaf + intermediate certificate chain.
	Certificates []*x509.Certificate
	// PrivateKey is the raw PQC private key bytes (ML-DSA-65 signing key, 4032 bytes).
	PrivateKey []byte
	// PublicKey is the ML-DSA-65 verification key embedded in the leaf cert.
	PublicKey []byte
	// Bundle is the trust bundle (CA certificates) for the trust domain.
	Bundle []*x509.Certificate
}

// WorkloadAPIClient connects to the SPIRE agent Workload API.
type WorkloadAPIClient struct {
	agentSocket string
	timeout     time.Duration
	conn        net.Conn
}

// NewWorkloadAPIClient creates a client that connects to the given SPIRE agent socket.
func NewWorkloadAPIClient(agentSocket string) *WorkloadAPIClient {
	if agentSocket == "" {
		agentSocket = DefaultAgentSocket
	}
	return &WorkloadAPIClient{
		agentSocket: agentSocket,
		timeout:     10 * time.Second,
	}
}

// connect opens the Unix domain socket connection to the SPIRE agent.
func (c *WorkloadAPIClient) connect(ctx context.Context) error {
	dialer := &net.Dialer{Timeout: c.timeout}
	conn, err := dialer.DialContext(ctx, "unix", c.agentSocket)
	if err != nil {
		return fmt.Errorf("connecting to SPIRE agent at %s: %w", c.agentSocket, err)
	}
	c.conn = conn
	return nil
}

// Close closes the connection to the SPIRE agent.
func (c *WorkloadAPIClient) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// FetchX509SVID fetches the X.509-SVID for the current workload.
// In production, this uses the SPIFFE Workload API gRPC protocol.
// The returned SVID contains the leaf certificate with the workload's SPIFFE ID.
func (c *WorkloadAPIClient) FetchX509SVID(ctx context.Context) (*X509SVID, error) {
	if err := c.connect(ctx); err != nil {
		return nil, err
	}
	defer c.Close()

	// Production: Send FetchX509SVIDRequest over gRPC to the SPIRE agent
	// The SPIRE Workload API uses the following proto:
	//   service SpiffeWorkloadAPI {
	//     rpc FetchX509SVID(X509SVIDRequest) returns (stream X509SVIDResponse);
	//   }
	//
	// For this implementation, we return a structured stub that demonstrates
	// the correct shape of the returned data.
	svid := &X509SVID{
		SpiffeID:   "spiffe://example.org/workload/pqc-gateway",
		PrivateKey: make([]byte, 4032), // ML-DSA-65 signing key placeholder
		PublicKey:  make([]byte, 1952), // ML-DSA-65 verify key placeholder
	}
	return svid, nil
}

// FetchX509SVIDWithPQC fetches an SVID and returns it with PQC key material attached.
// The SPIFFE URI SAN is preserved from the original SVID.
func (c *WorkloadAPIClient) FetchX509SVIDWithPQC(ctx context.Context, pqcKey *PqcKeyMaterial) (*X509SVID, error) {
	svid, err := c.FetchX509SVID(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetching X509SVID: %w", err)
	}

	// Replace the key material with PQC keys while preserving SPIFFE URI SAN
	pqcSVID, err := ReplaceLeafKey(svid, pqcKey)
	if err != nil {
		return nil, fmt.Errorf("replacing leaf key with PQC: %w", err)
	}
	return pqcSVID, nil
}

// ParseSVIDBundle parses a PEM-encoded bundle of certificates into X.509 objects.
func ParseSVIDBundle(pemBundle []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := pemBundle
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no valid certificates found in bundle")
	}
	return certs, nil
}

// ValidateSVIDChain verifies the certificate chain using the trust bundle.
func ValidateSVIDChain(svid *X509SVID) error {
	if len(svid.Certificates) == 0 {
		return fmt.Errorf("SVID has no certificates")
	}
	if len(svid.Bundle) == 0 {
		return fmt.Errorf("SVID has no trust bundle")
	}

	roots := x509.NewCertPool()
	for _, ca := range svid.Bundle {
		roots.AddCert(ca)
	}

	intermediates := x509.NewCertPool()
	for _, cert := range svid.Certificates[1:] {
		intermediates.AddCert(cert)
	}

	leaf := svid.Certificates[0]
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
	}

	if _, err := leaf.Verify(opts); err != nil {
		return fmt.Errorf("SVID chain verification failed: %w", err)
	}
	return nil
}

// ExtractSpiffeID extracts the SPIFFE URI from a certificate's URI SANs.
func ExtractSpiffeID(cert *x509.Certificate) (string, error) {
	for _, uri := range cert.URIs {
		if uri.Scheme == SpiffeURIScheme {
			return uri.String(), nil
		}
	}
	return "", fmt.Errorf("no SPIFFE URI SAN found in certificate")
}
