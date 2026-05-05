package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"
)

// Endpoint identifies a TLS endpoint to probe.
type Endpoint struct {
	// Name is a human-readable label, e.g. "payment-svc.prod".
	Name string
	// HostPort is the dial target, e.g. "payment-svc.prod:443".
	HostPort string
	// SNI to send (defaults to the host portion of HostPort).
	SNI string
	// ConnPerMin is an optional traffic hint used to rank migration targets.
	ConnPerMin int
}

// ProbeResult is the post-handshake state captured from one endpoint.
type ProbeResult struct {
	Endpoint         Endpoint      `json:"endpoint"`
	Reachable        bool          `json:"reachable"`
	HandshakeMS      int64         `json:"handshake_ms"`
	TLSVersion       string        `json:"tls_version,omitempty"`
	CipherSuite      string        `json:"cipher_suite,omitempty"`
	NegotiatedGroup  string        `json:"negotiated_group,omitempty"`
	LeafSubject      string        `json:"leaf_subject,omitempty"`
	LeafIssuer       string        `json:"leaf_issuer,omitempty"`
	LeafSigAlgorithm string        `json:"leaf_sig_algorithm,omitempty"`
	LeafExpires      string        `json:"leaf_expires,omitempty"`
	ChainLen         int           `json:"chain_len"`
	Classification   Classification `json:"classification"`
	Error            string        `json:"error,omitempty"`
}

// Probe performs a single TLS handshake against ep and fills in a ProbeResult.
//
// The probe is intentionally permissive (insecure verify) — the goal
// is to record what the server supports, not to validate the chain.
func Probe(ctx context.Context, ep Endpoint, timeout time.Duration) *ProbeResult {
	res := &ProbeResult{Endpoint: ep}
	if ep.HostPort == "" {
		res.Error = "empty host:port"
		res.Classification = ClassError
		return res
	}

	sni := ep.SNI
	if sni == "" {
		host, _, err := net.SplitHostPort(ep.HostPort)
		if err == nil {
			sni = host
		}
	}

	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: timeout}

	start := time.Now()
	rawConn, err := dialer.DialContext(dctx, "tcp", ep.HostPort)
	if err != nil {
		res.Error = fmt.Sprintf("dial: %v", err)
		res.Classification = ClassError
		return res
	}
	defer rawConn.Close()

	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec - probe-only, not a trust decision
		MinVersion:         tls.VersionTLS12,
	}
	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(dctx); err != nil {
		res.Error = fmt.Sprintf("handshake: %v", err)
		res.Classification = ClassError
		return res
	}
	defer tlsConn.Close()
	res.HandshakeMS = time.Since(start).Milliseconds()
	res.Reachable = true

	state := tlsConn.ConnectionState()
	res.TLSVersion = tlsVersion(state.Version)
	res.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	res.NegotiatedGroup = "(stdlib does not expose negotiated group; build -tags qveilpqc)"
	res.ChainLen = len(state.PeerCertificates)
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		res.LeafSubject = leaf.Subject.String()
		res.LeafIssuer = leaf.Issuer.String()
		res.LeafSigAlgorithm = sigAlgString(leaf)
		res.LeafExpires = leaf.NotAfter.Format(time.RFC3339)
	}

	res.Classification = Classify(res)
	return res
}

// ProbeAll runs Probe over every endpoint, with up to maxConcurrent in
// flight at once. Order of results matches the order of ep.
func ProbeAll(ctx context.Context, eps []Endpoint, timeout time.Duration, maxConcurrent int) []*ProbeResult {
	if maxConcurrent <= 0 {
		maxConcurrent = 16
	}
	out := make([]*ProbeResult, len(eps))
	sem := make(chan struct{}, maxConcurrent)
	done := make(chan int, len(eps))

	for i, ep := range eps {
		sem <- struct{}{}
		go func(i int, ep Endpoint) {
			defer func() { <-sem; done <- i }()
			out[i] = Probe(ctx, ep, timeout)
		}(i, ep)
	}
	for range eps {
		<-done
	}
	return out
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func sigAlgString(c *x509.Certificate) string {
	mldsa := map[string]string{
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	}
	for oid, name := range mldsa {
		if strings.Contains(string(c.RawTBSCertificate), oid) {
			return name
		}
	}
	return c.SignatureAlgorithm.String()
}
