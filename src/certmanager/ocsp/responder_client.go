// responder_client.go — HTTP client for OCSP responder communication.
//
// QVeil v0.2 — Track A / Feature A2.
//
// Implements RFC 6960 over HTTP. ML-DSA OCSP responses are 3.5 KB+ rather
// than the ~500 B typical for RSA, so we set generous body-read limits and
// timeouts. We also recognize ML-DSA signature OIDs in parsed responses so
// the rest of the staple pipeline can treat them as first-class.
package ocsp

import (
	"bytes"
	"context"
	"crypto"
	_ "crypto/sha1" //nolint:gosec // Registers SHA-1 hasher; required by RFC 6960 OCSP CertID.
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/crypto/ocsp"
)

// Default tunables. All overridable via ResponderClient fields.
const (
	defaultTimeout    = 10 * time.Second
	defaultMaxRetries = 3
	// 64 KiB caps the OCSP response body. ML-DSA responses are ~3.5 KB,
	// ML-DSA-87 with chained intermediates can approach 8 KB, so 64 KiB
	// is a generous safety margin without being abusable.
	defaultMaxBodyBytes = 64 * 1024
)

// ML-DSA signature algorithm OIDs (FIPS 204 / draft-ietf-lamps-dilithium-certificates).
//
//	id-ml-dsa-44 OBJECT IDENTIFIER ::= { 2.16.840.1.101.3.4.3.17 }
//	id-ml-dsa-65 OBJECT IDENTIFIER ::= { 2.16.840.1.101.3.4.3.18 }
//	id-ml-dsa-87 OBJECT IDENTIFIER ::= { 2.16.840.1.101.3.4.3.19 }
var (
	oidMlDsa44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMlDsa65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMlDsa87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// ErrNoIssuer is returned if RequestOCSP is called without an issuer cert.
var ErrNoIssuer = errors.New("ocsp: issuer certificate required to build OCSP request")

// ResponderClient performs OCSP fetches with retries and bounded latency.
type ResponderClient struct {
	// HTTP is the underlying HTTP client. If nil, a default with
	// defaultTimeout is used.
	HTTP *http.Client
	// MaxRetries is the number of attempts after the first failure.
	MaxRetries int
	// MaxBodyBytes caps the response body size to mitigate memory pressure.
	MaxBodyBytes int64
	// UserAgent is sent with each request for operability.
	UserAgent string
}

// NewResponderClient constructs a ResponderClient with sensible defaults.
func NewResponderClient() *ResponderClient {
	return &ResponderClient{
		HTTP:         &http.Client{Timeout: defaultTimeout},
		MaxRetries:   defaultMaxRetries,
		MaxBodyBytes: defaultMaxBodyBytes,
		UserAgent:    "QVeil-OCSP-Stapler/0.2",
	}
}

// RequestOCSP fetches an OCSP response from responderURL for the given
// (cert, issuer) pair, parses it, and converts it into the cache-friendly
// OCSPResponse shape. Retries with exponential backoff on transient errors.
//
// Network errors and HTTP 5xx are retried; HTTP 4xx and parse errors fail fast.
func (rc *ResponderClient) RequestOCSP(
	ctx context.Context,
	responderURL string,
	cert, issuer *x509.Certificate,
) (*OCSPResponse, error) {
	if issuer == nil {
		return nil, ErrNoIssuer
	}
	if cert == nil {
		return nil, errors.New("ocsp: cert is required")
	}

	reqBytes, err := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: crypto.SHA1})
	if err != nil {
		return nil, fmt.Errorf("ocsp: build request: %w", err)
	}

	httpClient := rc.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultTimeout}
	}
	maxBody := rc.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}

	var lastErr error
	attempts := rc.MaxRetries + 1
	if attempts < 1 {
		attempts = 1
	}

	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			// Exponential backoff: 100ms, 200ms, 400ms, ...
			backoff := time.Duration(100*(1<<attempt)) * time.Millisecond
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, responderURL,
			bytes.NewReader(reqBytes))
		if err != nil {
			return nil, fmt.Errorf("ocsp: build http request: %w", err)
		}
		req.Header.Set("Content-Type", "application/ocsp-request")
		req.Header.Set("Accept", "application/ocsp-response")
		if rc.UserAgent != "" {
			req.Header.Set("User-Agent", rc.UserAgent)
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("ocsp: http: %w", err)
			continue
		}

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("ocsp: read body: %w", readErr)
			continue
		}

		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("ocsp: responder %s returned %d", responderURL, resp.StatusCode)
			continue
		}
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("ocsp: responder %s returned %d (no retry)",
				responderURL, resp.StatusCode)
		}

		parsed, err := ocsp.ParseResponseForCert(body, cert, issuer)
		if err != nil {
			return nil, fmt.Errorf("ocsp: parse response: %w", err)
		}

		return toOCSPResponse(body, parsed), nil
	}

	if lastErr == nil {
		lastErr = errors.New("ocsp: exhausted retries with no specific error")
	}
	return nil, lastErr
}

// toOCSPResponse converts the parsed golang.org/x/crypto/ocsp.Response into
// our cache-friendly OCSPResponse, mapping numeric status to a string and
// detecting ML-DSA signature algorithms by OID.
func toOCSPResponse(raw []byte, parsed *ocsp.Response) *OCSPResponse {
	status := "unknown"
	switch parsed.Status {
	case ocsp.Good:
		status = "good"
	case ocsp.Revoked:
		status = "revoked"
	case ocsp.Unknown:
		status = "unknown"
	}

	return &OCSPResponse{
		Raw:          raw,
		ProducedAt:   parsed.ProducedAt,
		ThisUpdate:   parsed.ThisUpdate,
		NextUpdate:   parsed.NextUpdate,
		Status:       status,
		SignatureAlg: signatureAlgName(parsed),
	}
}

// signatureAlgName picks a human-readable label for the responder's signing
// algorithm. ML-DSA OIDs are recognized explicitly because the standard
// library does not yet map them.
func signatureAlgName(parsed *ocsp.Response) string {
	// SignatureAlgorithm is x509.SignatureAlgorithm; if zero, fall back to
	// inspecting the certificate's PublicKeyAlgorithm via the embedded
	// responder cert (if present in the response).
	if parsed.Certificate != nil {
		switch {
		case parsed.Certificate.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm:
			// Probably an ML-DSA responder cert. Inspect raw OID.
			oid := extractSigOID(parsed.Certificate)
			switch {
			case oid.Equal(oidMlDsa44):
				return "ML-DSA-44"
			case oid.Equal(oidMlDsa65):
				return "ML-DSA-65"
			case oid.Equal(oidMlDsa87):
				return "ML-DSA-87"
			}
		}
	}
	if parsed.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return parsed.SignatureAlgorithm.String()
	}
	return "unknown"
}

// extractSigOID returns the OID of the certificate's signature algorithm by
// re-parsing the raw TBSCertificate.SignatureAlgorithm field. Returns an
// empty OID if the certificate is malformed.
func extractSigOID(c *x509.Certificate) asn1.ObjectIdentifier {
	if c == nil || len(c.RawTBSCertificate) == 0 {
		return asn1.ObjectIdentifier{}
	}
	// We only need the AlgorithmIdentifier inside the tbsCertificate. Defer
	// to the parsed Certificate.SignatureAlgorithmOID-equivalent path: the
	// stdlib does not expose the raw OID directly, so as a best-effort we
	// scan the Raw bytes for our three known ML-DSA OIDs.
	for _, oid := range []asn1.ObjectIdentifier{oidMlDsa44, oidMlDsa65, oidMlDsa87} {
		raw, err := asn1.Marshal(oid)
		if err != nil {
			continue
		}
		if bytes.Contains(c.Raw, raw) {
			return oid
		}
	}
	return asn1.ObjectIdentifier{}
}
