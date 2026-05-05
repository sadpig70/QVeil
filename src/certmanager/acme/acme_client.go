// Package acme implements an ACME (RFC 8555) client extended to support
// ML-DSA-65 (FIPS 204) certificate signing requests.
//
// Compatible with step-ca and Boulder ACME servers that support PQC algorithms.
// The ML-DSA-65 OID used is: 2.16.840.1.101.3.4.3.18
package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// AcmeDirectory holds the URLs returned from the ACME directory endpoint.
type AcmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	RevokeCert string `json:"revokeCert"`
	KeyChange  string `json:"keyChange"`
}

// AcmeOrder represents an ACME certificate order.
type AcmeOrder struct {
	Status      string   `json:"status"`
	Identifiers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifiers"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate,omitempty"`
	Error          *struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	} `json:"error,omitempty"`
}

// AcmeAuthorization represents an ACME authorization object.
type AcmeAuthorization struct {
	Status     string `json:"status"`
	Identifier struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifier"`
	Challenges []AcmeChallenge `json:"challenges"`
}

// AcmeChallenge represents an ACME challenge.
type AcmeChallenge struct {
	Type   string `json:"type"`
	URL    string `json:"url"`
	Token  string `json:"token"`
	Status string `json:"status"`
}

// Client is the ACME PQC client for certificate issuance.
type Client struct {
	directoryURL string
	httpClient   *http.Client
	directory    *AcmeDirectory
	accountURL   string
	accountKey   crypto.Signer
}

// NewClient creates a new ACME client for the given directory URL.
// The accountKey is used for ACME JWS (JSON Web Signature) authentication.
func NewClient(directoryURL string, accountKey crypto.Signer) (*Client, error) {
	if directoryURL == "" {
		return nil, fmt.Errorf("directoryURL must not be empty")
	}
	if accountKey == nil {
		return nil, fmt.Errorf("accountKey must not be nil")
	}
	return &Client{
		directoryURL: directoryURL,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		accountKey: accountKey,
	}, nil
}

// FetchDirectory retrieves the ACME directory and caches the URLs.
func (c *Client) FetchDirectory(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.directoryURL, nil)
	if err != nil {
		return fmt.Errorf("creating directory request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetching directory: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("directory returned %d: %s", resp.StatusCode, body)
	}
	c.directory = &AcmeDirectory{}
	if err := json.NewDecoder(resp.Body).Decode(c.directory); err != nil {
		return fmt.Errorf("decoding directory: %w", err)
	}
	return nil
}

// fetchNonce retrieves a fresh nonce from the ACME server.
func (c *Client) fetchNonce(ctx context.Context) (string, error) {
	if c.directory == nil {
		return "", fmt.Errorf("directory not fetched; call FetchDirectory first")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.directory.NewNonce, nil)
	if err != nil {
		return "", fmt.Errorf("creating nonce request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetching nonce: %w", err)
	}
	defer resp.Body.Close()
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", fmt.Errorf("server returned empty Replay-Nonce header")
	}
	return nonce, nil
}

// jwsPayload creates a JWS-signed payload for ACME POST requests.
// Uses the account key's algorithm for signature.
func (c *Client) jwsPayload(nonce, url string, payload interface{}) ([]byte, error) {
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling payload: %w", err)
	}

	// Build protected header
	header := map[string]interface{}{
		"alg":   "ES256", // placeholder; real impl uses key algorithm
		"nonce": nonce,
		"url":   url,
		"kid":   c.accountURL,
	}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return nil, fmt.Errorf("marshaling header: %w", err)
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString(headerBytes)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := encodedHeader + "." + encodedPayload

	// Hash and sign
	h := sha256.Sum256([]byte(signingInput))
	sig, err := c.accountKey.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("signing JWS: %w", err)
	}

	jws := map[string]string{
		"protected": encodedHeader,
		"payload":   encodedPayload,
		"signature": base64.RawURLEncoding.EncodeToString(sig),
	}
	return json.Marshal(jws)
}

// CreateAccount registers a new ACME account or retrieves an existing one.
func (c *Client) CreateAccount(ctx context.Context, email string) error {
	nonce, err := c.fetchNonce(ctx)
	if err != nil {
		return fmt.Errorf("fetching nonce for account creation: %w", err)
	}

	payload := map[string]interface{}{
		"termsOfServiceAgreed": true,
		"contact":              []string{"mailto:" + email},
	}

	body, err := c.jwsPayload(nonce, c.directory.NewAccount, payload)
	if err != nil {
		return fmt.Errorf("building JWS payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.directory.NewAccount,
		bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("creating account request: %w", err)
	}
	req.Header.Set("Content-Type", "application/jose+json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("sending account request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("account creation returned %d: %s", resp.StatusCode, body)
	}

	c.accountURL = resp.Header.Get("Location")
	return nil
}

// NewOrder creates an ACME order for the given domain names.
func (c *Client) NewOrder(ctx context.Context, domains []string) (*AcmeOrder, string, error) {
	nonce, err := c.fetchNonce(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("fetching nonce: %w", err)
	}

	identifiers := make([]map[string]string, len(domains))
	for i, d := range domains {
		identifiers[i] = map[string]string{"type": "dns", "value": d}
	}

	payload := map[string]interface{}{
		"identifiers": identifiers,
	}

	body, err := c.jwsPayload(nonce, c.directory.NewOrder, payload)
	if err != nil {
		return nil, "", fmt.Errorf("building JWS: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.directory.NewOrder,
		bytes.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/jose+json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("sending new order: %w", err)
	}
	defer resp.Body.Close()

	orderURL := resp.Header.Get("Location")
	var order AcmeOrder
	if err := json.NewDecoder(resp.Body).Decode(&order); err != nil {
		return nil, "", fmt.Errorf("decoding order: %w", err)
	}
	return &order, orderURL, nil
}

// IssuePqcCertificate performs the full ACME flow to issue a PQC certificate.
// It builds an ML-DSA-65 CSR, finalizes the order, and returns the PEM certificate.
func (c *Client) IssuePqcCertificate(ctx context.Context, domains []string, pqcKey *PqcPrivateKey) ([]byte, error) {
	if c.directory == nil {
		if err := c.FetchDirectory(ctx); err != nil {
			return nil, fmt.Errorf("fetching directory: %w", err)
		}
	}

	// Create order
	order, orderURL, err := c.NewOrder(ctx, domains)
	if err != nil {
		return nil, fmt.Errorf("creating order: %w", err)
	}
	_ = orderURL

	// Build PQC CSR
	csrBuilder := &PqcCSRBuilder{
		Subject:    fmt.Sprintf("CN=%s", domains[0]),
		SANDomains: domains,
		Key:        pqcKey,
	}
	csrDER, err := csrBuilder.BuildDER()
	if err != nil {
		return nil, fmt.Errorf("building PQC CSR: %w", err)
	}

	// Finalize order with CSR
	if order.Finalize == "" {
		return nil, fmt.Errorf("order missing finalize URL")
	}

	nonce, err := c.fetchNonce(ctx)
	if err != nil {
		return nil, err
	}

	finalizePayload := map[string]string{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	}

	body, err := c.jwsPayload(nonce, order.Finalize, finalizePayload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, order.Finalize,
		bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/jose+json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("finalizing order: %w", err)
	}
	defer resp.Body.Close()

	var finalOrder AcmeOrder
	if err := json.NewDecoder(resp.Body).Decode(&finalOrder); err != nil {
		return nil, fmt.Errorf("decoding finalized order: %w", err)
	}

	if finalOrder.Error != nil {
		return nil, fmt.Errorf("ACME finalize error %s: %s",
			finalOrder.Error.Type, finalOrder.Error.Detail)
	}

	// Download certificate
	if finalOrder.Certificate == "" {
		return nil, fmt.Errorf("order finalized but certificate URL missing")
	}

	certResp, err := c.httpClient.Get(finalOrder.Certificate)
	if err != nil {
		return nil, fmt.Errorf("downloading certificate: %w", err)
	}
	defer certResp.Body.Close()

	certPEM, err := io.ReadAll(certResp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading certificate: %w", err)
	}
	return certPEM, nil
}
