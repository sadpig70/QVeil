// Package rotation — Envoy admin API reload trigger for zero-downtime cert swap.
package rotation

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	// EnvoyAdminDrainPath is the Envoy admin endpoint to trigger connection drain.
	EnvoyAdminDrainPath = "/drain_listeners?graceful"
	// EnvoyAdminHealthFailPath causes Envoy to fail health checks (triggers drain).
	EnvoyAdminHealthFailPath = "/healthcheck/fail"
	// EnvoyAdminHealthOkPath restores health check passing.
	EnvoyAdminHealthOkPath = "/healthcheck/ok"
	// EnvoyAdminQuitQuitQuitPath triggers a hot restart (use only in testing).
	EnvoyAdminQuitQuitQuitPath = "/quitquitquit"
	// EnvoyAdminStatsPath is the stats endpoint.
	EnvoyAdminStatsPath = "/stats/prometheus"
)

// EnvoyAdminClient interacts with the Envoy admin API for drain/reload operations.
type EnvoyAdminClient struct {
	BaseURL    string
	httpClient *http.Client
}

// NewEnvoyAdminClient creates a client for the given Envoy admin base URL.
func NewEnvoyAdminClient(baseURL string) *EnvoyAdminClient {
	return &EnvoyAdminClient{
		BaseURL: baseURL,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

// DrainListeners signals Envoy to gracefully drain all listeners.
// After drain, new connections are rejected but existing ones continue.
// This allows in-flight requests to complete before the cert swap.
func (c *EnvoyAdminClient) DrainListeners(ctx context.Context) error {
	return c.post(ctx, EnvoyAdminDrainPath, nil)
}

// FailHealthCheck sets Envoy health check to fail.
// This tells load balancers to stop sending new traffic, enabling safe drain.
func (c *EnvoyAdminClient) FailHealthCheck(ctx context.Context) error {
	return c.post(ctx, EnvoyAdminHealthFailPath, nil)
}

// PassHealthCheck restores Envoy health check to passing.
// Call this after the cert has been swapped and Envoy is ready for traffic.
func (c *EnvoyAdminClient) PassHealthCheck(ctx context.Context) error {
	return c.post(ctx, EnvoyAdminHealthOkPath, nil)
}

// IsHealthy returns true if the Envoy admin API is reachable.
func (c *EnvoyAdminClient) IsHealthy(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/ready", nil)
	if err != nil {
		return false
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// post sends an HTTP POST to the given admin path.
func (c *EnvoyAdminClient) post(ctx context.Context, path string, body io.Reader) error {
	if c.BaseURL == "" {
		// No admin URL configured — skip (Envoy will pick up certs on next handshake)
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, body)
	if err != nil {
		return fmt.Errorf("building request to %s%s: %w", c.BaseURL, path, err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s%s: %w", c.BaseURL, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("POST %s%s returned %d: %s", c.BaseURL, path, resp.StatusCode, body)
	}
	return nil
}

// drainEnvoy performs the complete drain sequence with the given admin URL.
// This is called from the rotation loop before swapping certificates.
func drainEnvoy(ctx context.Context, adminURL string) error {
	if adminURL == "" {
		return nil // no admin URL, skip drain
	}
	client := NewEnvoyAdminClient(adminURL)

	// Signal health check failure to stop new traffic from load balancers
	if err := client.FailHealthCheck(ctx); err != nil {
		return fmt.Errorf("failing health check: %w", err)
	}

	// Wait for in-flight requests to drain
	// The drain timeout is enforced by the caller's context deadline
	select {
	case <-ctx.Done():
		// Timeout reached — proceed with rotation even if not fully drained
		return nil
	case <-time.After(3 * time.Second):
		// Brief wait for most connections to complete
	}

	// Trigger graceful drain
	if err := client.DrainListeners(ctx); err != nil {
		return fmt.Errorf("draining listeners: %w", err)
	}

	return nil
}

// resumeEnvoy signals Envoy to pass health checks and accept new traffic.
// Called after the new certificate has been atomically installed.
func resumeEnvoy(ctx context.Context, adminURL string) error {
	if adminURL == "" {
		return nil
	}
	client := NewEnvoyAdminClient(adminURL)
	return client.PassHealthCheck(ctx)
}

// ReloadTrigger implements a trigger-based reload mechanism.
// It watches a channel and triggers Envoy reload when notified.
type ReloadTrigger struct {
	adminURL string
	triggerCh chan struct{}
}

// NewReloadTrigger creates a reload trigger for the given Envoy admin URL.
func NewReloadTrigger(adminURL string) *ReloadTrigger {
	return &ReloadTrigger{
		adminURL:  adminURL,
		triggerCh: make(chan struct{}, 1),
	}
}

// Trigger queues a reload (non-blocking; drops duplicate triggers).
func (t *ReloadTrigger) Trigger() {
	select {
	case t.triggerCh <- struct{}{}:
	default:
		// Channel full — reload already queued
	}
}

// Run processes reload triggers until the context is cancelled.
func (t *ReloadTrigger) Run(ctx context.Context, onReload func(ctx context.Context) error) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.triggerCh:
			reloadCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			if err := onReload(reloadCtx); err != nil {
				// Log error but continue
				_ = err
			}
			cancel()
		}
	}
}
