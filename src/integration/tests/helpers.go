// Package integration — test helpers for PqcFirstApiGateway e2e tests.
package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// WaitForCondition polls fn every interval until it returns true or ctx expires.
func WaitForCondition(ctx context.Context, interval time.Duration, fn func() bool) bool {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if fn() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

// WaitForHTTP200 polls a URL until it returns 200 OK or ctx expires.
func WaitForHTTP200(ctx context.Context, url string, interval time.Duration) bool {
	return WaitForCondition(ctx, interval, func() bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return false
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
}

// PostJSON sends a POST request with JSON body and returns the response body.
func PostJSON(ctx context.Context, url string, body interface{}) ([]byte, int, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, 0, fmt.Errorf("marshaling request body: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url,
		strings.NewReader(string(data)))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	return respBody, resp.StatusCode, err
}

// AssertValidJSON returns an error if body is not valid JSON.
func AssertValidJSON(body []byte) error {
	var v interface{}
	return json.Unmarshal(body, &v)
}

// MakeAttackPayload generates a ConnectionFeatureRequest payload
// with HNDL attack characteristics.
func MakeAttackPayload(connectionID string) map[string]interface{} {
	return map[string]interface{}{
		"connection_id":      connectionID,
		"bytes_sent":         float64(50_000_000),  // 50 MB
		"bytes_recv":         float64(20_000_000),  // 20 MB
		"duration_ms":        float64(1_800_000),   // 30 minutes
		"cipher_suite":       "TLS_AES_256_GCM_SHA384",
		"tls_version":        "TLSv1.3",
		"sni":                "target.example.com",
		"packet_count":       float64(50_000),
		"cert_age_days":      float64(350),
		"unique_dest_ports":  1,
		"handshake_duration_ms": float64(30),
		"resumption":         false,
	}
}

// MakeBenignPayload generates a ConnectionFeatureRequest payload
// with normal API traffic characteristics.
func MakeBenignPayload(connectionID string) map[string]interface{} {
	return map[string]interface{}{
		"connection_id":      connectionID,
		"bytes_sent":         float64(4_096),
		"bytes_recv":         float64(1_024),
		"duration_ms":        float64(150),
		"cipher_suite":       "X25519Kyber768Draft00",
		"tls_version":        "TLSv1.3",
		"sni":                "api.example.com",
		"packet_count":       float64(42),
		"cert_age_days":      float64(30),
		"unique_dest_ports":  5,
		"handshake_duration_ms": float64(8),
		"resumption":         true,
	}
}

// LoadTestReport holds results from a load test run.
type LoadTestReport struct {
	TotalRequests  int
	SuccessCount   int
	ErrorCount     int
	Elapsed        time.Duration
	ActualRPS      float64
	Error5xxCount  int
}

// RunSimpleLoadTest sends n requests at the given rate and collects results.
// Used for T2 cert rotation test.
func RunSimpleLoadTest(ctx context.Context, url string, n int, ratePerSec float64) *LoadTestReport {
	report := &LoadTestReport{}
	interval := time.Duration(float64(time.Second) / ratePerSec)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	start := time.Now()
	for i := 0; i < n; i++ {
		select {
		case <-ctx.Done():
			break
		case <-ticker.C:
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			report.ErrorCount++
			continue
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			report.ErrorCount++
			continue
		}
		report.TotalRequests++
		if resp.StatusCode >= 500 {
			report.Error5xxCount++
		} else if resp.StatusCode < 400 {
			report.SuccessCount++
		} else {
			report.ErrorCount++
		}
		resp.Body.Close()
	}

	report.Elapsed = time.Since(start)
	if report.Elapsed > 0 {
		report.ActualRPS = float64(report.TotalRequests) /
			report.Elapsed.Seconds()
	}
	return report
}
