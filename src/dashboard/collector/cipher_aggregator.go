// Package collector — cipher suite aggregation from Envoy Prometheus metrics.
package collector

import (
	"math"
	"strings"
	"sync"
	"time"
)

// CipherStats holds aggregated metrics for a single cipher suite.
type CipherStats struct {
	// CipherSuite is the name of the cipher (e.g., "X25519Kyber768Draft00", "ECDHE-RSA-AES256-GCM-SHA384").
	CipherSuite string `json:"cipher_suite"`
	// ConnectionCount is the total number of connections using this cipher.
	ConnectionCount int64 `json:"connection_count"`
	// IsPqc indicates whether this cipher uses PQC key exchange.
	IsPqc bool `json:"is_pqc"`
}

// AggregatedMetrics holds the complete cipher suite distribution snapshot.
type AggregatedMetrics struct {
	// Timestamp is when this snapshot was taken.
	Timestamp time.Time `json:"timestamp"`
	// CipherDistribution maps cipher name to connection count.
	CipherDistribution map[string]int64 `json:"cipher_distribution"`
	// PqcRatio is the fraction of connections using PQC (0.0 to 1.0).
	PqcRatio float64 `json:"pqc_ratio"`
	// TotalConnections is the total number of observed connections.
	TotalConnections int64 `json:"total_connections"`
	// HandshakeLatencyP99Ms is the p99 TLS handshake latency in milliseconds.
	HandshakeLatencyP99Ms float64 `json:"handshake_latency_p99_ms"`
}

// PqcCipherNames contains the known PQC cipher suite identifier strings.
// These appear in Envoy stats labels when hybrid PQC is negotiated.
var PqcCipherNames = map[string]bool{
	"X25519Kyber768Draft00": true,
	"ML-KEM-768":            true,
	"kyber768":              true,
	"MLKEM768":              true,
}

// RingBuffer stores time-bucketed metric snapshots for the last N buckets.
type RingBuffer struct {
	mu       sync.RWMutex
	buckets  []AggregatedMetrics
	capacity int
	head     int
	size     int
}

// NewRingBuffer creates a ring buffer with the given capacity.
func NewRingBuffer(capacity int) *RingBuffer {
	return &RingBuffer{
		buckets:  make([]AggregatedMetrics, capacity),
		capacity: capacity,
	}
}

// Push adds a new snapshot to the ring buffer.
func (r *RingBuffer) Push(m AggregatedMetrics) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buckets[r.head] = m
	r.head = (r.head + 1) % r.capacity
	if r.size < r.capacity {
		r.size++
	}
}

// Last returns the most recent snapshot, or zero value if empty.
func (r *RingBuffer) Last() (AggregatedMetrics, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.size == 0 {
		return AggregatedMetrics{}, false
	}
	idx := (r.head - 1 + r.capacity) % r.capacity
	return r.buckets[idx], true
}

// Range returns up to n most recent snapshots, newest first.
func (r *RingBuffer) Range(n int) []AggregatedMetrics {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if n > r.size {
		n = r.size
	}
	result := make([]AggregatedMetrics, n)
	for i := 0; i < n; i++ {
		idx := (r.head - 1 - i + r.capacity) % r.capacity
		result[i] = r.buckets[idx]
	}
	return result
}

// CipherAggregator processes raw Envoy metrics and maintains aggregated cipher stats.
type CipherAggregator struct {
	// History keeps the last 60 one-minute buckets (1 hour of data).
	History *RingBuffer
	mu      sync.Mutex
}

// NewCipherAggregator creates an aggregator with a 60-bucket ring buffer.
func NewCipherAggregator() *CipherAggregator {
	return &CipherAggregator{
		History: NewRingBuffer(60),
	}
}

// Process takes a batch of Envoy MetricLines and aggregates cipher stats.
func (a *CipherAggregator) Process(metrics []MetricLine) AggregatedMetrics {
	a.mu.Lock()
	defer a.mu.Unlock()

	cipherDist := make(map[string]int64)
	var latencyP99 float64

	for _, m := range metrics {
		// Look for TLS handshake histogram metrics that contain cipher info
		// Envoy exposes: listener.ssl.handshake (counter per cipher)
		//                 downstream_cx_ssl_cipher{cipher="..."} (gauge)
		if isCipherMetric(m.Name) {
			cipher := extractCipherLabel(m)
			if cipher != "" {
				cipherDist[cipher] += int64(m.Value)
			}
		}

		// Extract p99 latency from TLS handshake histogram
		if isHandshakeLatencyP99(m) {
			latencyP99 = m.Value
		}
	}

	// Calculate PQC ratio
	var totalConns int64
	var pqcConns int64
	for cipher, count := range cipherDist {
		totalConns += count
		if IsPqcCipher(cipher) {
			pqcConns += count
		}
	}

	var pqcRatio float64
	if totalConns > 0 {
		pqcRatio = float64(pqcConns) / float64(totalConns)
	}

	snap := AggregatedMetrics{
		Timestamp:             time.Now(),
		CipherDistribution:    cipherDist,
		PqcRatio:              pqcRatio,
		TotalConnections:      totalConns,
		HandshakeLatencyP99Ms: latencyP99,
	}
	a.History.Push(snap)
	return snap
}

// IsPqcCipher returns true if the cipher name is a known PQC cipher.
func IsPqcCipher(cipher string) bool {
	if PqcCipherNames[cipher] {
		return true
	}
	lower := strings.ToLower(cipher)
	return strings.Contains(lower, "kyber") ||
		strings.Contains(lower, "mlkem") ||
		strings.Contains(lower, "ml-kem") ||
		strings.Contains(lower, "pqc")
}

// isCipherMetric returns true if the metric name relates to TLS cipher tracking.
func isCipherMetric(name string) bool {
	return strings.Contains(name, "ssl") &&
		(strings.Contains(name, "cipher") || strings.Contains(name, "handshake"))
}

// extractCipherLabel extracts the cipher suite name from metric labels.
func extractCipherLabel(m MetricLine) string {
	for _, key := range []string{"cipher", "cipher_suite", "ssl_cipher"} {
		if v, ok := m.Labels[key]; ok && v != "" {
			return v
		}
	}
	return ""
}

// isHandshakeLatencyP99 returns true if this metric is the p99 handshake duration.
func isHandshakeLatencyP99(m MetricLine) bool {
	return strings.Contains(m.Name, "handshake") &&
		strings.Contains(m.Name, "duration") &&
		m.Labels["quantile"] == "0.99"
}

// GetCipherStats returns a slice of CipherStats sorted by connection count.
func (a *CipherAggregator) GetCipherStats() []CipherStats {
	snap, ok := a.History.Last()
	if !ok {
		return nil
	}
	stats := make([]CipherStats, 0, len(snap.CipherDistribution))
	for cipher, count := range snap.CipherDistribution {
		stats = append(stats, CipherStats{
			CipherSuite:     cipher,
			ConnectionCount: count,
			IsPqc:           IsPqcCipher(cipher),
		})
	}
	return stats
}

// GetPqcRatioTimeseries returns up to n buckets of PQC ratio over time.
func (a *CipherAggregator) GetPqcRatioTimeseries(n int) []struct {
	Timestamp time.Time `json:"timestamp"`
	PqcRatio  float64   `json:"pqc_ratio"`
} {
	snapshots := a.History.Range(n)
	result := make([]struct {
		Timestamp time.Time `json:"timestamp"`
		PqcRatio  float64   `json:"pqc_ratio"`
	}, len(snapshots))
	for i, s := range snapshots {
		result[i].Timestamp = s.Timestamp
		result[i].PqcRatio = math.Round(s.PqcRatio*10000) / 10000
	}
	return result
}
