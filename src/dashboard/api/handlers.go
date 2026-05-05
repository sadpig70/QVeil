// Package api — HTTP handlers for the PQC dashboard REST API.
package api

import (
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// CipherResponse is the response body for GET /api/v1/ciphers.
type CipherResponse struct {
	// CipherSuite is the name of the cipher (e.g., "X25519Kyber768Draft00").
	CipherSuite string `json:"cipher_suite"`
	// ConnectionCount is the number of connections using this cipher in the last 5m.
	ConnectionCount int64 `json:"connection_count"`
	// IsPqc indicates whether this cipher uses PQC key exchange.
	IsPqc bool `json:"is_pqc"`
}

// PqcRatioPoint is a single point in the PQC ratio timeseries.
type PqcRatioPoint struct {
	Timestamp time.Time `json:"timestamp"`
	PqcRatio  float64   `json:"pqc_ratio"`
}

// LatencyPoint is a single point in the handshake latency timeseries.
type LatencyPoint struct {
	Timestamp         time.Time `json:"timestamp"`
	HandshakeP99Ms    float64   `json:"handshake_p99_ms"`
}

// ConnectionStats is the response body for GET /api/v1/connections.
type ConnectionStats struct {
	TotalConnections  int64   `json:"total_connections"`
	PqcConnections    int64   `json:"pqc_connections"`
	ClassicalConns    int64   `json:"classical_connections"`
	PqcRatio          float64 `json:"pqc_ratio"`
	Timestamp         time.Time `json:"timestamp"`
}

// HndlAlert represents a HNDL anomaly detection alert.
type HndlAlert struct {
	ConnectionID string    `json:"connection_id"`
	Score        float64   `json:"score"`
	Alert        bool      `json:"alert"`
	Timestamp    time.Time `json:"timestamp"`
	SourceIP     string    `json:"source_ip,omitempty"`
	SNI          string    `json:"sni,omitempty"`
}

// handleCiphers serves GET /api/v1/ciphers
// Returns cipher suite distribution from the last scrape.
func (s *Server) handleCiphers(w http.ResponseWriter, r *http.Request) {
	stats := s.aggregator.GetCipherStats()

	response := make([]CipherResponse, 0, len(stats))
	for _, stat := range stats {
		response = append(response, CipherResponse{
			CipherSuite:     stat.CipherSuite,
			ConnectionCount: stat.ConnectionCount,
			IsPqc:           stat.IsPqc,
		})
	}

	// If no data yet, return empty array (not error)
	if response == nil {
		response = []CipherResponse{}
	}

	writeJSON(w, http.StatusOK, response)
}

// handlePqcRatio serves GET /api/v1/pqc-ratio
// Returns PQC ratio timeseries for the last 60 minutes (60 one-minute buckets).
func (s *Server) handlePqcRatio(w http.ResponseWriter, r *http.Request) {
	timeseries := s.aggregator.GetPqcRatioTimeseries(60)
	if timeseries == nil {
		timeseries = []struct {
			Timestamp time.Time `json:"timestamp"`
			PqcRatio  float64   `json:"pqc_ratio"`
		}{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"timeseries": timeseries,
		"resolution": "1m",
		"window":     "1h",
	})
}

// handleLatency serves GET /api/v1/latency
// Returns p99 TLS handshake latency timeseries.
func (s *Server) handleLatency(w http.ResponseWriter, r *http.Request) {
	snapshots := s.aggregator.History.Range(60)
	points := make([]LatencyPoint, 0, len(snapshots))
	for _, snap := range snapshots {
		points = append(points, LatencyPoint{
			Timestamp:      snap.Timestamp,
			HandshakeP99Ms: snap.HandshakeLatencyP99Ms,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"timeseries": points,
		"metric":     "handshake_duration_p99",
		"unit":       "milliseconds",
	})
}

// handleAlerts serves GET /api/v1/alerts
// Proxies HNDL alert data from the HNDL scoring service.
func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if s.cfg.HndlEndpoint == "" {
		writeJSON(w, http.StatusOK, map[string]any{"alerts": []HndlAlert{}})
		return
	}

	// Fetch alerts from HNDL service
	hndlURL := s.cfg.HndlEndpoint + "/alerts"
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(hndlURL)
	if err != nil {
		// HNDL service unavailable — return empty alerts rather than 500
		writeJSON(w, http.StatusOK, map[string]any{
			"alerts": []HndlAlert{},
			"note":   "HNDL service unavailable",
		})
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"alerts": []HndlAlert{}})
		return
	}

	// Pass through the HNDL response with CORS headers already set by middleware
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(body)
}

// handleConnections serves GET /api/v1/connections
// Returns current connection statistics.
func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	snap, ok := s.aggregator.History.Last()
	if !ok {
		writeJSON(w, http.StatusOK, ConnectionStats{
			Timestamp: time.Now(),
		})
		return
	}

	var pqcConns, classicalConns int64
	for cipher, count := range snap.CipherDistribution {
		if isCipherPqc(cipher) {
			pqcConns += count
		} else {
			classicalConns += count
		}
	}

	writeJSON(w, http.StatusOK, ConnectionStats{
		TotalConnections: snap.TotalConnections,
		PqcConnections:   pqcConns,
		ClassicalConns:   classicalConns,
		PqcRatio:         snap.PqcRatio,
		Timestamp:        snap.Timestamp,
	})
}

// ─── Helper Functions ─────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, "encoding response", http.StatusInternalServerError)
	}
}

func jsonContentType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		next.ServeHTTP(w, r)
	})
}

func corsMiddleware(allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowed[o] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if allowed[origin] {
				w.Header().Set("Access-Control-Allow-Origin", origin)
			} else if len(allowedOrigins) > 0 {
				w.Header().Set("Access-Control-Allow-Origin", allowedOrigins[0])
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Vary", "Origin")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isCipherPqc(cipher string) bool {
	return cipher == "X25519Kyber768Draft00" ||
		cipher == "ML-KEM-768" ||
		len(cipher) > 4 && (cipher[:5] == "kyber" || cipher[:4] == "mlke")
}
