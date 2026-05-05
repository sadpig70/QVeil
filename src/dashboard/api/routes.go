// Package api — route documentation for the PQC dashboard API.
// Routes are registered in server.go's buildRouter().
package api

// RouteDoc documents an API route for OpenAPI generation.
type RouteDoc struct {
	Method      string
	Path        string
	Summary     string
	Description string
	ResponseType string
}

// APIRoutes documents all available API routes.
// These can be used to generate OpenAPI / Swagger documentation.
var APIRoutes = []RouteDoc{
	{
		Method:       "GET",
		Path:         "/api/v1/ciphers",
		Summary:      "Cipher Suite Distribution",
		Description:  "Returns the current cipher suite distribution from the last Envoy metrics scrape. Each entry includes the cipher name, connection count, and whether it is PQC-capable.",
		ResponseType: "[]CipherResponse",
	},
	{
		Method:       "GET",
		Path:         "/api/v1/pqc-ratio",
		Summary:      "PQC Ratio Timeseries",
		Description:  "Returns the fraction of PQC-capable connections over the last 60 minutes in 1-minute resolution buckets.",
		ResponseType: "PqcRatioTimeseries",
	},
	{
		Method:       "GET",
		Path:         "/api/v1/latency",
		Summary:      "TLS Handshake Latency (P99)",
		Description:  "Returns the p99 TLS handshake latency timeseries over the last 60 minutes.",
		ResponseType: "[]LatencyPoint",
	},
	{
		Method:       "GET",
		Path:         "/api/v1/alerts",
		Summary:      "HNDL Anomaly Alerts",
		Description:  "Returns active HNDL (Harvest-Now-Decrypt-Later) anomaly alerts from the scoring service. Empty array if HNDL is not enabled.",
		ResponseType: "[]HndlAlert",
	},
	{
		Method:       "GET",
		Path:         "/api/v1/connections",
		Summary:      "Connection Statistics",
		Description:  "Returns current connection counts broken down by PQC vs classical cipher suites.",
		ResponseType: "ConnectionStats",
	},
	{
		Method:       "GET",
		Path:         "/health",
		Summary:      "Health Check",
		Description:  "Returns 200 OK if the API server is running.",
		ResponseType: "string",
	},
	{
		Method:       "GET",
		Path:         "/ready",
		Summary:      "Readiness Check",
		Description:  "Returns 200 OK if the API server is ready to serve traffic.",
		ResponseType: "string",
	},
}
