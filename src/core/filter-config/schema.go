// Package filterconfig — JSON Schema generation for the PQC filter configuration.
package filterconfig

import (
	"encoding/json"
)

// JSONSchema represents a minimal JSON Schema (Draft-07) document.
type JSONSchema struct {
	Schema      string                     `json:"$schema"`
	Title       string                     `json:"title"`
	Description string                     `json:"description"`
	Type        string                     `json:"type"`
	Properties  map[string]*PropertySchema `json:"properties"`
	Required    []string                   `json:"required"`
}

// PropertySchema is a single property definition in a JSON Schema.
type PropertySchema struct {
	Type        string   `json:"type"`
	Description string   `json:"description,omitempty"`
	Enum        []string `json:"enum,omitempty"`
	Default     any      `json:"default,omitempty"`
	Minimum     *int     `json:"minimum,omitempty"`
	Maximum     *int     `json:"maximum,omitempty"`
}

func intPtr(v int) *int { return &v }

// PqcFilterSchema returns the canonical JSON Schema for PqcFilterConfig.
// This schema can be serialized and used with ajv for validation.
func PqcFilterSchema() *JSONSchema {
	return &JSONSchema{
		Schema:      "http://json-schema.org/draft-07/schema#",
		Title:       "PqcFilterConfig",
		Description: "Configuration schema for the PQC Envoy transport socket filter",
		Type:        "object",
		Required:    []string{"fallback_policy", "kem_algorithm", "cert_path", "key_path", "listen_port", "upstream_address", "upstream_port"},
		Properties: map[string]*PropertySchema{
			"fallback_policy": {
				Type:        "string",
				Description: "PQC negotiation strategy: pqc_only rejects non-PQC, hybrid allows classical fallback, classical_fallback fully degrades",
				Enum:        []string{"pqc_only", "hybrid", "classical_fallback"},
				Default:     "hybrid",
			},
			"kem_algorithm": {
				Type:        "string",
				Description: "Key Encapsulation Mechanism for TLS key exchange",
				Enum:        []string{"X25519Kyber768Draft00", "ML-KEM-768"},
				Default:     "X25519Kyber768Draft00",
			},
			"cert_path": {
				Type:        "string",
				Description: "Filesystem path to TLS certificate (PEM format)",
			},
			"key_path": {
				Type:        "string",
				Description: "Filesystem path to TLS private key (PEM format)",
			},
			"ca_path": {
				Type:        "string",
				Description: "Filesystem path to CA certificate bundle (PEM format)",
			},
			"listen_port": {
				Type:        "integer",
				Description: "Port on which Envoy listens for incoming TLS connections",
				Minimum:     intPtr(1),
				Maximum:     intPtr(65535),
				Default:     8443,
			},
			"admin_port": {
				Type:        "integer",
				Description: "Envoy admin API port",
				Minimum:     intPtr(1),
				Maximum:     intPtr(65535),
				Default:     9901,
			},
			"upstream_address": {
				Type:        "string",
				Description: "Hostname or IP address of the backend service",
			},
			"upstream_port": {
				Type:        "integer",
				Description: "Port of the backend service",
				Minimum:     intPtr(1),
				Maximum:     intPtr(65535),
			},
			"hndl_enabled": {
				Type:        "boolean",
				Description: "Enable HNDL anomaly detection scoring via ext_proc",
				Default:     false,
			},
			"hndl_endpoint": {
				Type:        "string",
				Description: "URL of the HNDL scoring FastAPI service (required when hndl_enabled=true)",
				Default:     "http://pqc-hndl:8001",
			},
		},
	}
}

// MarshalSchema serializes the filter schema to indented JSON bytes.
func MarshalSchema() ([]byte, error) {
	return json.MarshalIndent(PqcFilterSchema(), "", "  ")
}
