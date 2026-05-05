// Package filterconfig provides configuration management for the PQC Envoy filter.
// It handles loading, validating, and generating Envoy bootstrap configurations
// with PQC-specific settings including fallback policies and KEM algorithm selection.
package filterconfig

import (
	"encoding/json"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// FallbackPolicy defines the PQC negotiation strategy.
type FallbackPolicy string

const (
	// FallbackPolicyPqcOnly rejects connections that do not support PQC.
	FallbackPolicyPqcOnly FallbackPolicy = "pqc_only"
	// FallbackPolicyHybrid allows hybrid classical+PQC connections (recommended).
	FallbackPolicyHybrid FallbackPolicy = "hybrid"
	// FallbackPolicyClassicalFallback falls back to classical TLS if PQC unavailable.
	FallbackPolicyClassicalFallback FallbackPolicy = "classical_fallback"
)

// KemAlgorithm selects the KEM algorithm for the hybrid key exchange.
type KemAlgorithm string

const (
	// KemX25519Kyber768Draft00 is the hybrid X25519+ML-KEM-768 (IETF draft).
	KemX25519Kyber768Draft00 KemAlgorithm = "X25519Kyber768Draft00"
	// KemMLKEM768 is pure ML-KEM-768 (FIPS 203).
	KemMLKEM768 KemAlgorithm = "ML-KEM-768"
)

// PqcFilterConfig is the top-level configuration for the PQC filter.
type PqcFilterConfig struct {
	// FallbackPolicy controls how the filter handles non-PQC clients.
	FallbackPolicy FallbackPolicy `json:"fallback_policy" yaml:"fallback_policy"`
	// KemAlgorithm selects the KEM for hybrid TLS.
	KemAlgorithm KemAlgorithm `json:"kem_algorithm" yaml:"kem_algorithm"`
	// CertPath is the path to the TLS certificate file.
	CertPath string `json:"cert_path" yaml:"cert_path"`
	// KeyPath is the path to the TLS private key file.
	KeyPath string `json:"key_path" yaml:"key_path"`
	// CaPath is the path to the CA certificate bundle.
	CaPath string `json:"ca_path,omitempty" yaml:"ca_path,omitempty"`
	// ListenPort is the port for the Envoy listener.
	ListenPort int `json:"listen_port" yaml:"listen_port"`
	// AdminPort is the Envoy admin API port.
	AdminPort int `json:"admin_port" yaml:"admin_port"`
	// UpstreamAddress is the address of the backend service.
	UpstreamAddress string `json:"upstream_address" yaml:"upstream_address"`
	// UpstreamPort is the port of the backend service.
	UpstreamPort int `json:"upstream_port" yaml:"upstream_port"`
	// HndlEnabled activates HNDL anomaly detection scoring.
	HndlEnabled bool `json:"hndl_enabled" yaml:"hndl_enabled"`
	// HndlEndpoint is the URL of the HNDL scoring service.
	HndlEndpoint string `json:"hndl_endpoint,omitempty" yaml:"hndl_endpoint,omitempty"`
}

// DefaultConfig returns a PqcFilterConfig with sensible defaults.
func DefaultConfig() *PqcFilterConfig {
	return &PqcFilterConfig{
		FallbackPolicy:  FallbackPolicyHybrid,
		KemAlgorithm:    KemX25519Kyber768Draft00,
		CertPath:        "/etc/pqc/tls.crt",
		KeyPath:         "/etc/pqc/tls.key",
		CaPath:          "/etc/pqc/ca.crt",
		ListenPort:      8443,
		AdminPort:       9901,
		UpstreamAddress: "127.0.0.1",
		UpstreamPort:    8080,
		HndlEnabled:     false,
		HndlEndpoint:    "http://pqc-hndl:8001",
	}
}

// Validate checks that the configuration values are logically consistent.
func (c *PqcFilterConfig) Validate() error {
	switch c.FallbackPolicy {
	case FallbackPolicyPqcOnly, FallbackPolicyHybrid, FallbackPolicyClassicalFallback:
		// valid
	default:
		return fmt.Errorf("invalid fallback_policy %q: must be pqc_only, hybrid, or classical_fallback", c.FallbackPolicy)
	}

	switch c.KemAlgorithm {
	case KemX25519Kyber768Draft00, KemMLKEM768:
		// valid
	default:
		return fmt.Errorf("invalid kem_algorithm %q: must be X25519Kyber768Draft00 or ML-KEM-768", c.KemAlgorithm)
	}

	if c.CertPath == "" {
		return fmt.Errorf("cert_path must not be empty")
	}
	if c.KeyPath == "" {
		return fmt.Errorf("key_path must not be empty")
	}
	if c.ListenPort <= 0 || c.ListenPort > 65535 {
		return fmt.Errorf("listen_port %d out of range [1, 65535]", c.ListenPort)
	}
	if c.AdminPort <= 0 || c.AdminPort > 65535 {
		return fmt.Errorf("admin_port %d out of range [1, 65535]", c.AdminPort)
	}
	if c.UpstreamAddress == "" {
		return fmt.Errorf("upstream_address must not be empty")
	}
	if c.HndlEnabled && c.HndlEndpoint == "" {
		return fmt.Errorf("hndl_endpoint must be set when hndl_enabled is true")
	}
	return nil
}

// LoadFromFile reads and parses a YAML configuration file.
func LoadFromFile(path string) (*PqcFilterConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file %s: %w", path, err)
	}
	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config file %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating config: %w", err)
	}
	return cfg, nil
}

// ToJSON serializes the configuration to canonical JSON.
func (c *PqcFilterConfig) ToJSON() ([]byte, error) {
	return json.MarshalIndent(c, "", "  ")
}

// ToYAML serializes the configuration to YAML.
func (c *PqcFilterConfig) ToYAML() ([]byte, error) {
	return yaml.Marshal(c)
}
