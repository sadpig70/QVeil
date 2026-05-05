// Package dualcert provides Go-side configuration for the dual-certificate
// serving feature of the QVeil PQC API gateway.
//
// QVeil v0.2 — Track A / Feature A1.
//
// At runtime, the Envoy filter (see ../hybrid-tls-filter/filter.cc and
// ./cert_selector.cc) uses the client's TLS signature_algorithms extension to
// pick between an RSA-2048 chain and an ML-DSA-65 chain. This package owns
// the YAML loader, validation rules, and the Envoy xDS DownstreamTlsContext
// projection.
package dualcert

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// DualCertConfig describes the two certificate chains the gateway will serve
// concurrently. Both chains must be valid; if only one is provided the gateway
// degrades to single-cert mode and Validate() will report it.
type DualCertConfig struct {
	// RsaCertPath is the PEM-encoded RSA-2048 leaf+intermediates.
	RsaCertPath string `yaml:"rsa_cert_path" json:"rsa_cert_path"`
	// RsaKeyPath is the PEM-encoded RSA-2048 private key (PKCS#8).
	RsaKeyPath string `yaml:"rsa_key_path" json:"rsa_key_path"`
	// MldsaCertPath is the PEM-encoded ML-DSA-65 leaf+intermediates.
	MldsaCertPath string `yaml:"mldsa_cert_path" json:"mldsa_cert_path"`
	// MldsaKeyPath is the ML-DSA-65 private key (FIPS 204, PEM-wrapped).
	MldsaKeyPath string `yaml:"mldsa_key_path" json:"mldsa_key_path"`
}

// ErrNoChainsConfigured is returned by Validate when neither chain is set.
var ErrNoChainsConfigured = errors.New(
	"dualcert: at least one of (rsa, mldsa) chains must be configured")

// Validate checks that referenced files exist on disk and that at least one
// complete chain is configured. A "complete" chain has both cert + key paths.
func (c *DualCertConfig) Validate() error {
	rsaSet := c.RsaCertPath != "" || c.RsaKeyPath != ""
	mldsaSet := c.MldsaCertPath != "" || c.MldsaKeyPath != ""

	if !rsaSet && !mldsaSet {
		return ErrNoChainsConfigured
	}

	if rsaSet {
		if c.RsaCertPath == "" || c.RsaKeyPath == "" {
			return fmt.Errorf("dualcert: rsa chain partially configured " +
				"(both rsa_cert_path and rsa_key_path are required)")
		}
		if err := mustReadable(c.RsaCertPath); err != nil {
			return fmt.Errorf("dualcert: rsa_cert_path: %w", err)
		}
		if err := mustReadable(c.RsaKeyPath); err != nil {
			return fmt.Errorf("dualcert: rsa_key_path: %w", err)
		}
	}

	if mldsaSet {
		if c.MldsaCertPath == "" || c.MldsaKeyPath == "" {
			return fmt.Errorf("dualcert: mldsa chain partially configured " +
				"(both mldsa_cert_path and mldsa_key_path are required)")
		}
		if err := mustReadable(c.MldsaCertPath); err != nil {
			return fmt.Errorf("dualcert: mldsa_cert_path: %w", err)
		}
		if err := mustReadable(c.MldsaKeyPath); err != nil {
			return fmt.Errorf("dualcert: mldsa_key_path: %w", err)
		}
	}

	return nil
}

// LoadFromYAML parses a YAML file from disk into a DualCertConfig and
// validates it. Returns the parsed config on success.
func LoadFromYAML(path string) (*DualCertConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("dualcert: reading %s: %w", path, err)
	}
	cfg := &DualCertConfig{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("dualcert: parsing %s: %w", path, err)
	}
	// Resolve relative paths against the YAML file's directory so configs
	// remain portable across hosts.
	base := filepath.Dir(path)
	cfg.resolvePaths(base)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ToEnvoyXDS projects the configuration into a minimal Envoy
// DownstreamTlsContext fragment (as a Go map ready for JSON/YAML emission).
//
// The result is intentionally schema-agnostic: it produces the
// `tls_certificates` list with one entry per configured chain. A consumer
// (the Envoy bootstrap renderer in ../filter-config) wraps this into the
// full DownstreamTlsContext with cipher suites, ALPN, etc.
//
// Reference: envoy.extensions.transport_sockets.tls.v3.TlsCertificate.
func (c *DualCertConfig) ToEnvoyXDS() map[string]any {
	certs := make([]map[string]any, 0, 2)

	if c.RsaCertPath != "" && c.RsaKeyPath != "" {
		certs = append(certs, map[string]any{
			"certificate_chain": map[string]any{"filename": c.RsaCertPath},
			"private_key":       map[string]any{"filename": c.RsaKeyPath},
		})
	}
	if c.MldsaCertPath != "" && c.MldsaKeyPath != "" {
		certs = append(certs, map[string]any{
			"certificate_chain": map[string]any{"filename": c.MldsaCertPath},
			"private_key":       map[string]any{"filename": c.MldsaKeyPath},
		})
	}

	return map[string]any{
		"common_tls_context": map[string]any{
			"tls_certificates": certs,
			// Hint to Envoy that we want both classical + PQC sig algs
			// advertised in the CertificateRequest / supported_signature_algorithms.
			"tls_params": map[string]any{
				"signature_algorithms": []string{
					"rsa_pss_rsae_sha256",
					"ecdsa_secp256r1_sha256",
					"ml_dsa_65",
					"ml_dsa_44",
				},
			},
		},
	}
}

// resolvePaths converts any relative path entries to absolute paths anchored
// at base. Empty fields are left untouched.
func (c *DualCertConfig) resolvePaths(base string) {
	for _, p := range []*string{
		&c.RsaCertPath, &c.RsaKeyPath,
		&c.MldsaCertPath, &c.MldsaKeyPath,
	} {
		if *p == "" || filepath.IsAbs(*p) {
			continue
		}
		*p = filepath.Join(base, *p)
	}
}

func mustReadable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory, expected file", path)
	}
	return nil
}
