// Package tcptunnel provides configuration loading and Envoy bootstrap
// generation for the QVeil L4 (TCP) PQC tunnel.
//
// This is the L4 counterpart of `src/core/filter-config`, which configures
// the L7 HTTP filter. Both can co-exist on a single Envoy instance under
// different listener configurations.
package tcptunnel

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// FallbackPolicy mirrors the values used by the L7 filter so operators only
// have to learn one set of strings.
type FallbackPolicy string

const (
	FallbackPolicyPqcOnly           FallbackPolicy = "pqc_only"
	FallbackPolicyHybrid            FallbackPolicy = "hybrid"
	FallbackPolicyClassicalFallback FallbackPolicy = "classical_fallback"
)

// SupportedProtocol enumerates protocol values accepted by the YAML loader.
type SupportedProtocol string

const (
	ProtocolPostgreSQL SupportedProtocol = "postgresql"
	ProtocolMySQL      SupportedProtocol = "mysql"
	ProtocolRedis      SupportedProtocol = "redis"
	ProtocolKafka      SupportedProtocol = "kafka"
	ProtocolAMQP       SupportedProtocol = "amqp"
	ProtocolSMTP       SupportedProtocol = "smtp"
	ProtocolIMAP       SupportedProtocol = "imap"
	ProtocolGeneric    SupportedProtocol = "generic"
)

// allProtocols is the canonical list used for validation.
var allProtocols = []SupportedProtocol{
	ProtocolPostgreSQL,
	ProtocolMySQL,
	ProtocolRedis,
	ProtocolKafka,
	ProtocolAMQP,
	ProtocolSMTP,
	ProtocolIMAP,
	ProtocolGeneric,
}

// starttlsProtocols are the protocols whose upgrade flow is plaintext-first.
var starttlsProtocols = map[SupportedProtocol]bool{
	ProtocolPostgreSQL: true,
	ProtocolMySQL:      true,
	ProtocolSMTP:       true,
	ProtocolIMAP:       true,
}

// TcpTunnelConfig is the runtime configuration for one L4 PQC tunnel listener.
type TcpTunnelConfig struct {
	// ListenPort is the TCP port the Envoy listener binds.
	ListenPort int `json:"listen_port" yaml:"listen_port"`
	// UpstreamHost is the backend service hostname (Kubernetes Service DNS
	// or a hard IP). DNS is resolved by Envoy's STRICT_DNS cluster.
	UpstreamHost string `json:"upstream_host" yaml:"upstream_host"`
	// UpstreamPort is the backend port.
	UpstreamPort int `json:"upstream_port" yaml:"upstream_port"`
	// Protocol selects per-protocol behavior (STARTTLS handling, sniffing).
	Protocol SupportedProtocol `json:"protocol" yaml:"protocol"`
	// PqcMode is the TLS fallback policy.
	PqcMode FallbackPolicy `json:"pqc_mode" yaml:"pqc_mode"`
	// CertPath / KeyPath are paths inside the Envoy container.
	CertPath string `json:"cert_path" yaml:"cert_path"`
	KeyPath  string `json:"key_path"  yaml:"key_path"`
	// CaPath enables client cert verification when non-empty (mTLS).
	CaPath string `json:"ca_path,omitempty" yaml:"ca_path,omitempty"`
	// ClientCertRequired enforces mTLS when true.
	ClientCertRequired bool `json:"client_cert_required" yaml:"client_cert_required"`
	// HandshakeTimeoutMs is the maximum handshake duration.
	HandshakeTimeoutMs int `json:"handshake_timeout_ms" yaml:"handshake_timeout_ms"`
	// AdminPort is the Envoy admin API port (for stats/healthz).
	AdminPort int `json:"admin_port" yaml:"admin_port"`
}

// DefaultConfig returns sensible defaults for a PostgreSQL tunnel.
func DefaultConfig() *TcpTunnelConfig {
	return &TcpTunnelConfig{
		ListenPort:         5432,
		UpstreamHost:       "127.0.0.1",
		UpstreamPort:       5432,
		Protocol:           ProtocolPostgreSQL,
		PqcMode:            FallbackPolicyHybrid,
		CertPath:           "/etc/pqc/tls.crt",
		KeyPath:            "/etc/pqc/tls.key",
		CaPath:             "",
		ClientCertRequired: false,
		HandshakeTimeoutMs: 5000,
		AdminPort:          9901,
	}
}

// IsStarttls reports whether the protocol uses a plaintext upgrade flow.
func (c *TcpTunnelConfig) IsStarttls() bool {
	return starttlsProtocols[c.Protocol]
}

// Validate checks that the configuration is internally consistent.
func (c *TcpTunnelConfig) Validate() error {
	if c.ListenPort <= 0 || c.ListenPort > 65535 {
		return fmt.Errorf("listen_port %d out of range [1, 65535]", c.ListenPort)
	}
	if c.UpstreamHost == "" {
		return fmt.Errorf("upstream_host must not be empty")
	}
	if c.UpstreamPort <= 0 || c.UpstreamPort > 65535 {
		return fmt.Errorf("upstream_port %d out of range [1, 65535]", c.UpstreamPort)
	}
	if c.AdminPort <= 0 || c.AdminPort > 65535 {
		return fmt.Errorf("admin_port %d out of range [1, 65535]", c.AdminPort)
	}
	if !validProtocol(c.Protocol) {
		return fmt.Errorf("invalid protocol %q (allowed: %s)",
			c.Protocol, joinProtocols())
	}
	switch c.PqcMode {
	case FallbackPolicyPqcOnly, FallbackPolicyHybrid, FallbackPolicyClassicalFallback:
	default:
		return fmt.Errorf("invalid pqc_mode %q", c.PqcMode)
	}
	if c.CertPath == "" {
		return fmt.Errorf("cert_path must not be empty")
	}
	if c.KeyPath == "" {
		return fmt.Errorf("key_path must not be empty")
	}
	if c.ClientCertRequired && c.CaPath == "" {
		return fmt.Errorf("ca_path is required when client_cert_required is true")
	}
	if c.HandshakeTimeoutMs <= 0 {
		return fmt.Errorf("handshake_timeout_ms must be positive")
	}
	return nil
}

func validProtocol(p SupportedProtocol) bool {
	for _, x := range allProtocols {
		if x == p {
			return true
		}
	}
	return false
}

func joinProtocols() string {
	parts := make([]string, 0, len(allProtocols))
	for _, x := range allProtocols {
		parts = append(parts, string(x))
	}
	return strings.Join(parts, ", ")
}

// LoadFromFile reads a YAML file into a TcpTunnelConfig.
func LoadFromFile(path string) (*TcpTunnelConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating %s: %w", path, err)
	}
	return cfg, nil
}

// ToJSON / ToYAML serialize for diagnostics and operator dump commands.
func (c *TcpTunnelConfig) ToJSON() ([]byte, error) {
	return json.MarshalIndent(c, "", "  ")
}

func (c *TcpTunnelConfig) ToYAML() ([]byte, error) {
	return yaml.Marshal(c)
}

// ─── Envoy bootstrap generation ──────────────────────────────────────────────

// EnvoyBootstrap is a minimal-viable Envoy bootstrap config rendered as a
// generic map. We use map[string]any rather than the protobuf types to keep
// the operator/sidecar-template free of envoy/go-control-plane dependencies.
type EnvoyBootstrap map[string]any

// BuildEnvoyBootstrap renders an Envoy bootstrap that wires this tunnel:
//
//	listener: 0.0.0.0:<ListenPort>
//	  network_filters:
//	    - name: qveil.tcp_pqc_filter
//	      typed_config:
//	        protocol: <Protocol>
//	        pqc_mode: <PqcMode>
//	        ...
//	    - name: envoy.filters.network.tcp_proxy
//	      cluster: upstream_<host>_<port>
//	cluster: upstream_<host>_<port>
//	  type: STRICT_DNS
//	  load_assignment: <UpstreamHost>:<UpstreamPort>
func (c *TcpTunnelConfig) BuildEnvoyBootstrap() EnvoyBootstrap {
	clusterName := fmt.Sprintf("upstream_%s_%d",
		sanitizeHost(c.UpstreamHost), c.UpstreamPort)

	listener := map[string]any{
		"name": fmt.Sprintf("qveil_tcp_listener_%d", c.ListenPort),
		"address": map[string]any{
			"socket_address": map[string]any{
				"address":    "0.0.0.0",
				"port_value": c.ListenPort,
			},
		},
		"filter_chains": []any{
			map[string]any{
				"filters": []any{
					map[string]any{
						"name": "qveil.tcp_pqc_filter",
						"typed_config": map[string]any{
							"@type":                "type.googleapis.com/qveil.tcp_tunnel.v1.TcpPqcFilter",
							"protocol":             string(c.Protocol),
							"pqc_mode":             string(c.PqcMode),
							"cert_path":            c.CertPath,
							"key_path":             c.KeyPath,
							"ca_path":              c.CaPath,
							"client_cert_required": c.ClientCertRequired,
							"handshake_timeout_ms": c.HandshakeTimeoutMs,
							"starttls_mode":        c.IsStarttls(),
						},
					},
					map[string]any{
						"name": "envoy.filters.network.tcp_proxy",
						"typed_config": map[string]any{
							"@type":       "type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy",
							"stat_prefix": "qveil_tcp_tunnel",
							"cluster":     clusterName,
						},
					},
				},
			},
		},
	}

	cluster := map[string]any{
		"name":            clusterName,
		"type":            "STRICT_DNS",
		"connect_timeout": "5s",
		"load_assignment": map[string]any{
			"cluster_name": clusterName,
			"endpoints": []any{
				map[string]any{
					"lb_endpoints": []any{
						map[string]any{
							"endpoint": map[string]any{
								"address": map[string]any{
									"socket_address": map[string]any{
										"address":    c.UpstreamHost,
										"port_value": c.UpstreamPort,
									},
								},
							},
						},
					},
				},
			},
		},
	}

	return EnvoyBootstrap{
		"admin": map[string]any{
			"address": map[string]any{
				"socket_address": map[string]any{
					"address":    "0.0.0.0",
					"port_value": c.AdminPort,
				},
			},
		},
		"static_resources": map[string]any{
			"listeners": []any{listener},
			"clusters":  []any{cluster},
		},
	}
}

// sanitizeHost replaces characters that are illegal inside an Envoy cluster
// name with underscores.
func sanitizeHost(h string) string {
	out := make([]byte, 0, len(h))
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z',
			c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9',
			c == '_':
			out = append(out, c)
		default:
			out = append(out, '_')
		}
	}
	return string(out)
}
