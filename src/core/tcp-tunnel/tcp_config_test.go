package tcptunnel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfigIsValid(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig should validate: %v", err)
	}
}

func TestValidateRejectsBadPorts(t *testing.T) {
	cases := []struct {
		name string
		mut  func(c *TcpTunnelConfig)
	}{
		{"listen_zero", func(c *TcpTunnelConfig) { c.ListenPort = 0 }},
		{"listen_huge", func(c *TcpTunnelConfig) { c.ListenPort = 70000 }},
		{"upstream_zero", func(c *TcpTunnelConfig) { c.UpstreamPort = 0 }},
		{"admin_zero", func(c *TcpTunnelConfig) { c.AdminPort = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.mut(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validate error for %s", tc.name)
			}
		})
	}
}

func TestValidateRejectsUnknownProtocol(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Protocol = "cassandra" // not yet supported
	err := cfg.Validate()
	if err == nil {
		t.Fatalf("expected error for unknown protocol")
	}
	if !strings.Contains(err.Error(), "invalid protocol") {
		t.Fatalf("error should mention invalid protocol, got: %v", err)
	}
}

func TestValidateRejectsBadPqcMode(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PqcMode = "rsa_only"
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error for invalid pqc_mode")
	}
}

func TestValidateRequiresCaWhenMtls(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ClientCertRequired = true
	cfg.CaPath = ""
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error: client_cert_required without ca_path")
	}
}

func TestIsStarttls(t *testing.T) {
	cases := map[SupportedProtocol]bool{
		ProtocolPostgreSQL: true,
		ProtocolMySQL:      true,
		ProtocolSMTP:       true,
		ProtocolIMAP:       true,
		ProtocolRedis:      false,
		ProtocolKafka:      false,
		ProtocolAMQP:       false,
		ProtocolGeneric:    false,
	}
	for p, want := range cases {
		cfg := DefaultConfig()
		cfg.Protocol = p
		if got := cfg.IsStarttls(); got != want {
			t.Errorf("protocol=%s IsStarttls=%v, want %v", p, got, want)
		}
	}
}

func TestLoadFromFileRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tunnel.yaml")
	yaml := `
listen_port: 5432
upstream_host: postgres-primary.production.svc
upstream_port: 5432
protocol: postgresql
pqc_mode: hybrid
cert_path: /etc/pqc/tls.crt
key_path: /etc/pqc/tls.key
ca_path: /etc/pqc/ca.crt
client_cert_required: true
handshake_timeout_ms: 7500
admin_port: 9901
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if cfg.UpstreamHost != "postgres-primary.production.svc" {
		t.Errorf("upstream host wrong: %s", cfg.UpstreamHost)
	}
	if !cfg.ClientCertRequired {
		t.Errorf("client_cert_required should be true")
	}
	if cfg.HandshakeTimeoutMs != 7500 {
		t.Errorf("handshake_timeout_ms wrong: %d", cfg.HandshakeTimeoutMs)
	}
}

func TestBuildEnvoyBootstrapShape(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ListenPort = 6543
	cfg.UpstreamHost = "pg.prod.svc"
	cfg.UpstreamPort = 5432
	bs := cfg.BuildEnvoyBootstrap()

	sr, ok := bs["static_resources"].(map[string]any)
	if !ok {
		t.Fatalf("missing static_resources")
	}
	listeners, ok := sr["listeners"].([]any)
	if !ok || len(listeners) != 1 {
		t.Fatalf("expected exactly one listener, got %v", listeners)
	}
	clusters, ok := sr["clusters"].([]any)
	if !ok || len(clusters) != 1 {
		t.Fatalf("expected exactly one cluster, got %v", clusters)
	}
	cluster := clusters[0].(map[string]any)
	if !strings.Contains(cluster["name"].(string), "pg_prod_svc") {
		t.Errorf("cluster name should embed sanitized host: %v", cluster["name"])
	}
}

func TestSanitizeHost(t *testing.T) {
	cases := map[string]string{
		"plain":                          "plain",
		"pg.prod.svc":                    "pg_prod_svc",
		"my-db.team-a.svc.cluster.local": "my_db_team_a_svc_cluster_local",
		"10.0.0.5":                       "10_0_0_5",
	}
	for in, want := range cases {
		if got := sanitizeHost(in); got != want {
			t.Errorf("sanitizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}
