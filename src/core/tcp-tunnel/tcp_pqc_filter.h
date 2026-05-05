// tcp_pqc_filter.h — QVeil v0.3 Track D
//
// Envoy L4 (TCP) network filter that performs a PQC-hybrid TLS handshake on a
// raw TCP byte stream, regardless of the upper-layer application protocol.
//
// Why a dedicated L4 filter (in addition to the existing L7 HTTP filter at
// `src/core/hybrid-tls-filter/`)?
//   - PostgreSQL, MySQL, Redis, Kafka, AMQP and other database/MQ protocols
//     are NOT HTTP. They speak TLS (or STARTTLS) but the upper-layer framing
//     is opaque to the HTTP filter pipeline.
//   - Envoy's HTTP connection manager only sees decoded HTTP frames; it cannot
//     intercept TLS for non-HTTP listeners.
//   - The L4 filter therefore sits in `network_filters` of the listener and
//     is invoked on every byte before any L7 codec runs.
//
// Both filters can run on the same Envoy instance under different listeners /
// filter chains: one HTTPS listener using `pqc_filter` (L7), and one TCP
// listener (e.g. 5432 -> Postgres) using `tcp_pqc_filter` (this file).
//
// Reuses `PqcGateway::Filter::HybridKexEngine` for X25519 + ML-KEM-768
// hybrid KEM (RFC 9258 / draft-tls-westerbaan-xyber768d00, group 0x6399).

#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "envoy/network/filter.h"
#include "envoy/network/connection.h"
#include "envoy/buffer/buffer.h"

// Pull in the existing hybrid-tls-filter so we can reuse HybridKexEngine /
// PqcFilterConfig / FallbackPolicy without duplicating crypto code.
#include "../hybrid-tls-filter/filter.h"

#include "protocol_detector.h"
#include "starttls_handler.h"

namespace QVeil {
namespace TcpTunnel {

// Re-export the engine + policy from the L7 filter so call-sites in this
// module read naturally as `QVeil::TcpTunnel::HybridKexEngine` etc.
using HybridKexEngine = ::PqcGateway::Filter::HybridKexEngine;
using FallbackPolicy = ::PqcGateway::Filter::FallbackPolicy;
using BasePqcConfig = ::PqcGateway::Filter::PqcFilterConfig;

// TcpTunnelConfig extends the base PQC config with L4-specific fields.
struct TcpTunnelConfig {
  // Inherited / mirrored fields ---------------------------------------------
  FallbackPolicy fallback_policy = FallbackPolicy::Hybrid;
  std::string cert_path;
  std::string key_path;
  std::string ca_path;

  // L4 specific -------------------------------------------------------------
  // Listener port the TcpPqcFilter is attached to (informational).
  uint16_t listen_port = 0;
  // Upstream backend host (e.g. "postgres-primary.production.svc").
  std::string upstream_host;
  uint16_t upstream_port = 0;
  // Declared protocol; if `Generic`, run protocol_detector on first bytes.
  ProtocolType declared_protocol = ProtocolType::Generic;
  // If true, treat the upstream as a STARTTLS-style upgrade protocol and
  // delegate the upgrade negotiation to StarttlsHandler.
  bool starttls_mode = false;
  // Require client certificate (mTLS) for inbound TLS.
  bool client_cert_required = false;
  // Maximum time we wait for the TLS handshake to complete.
  std::chrono::milliseconds handshake_timeout{5000};

  // Convert this config to the engine's underlying PqcFilterConfig.
  BasePqcConfig toBaseConfig() const;
};

// Internal handshake state machine.
enum class HandshakeState : uint8_t {
  // Connection just accepted, no bytes yet.
  Init,
  // Detecting upstream protocol from first bytes.
  Detecting,
  // STARTTLS negotiation in progress (plaintext upgrade required).
  StarttlsNegotiating,
  // TLS ClientHello has been seen; performing hybrid KEM.
  TlsHandshaking,
  // Handshake done, bytes are flowing encrypted.
  Established,
  // Negotiation failed; connection will be closed.
  Failed,
};

// Statistics surfaced via Envoy admin / metrics.
struct TcpTunnelStats {
  uint64_t connections_total = 0;
  uint64_t handshakes_ok = 0;
  uint64_t handshakes_failed = 0;
  uint64_t pqc_negotiated = 0;
  uint64_t classical_fallback = 0;
  uint64_t starttls_upgrades = 0;
  uint64_t bytes_in = 0;
  uint64_t bytes_out = 0;
};

// TcpPqcFilter is an Envoy L4 (Network::Filter) bidirectional filter.
//
// Lifecycle:
//   onNewConnection() -> Init
//   onData()          -> Detecting / StarttlsNegotiating / TlsHandshaking
//   onWrite()         -> mirrors handshake bytes back toward client
//   once Established, both onData/onWrite become straight pass-through
//   (the inner TLS transport socket has already taken over framing).
class TcpPqcFilter : public Envoy::Network::Filter {
public:
  TcpPqcFilter(std::shared_ptr<TcpTunnelConfig> config,
               std::shared_ptr<HybridKexEngine> engine);
  ~TcpPqcFilter() override;

  // Envoy::Network::ReadFilter ---------------------------------------------
  Envoy::Network::FilterStatus onNewConnection() override;
  Envoy::Network::FilterStatus onData(Envoy::Buffer::Instance& data,
                                      bool end_stream) override;
  void initializeReadFilterCallbacks(
      Envoy::Network::ReadFilterCallbacks& callbacks) override;

  // Envoy::Network::WriteFilter --------------------------------------------
  Envoy::Network::FilterStatus onWrite(Envoy::Buffer::Instance& data,
                                       bool end_stream) override;
  void initializeWriteFilterCallbacks(
      Envoy::Network::WriteFilterCallbacks& callbacks) override;

  // Test/inspection helpers
  HandshakeState state() const { return state_; }
  ProtocolType detectedProtocol() const { return detected_protocol_; }
  const std::string& negotiatedKem() const { return negotiated_kem_; }
  const TcpTunnelStats& stats() const { return stats_; }

private:
  // Run protocol detection on accumulated peek buffer.
  // Returns true if detection was conclusive enough to advance the state.
  bool runProtocolDetection(const Envoy::Buffer::Instance& data);

  // Drive the STARTTLS upgrade. Consumes/produces bytes from `data`.
  Envoy::Network::FilterStatus driveStarttls(Envoy::Buffer::Instance& data);

  // Drive the hybrid TLS handshake itself (delegates to HybridKexEngine).
  Envoy::Network::FilterStatus driveTlsHandshake(Envoy::Buffer::Instance& data);

  // Close the connection with a logged reason.
  void failHandshake(const std::string& reason);

  std::shared_ptr<TcpTunnelConfig> config_;
  std::shared_ptr<HybridKexEngine> engine_;
  std::unique_ptr<ProtocolDetector> detector_;
  std::unique_ptr<StarttlsHandler> starttls_;

  Envoy::Network::ReadFilterCallbacks* read_callbacks_ = nullptr;
  Envoy::Network::WriteFilterCallbacks* write_callbacks_ = nullptr;

  HandshakeState state_ = HandshakeState::Init;
  ProtocolType detected_protocol_ = ProtocolType::Generic;
  std::string negotiated_kem_;
  std::string failure_reason_;

  // Pending bytes captured during detection / upgrade phases.
  std::vector<uint8_t> peek_buffer_;

  TcpTunnelStats stats_{};
};

// Factory creates per-connection TcpPqcFilter instances. One factory per
// listener filter chain; one filter per connection.
class TcpPqcFilterFactory {
public:
  explicit TcpPqcFilterFactory(std::shared_ptr<TcpTunnelConfig> config);

  // Build a fresh filter (and engine) for a newly-accepted connection.
  std::shared_ptr<TcpPqcFilter> createFilter();

  const TcpTunnelConfig& config() const { return *config_; }

private:
  std::shared_ptr<TcpTunnelConfig> config_;
};

}  // namespace TcpTunnel
}  // namespace QVeil
