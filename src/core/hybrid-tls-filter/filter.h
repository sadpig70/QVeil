// filter.h — PQC Hybrid TLS Envoy Filter
// Implements hybrid X25519 + ML-KEM-768 key exchange per RFC 9258 Section 3.2.
//
// This filter operates as an Envoy transport socket filter, intercepting the
// TLS handshake to inject hybrid PQC key exchange without application changes.

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "envoy/network/transport_socket.h"
#include "envoy/ssl/context.h"
#include "envoy/ssl/context_config.h"

namespace PqcGateway {
namespace Filter {

// FallbackPolicy controls TLS negotiation behavior.
enum class FallbackPolicy {
  // Reject clients that do not support hybrid PQC key exchange.
  PqcOnly,
  // Prefer hybrid PQC, accept classical if client does not support it.
  Hybrid,
  // Fall back to classical TLS if PQC unavailable (for compatibility testing).
  ClassicalFallback,
};

// HybridKemResult holds the output of the hybrid key exchange.
// Per RFC 9258 Section 3.2: combined_ss = HKDF-Extract(ss_classical || ss_pqc)
struct HybridKemResult {
  // combined_shared_secret is the HKDF-extracted combined secret (32 bytes).
  std::vector<uint8_t> combined_shared_secret;
  // ecdh_public_key is the X25519 ephemeral public key (32 bytes).
  std::vector<uint8_t> ecdh_public_key;
  // mlkem_ciphertext is the ML-KEM-768 encapsulated ciphertext (1088 bytes).
  std::vector<uint8_t> mlkem_ciphertext;
  // mlkem_public_key is the ML-KEM-768 ephemeral public key (1184 bytes).
  std::vector<uint8_t> mlkem_public_key;
};

// PqcFilterConfig holds the runtime configuration for the filter.
struct PqcFilterConfig {
  FallbackPolicy fallback_policy = FallbackPolicy::Hybrid;
  std::string kem_algorithm = "X25519Kyber768Draft00";
  std::string cert_path;
  std::string key_path;
  std::string ca_path;
  uint16_t listen_port = 8443;
  bool hndl_enabled = false;
  std::string hndl_endpoint = "http://pqc-hndl:8001";
};

// HybridKexEngine implements the RFC 9258 hybrid key exchange.
// It combines X25519 (classical) with ML-KEM-768 (PQC).
class HybridKexEngine {
public:
  explicit HybridKexEngine(const PqcFilterConfig& config);
  ~HybridKexEngine();

  // Initialize loads the OQS library and prepares key material.
  // Must be called before any other method.
  bool Initialize();

  // GenerateKeyMaterial generates ephemeral key pairs for both X25519 and ML-KEM-768.
  // Returns true on success.
  bool GenerateKeyMaterial();

  // ServerKeyExchange performs server-side hybrid KEM:
  //   1. Generates X25519 keypair and ML-KEM-768 keypair
  //   2. Returns the combined public key share in the ClientHello supported_groups
  // Returns the public key share to include in the ServerHello.
  std::vector<uint8_t> ServerKeyExchange(const std::vector<uint8_t>& client_key_share);

  // ClientKeyExchange performs client-side hybrid KEM:
  //   1. Encapsulates to the server's ML-KEM-768 public key
  //   2. Performs X25519 ECDH with the server's ephemeral public key
  //   3. Combines the two shared secrets per RFC 9258
  // Returns the HybridKemResult containing the combined shared secret.
  HybridKemResult ClientKeyExchange(const std::vector<uint8_t>& server_kem_public_key);

  // CombineSharedSecrets implements RFC 9258 Section 3.2 combination.
  // combined_ss = HKDF-Extract(ss_classical || ss_pqc, "hybrid-kem-v1")
  static std::vector<uint8_t> CombineSharedSecrets(
      const std::vector<uint8_t>& ss_classical,
      const std::vector<uint8_t>& ss_pqc);

  // SupportedGroupId returns the IANA code point for X25519Kyber768Draft00.
  // Value: 0x6399 (as per IETF draft-tls-westerbaan-xyber768d00)
  static uint16_t SupportedGroupId() { return 0x6399; }

private:
  const PqcFilterConfig& config_;

  // X25519 ephemeral key material
  std::vector<uint8_t> x25519_private_key_;  // 32 bytes
  std::vector<uint8_t> x25519_public_key_;   // 32 bytes

  // ML-KEM-768 ephemeral key material
  std::vector<uint8_t> mlkem_public_key_;    // 1184 bytes
  std::vector<uint8_t> mlkem_secret_key_;    // 2400 bytes

  bool initialized_ = false;

  // Internal: Perform X25519 ECDH
  std::vector<uint8_t> X25519DH(
      const std::vector<uint8_t>& private_key,
      const std::vector<uint8_t>& peer_public_key);

  // Internal: HKDF-Extract per RFC 5869
  std::vector<uint8_t> HkdfExtract(
      const std::vector<uint8_t>& salt,
      const std::vector<uint8_t>& ikm);
};

// PqcTransportSocket wraps an existing Envoy TransportSocket and injects
// hybrid PQC key exchange into the TLS handshake.
class PqcTransportSocket : public Envoy::Network::TransportSocket {
public:
  explicit PqcTransportSocket(
      std::unique_ptr<Envoy::Network::TransportSocket> inner_socket,
      std::shared_ptr<PqcFilterConfig> config);

  ~PqcTransportSocket() override = default;

  // TransportSocket interface
  void setTransportSocketCallbacks(
      Envoy::Network::TransportSocketCallbacks& callbacks) override;
  std::string protocol() const override;
  absl::string_view failureReason() const override;
  bool canFlushClose() override;
  void closeSocket(Envoy::Network::ConnectionEvent event) override;
  Envoy::Network::IoResult doRead(Envoy::Buffer::Instance& buffer) override;
  Envoy::Network::IoResult doWrite(Envoy::Buffer::Instance& buffer, bool end_stream) override;
  void onConnected() override;
  Ssl::ConnectionInfoConstSharedPtr ssl() const override;
  bool startSecureTransport() override;
  void configureInitialCongestionWindow(
      uint64_t bandwidth_bits_per_sec,
      std::chrono::microseconds rtt) override;

  // Returns the negotiated KEM algorithm name.
  std::string negotiatedKem() const { return negotiated_kem_; }

private:
  std::unique_ptr<Envoy::Network::TransportSocket> inner_socket_;
  std::shared_ptr<PqcFilterConfig> config_;
  std::unique_ptr<HybridKexEngine> kex_engine_;
  std::string negotiated_kem_;
  std::string failure_reason_;
};

// PqcTransportSocketFactory creates PqcTransportSocket instances.
class PqcTransportSocketFactory : public Envoy::Network::TransportSocketFactory {
public:
  explicit PqcTransportSocketFactory(std::shared_ptr<PqcFilterConfig> config);

  bool implementsSecureTransport() const override { return true; }
  bool usesProxyProtocolOptions() const override { return false; }

  Envoy::Network::TransportSocketPtr createTransportSocket(
      Envoy::Network::TransportSocketOptionsConstSharedPtr options,
      std::shared_ptr<const Envoy::Upstream::HostDescription> host) const override;

  absl::string_view defaultServerNameIndication() const override { return {}; }

  Envoy::Network::TransportSocketPtr createDownstreamTransportSocket() const override;

private:
  std::shared_ptr<PqcFilterConfig> config_;
};

}  // namespace Filter
}  // namespace PqcGateway
