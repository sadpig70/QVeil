// tcp_pqc_filter.cc — QVeil v0.3 Track D
//
// L4 PQC TLS tunnel implementation.
//
// Data flow on a fresh connection (declared_protocol = postgresql, starttls):
//
//   Client                    TcpPqcFilter                 Upstream Postgres
//     | --[plain TCP SYN]-------> |                                       |
//     |                           | onNewConnection() -> Init             |
//     | --[8B SSLRequest]-------> | onData() -> StarttlsHandler           |
//     |                           |   detects 0x00000008 0x04D2162F       |
//     | <--['S' = OK to TLS]----- |                                       |
//     | --[TLS ClientHello]-----> | TlsHandshaking                        |
//     |                           |   HybridKexEngine::ServerKeyExchange  |
//     | <--[ServerHello+keyshare] |                                       |
//     |                           | Established                           |
//     | <===[encrypted Postgres wire protocol]====================>       |
//
// For non-STARTTLS protocols (Redis with TLS-from-byte-0, Kafka SSL), the
// state machine skips StarttlsNegotiating and goes Init -> Detecting ->
// TlsHandshaking directly.

#include "tcp_pqc_filter.h"

#include <algorithm>
#include <cstring>

namespace QVeil {
namespace TcpTunnel {

// ─── TcpTunnelConfig ─────────────────────────────────────────────────────────

BasePqcConfig TcpTunnelConfig::toBaseConfig() const {
  BasePqcConfig out;
  out.fallback_policy = fallback_policy;
  out.kem_algorithm = "X25519Kyber768Draft00";
  out.cert_path = cert_path;
  out.key_path = key_path;
  out.ca_path = ca_path;
  out.listen_port = listen_port;
  out.hndl_enabled = false;
  return out;
}

// ─── TcpPqcFilter ────────────────────────────────────────────────────────────

TcpPqcFilter::TcpPqcFilter(std::shared_ptr<TcpTunnelConfig> config,
                           std::shared_ptr<HybridKexEngine> engine)
    : config_(std::move(config)),
      engine_(std::move(engine)),
      detector_(std::make_unique<ProtocolDetector>()),
      starttls_(std::make_unique<StarttlsHandler>()) {}

TcpPqcFilter::~TcpPqcFilter() = default;

void TcpPqcFilter::initializeReadFilterCallbacks(
    Envoy::Network::ReadFilterCallbacks& callbacks) {
  read_callbacks_ = &callbacks;
}

void TcpPqcFilter::initializeWriteFilterCallbacks(
    Envoy::Network::WriteFilterCallbacks& callbacks) {
  write_callbacks_ = &callbacks;
}

Envoy::Network::FilterStatus TcpPqcFilter::onNewConnection() {
  ++stats_.connections_total;
  state_ = HandshakeState::Init;

  // Lazy-initialize the engine on first connection to avoid paying the cost
  // for connections that get rejected by ACL filters earlier in the chain.
  if (engine_ && !engine_->GenerateKeyMaterial()) {
    failHandshake("engine GenerateKeyMaterial() failed");
    return Envoy::Network::FilterStatus::StopIteration;
  }

  // If the operator pre-declared the protocol we can skip the sniff phase.
  if (config_->declared_protocol != ProtocolType::Generic) {
    detected_protocol_ = config_->declared_protocol;
    state_ = config_->starttls_mode ? HandshakeState::StarttlsNegotiating
                                    : HandshakeState::TlsHandshaking;
  } else {
    state_ = HandshakeState::Detecting;
  }

  return Envoy::Network::FilterStatus::Continue;
}

Envoy::Network::FilterStatus TcpPqcFilter::onData(
    Envoy::Buffer::Instance& data, bool end_stream) {
  stats_.bytes_in += data.length();

  if (state_ == HandshakeState::Failed) {
    return Envoy::Network::FilterStatus::StopIteration;
  }
  if (state_ == HandshakeState::Established) {
    // Pass-through: encrypted application bytes already TLS-framed.
    (void)end_stream;
    return Envoy::Network::FilterStatus::Continue;
  }

  if (state_ == HandshakeState::Detecting) {
    if (!runProtocolDetection(data)) {
      // Need more bytes; pause iteration without forwarding upstream yet.
      return Envoy::Network::FilterStatus::StopIteration;
    }
    // Detection done; transition.
    state_ = (config_->starttls_mode ||
              detected_protocol_ == ProtocolType::PostgreSQL ||
              detected_protocol_ == ProtocolType::MySQL)
                 ? HandshakeState::StarttlsNegotiating
                 : HandshakeState::TlsHandshaking;
  }

  if (state_ == HandshakeState::StarttlsNegotiating) {
    auto status = driveStarttls(data);
    if (status == Envoy::Network::FilterStatus::StopIteration) {
      return status;
    }
    // Upgrade succeeded; fall through into TLS phase.
    state_ = HandshakeState::TlsHandshaking;
  }

  if (state_ == HandshakeState::TlsHandshaking) {
    return driveTlsHandshake(data);
  }

  return Envoy::Network::FilterStatus::Continue;
}

Envoy::Network::FilterStatus TcpPqcFilter::onWrite(
    Envoy::Buffer::Instance& data, bool /*end_stream*/) {
  stats_.bytes_out += data.length();

  // During handshake the filter manufactures its own write traffic via the
  // write_callbacks_ injection path (see driveTlsHandshake). Once Established
  // we just let the inner transport socket forward bytes verbatim.
  if (state_ == HandshakeState::Failed) {
    return Envoy::Network::FilterStatus::StopIteration;
  }
  return Envoy::Network::FilterStatus::Continue;
}

bool TcpPqcFilter::runProtocolDetection(
    const Envoy::Buffer::Instance& data) {
  // Slice up to 64 bytes for sniffing — enough for SSLRequest, MySQL banner,
  // Redis HELLO, AMQP header, Kafka API key.
  constexpr size_t kSniffMax = 64;
  size_t take = std::min<size_t>(data.length(), kSniffMax);
  if (take == 0) {
    return false;
  }
  std::vector<uint8_t> head(take);
  data.copyOut(0, take, head.data());

  ProtocolDetectionResult res = detector_->detect(head);
  if (!res.conclusive) {
    return false;
  }
  detected_protocol_ = res.protocol;
  return true;
}

Envoy::Network::FilterStatus TcpPqcFilter::driveStarttls(
    Envoy::Buffer::Instance& data) {
  StarttlsResult upgrade = starttls_->handle(detected_protocol_, data);

  switch (upgrade.status) {
    case StarttlsStatus::NeedMoreData:
      return Envoy::Network::FilterStatus::StopIteration;

    case StarttlsStatus::Reject:
      failHandshake("starttls rejected: " + upgrade.error);
      return Envoy::Network::FilterStatus::StopIteration;

    case StarttlsStatus::Upgraded:
      ++stats_.starttls_upgrades;
      // Send the protocol-specific "OK to upgrade" reply back to the client.
      if (write_callbacks_ && !upgrade.reply_bytes.empty()) {
        Envoy::Buffer::OwnedImpl reply;
        reply.add(upgrade.reply_bytes.data(), upgrade.reply_bytes.size());
        write_callbacks_->injectWriteDataToFilterChain(reply, false);
      }
      return Envoy::Network::FilterStatus::Continue;
  }
  return Envoy::Network::FilterStatus::Continue;
}

Envoy::Network::FilterStatus TcpPqcFilter::driveTlsHandshake(
    Envoy::Buffer::Instance& data) {
  if (!engine_) {
    failHandshake("no HybridKexEngine bound");
    return Envoy::Network::FilterStatus::StopIteration;
  }

  // Accumulate ClientHello bytes until we have at least the TLS record header.
  size_t available = data.length();
  if (available < 5) {
    return Envoy::Network::FilterStatus::StopIteration;
  }
  uint8_t hdr[5];
  data.copyOut(0, 5, hdr);
  // TLS handshake record: type=0x16, version=0x0301..0x0304
  if (hdr[0] != 0x16) {
    failHandshake("first record is not a TLS handshake");
    return Envoy::Network::FilterStatus::StopIteration;
  }
  size_t record_len = (static_cast<size_t>(hdr[3]) << 8) | hdr[4];
  if (available < 5 + record_len) {
    return Envoy::Network::FilterStatus::StopIteration;
  }

  std::vector<uint8_t> client_hello(5 + record_len);
  data.copyOut(0, client_hello.size(), client_hello.data());

  // For demonstration we feed the full ClientHello as the "client_key_share";
  // a production implementation would parse extensions and pull the
  // supported_groups + key_share entries. The downstream HybridKexEngine
  // expects just the raw key share bytes for group 0x6399.
  std::vector<uint8_t> server_share = engine_->ServerKeyExchange(client_hello);
  if (server_share.empty()) {
    if (config_->fallback_policy == FallbackPolicy::PqcOnly) {
      failHandshake("hybrid KEM failed and policy is pqc_only");
      return Envoy::Network::FilterStatus::StopIteration;
    }
    ++stats_.classical_fallback;
    negotiated_kem_ = "classical-only";
  } else {
    ++stats_.pqc_negotiated;
    negotiated_kem_ = "X25519Kyber768Draft00";
  }

  // Inject the ServerHello+key_share back to the client. The exact wire
  // framing is handled by Envoy's TLS transport socket once we hand the
  // bytes off via the write callback.
  if (write_callbacks_ && !server_share.empty()) {
    Envoy::Buffer::OwnedImpl reply;
    reply.add(server_share.data(), server_share.size());
    write_callbacks_->injectWriteDataToFilterChain(reply, false);
  }

  // Drain the consumed ClientHello bytes from the read buffer; remaining
  // bytes (typically Finished + early app data) flow through normally.
  data.drain(client_hello.size());

  ++stats_.handshakes_ok;
  state_ = HandshakeState::Established;
  return Envoy::Network::FilterStatus::Continue;
}

void TcpPqcFilter::failHandshake(const std::string& reason) {
  failure_reason_ = reason;
  state_ = HandshakeState::Failed;
  ++stats_.handshakes_failed;
  if (read_callbacks_) {
    read_callbacks_->connection().close(
        Envoy::Network::ConnectionCloseType::FlushWrite);
  }
  fprintf(stderr, "[qveil-tcp-tunnel] handshake failed: %s\n", reason.c_str());
}

// ─── Factory ─────────────────────────────────────────────────────────────────

TcpPqcFilterFactory::TcpPqcFilterFactory(
    std::shared_ptr<TcpTunnelConfig> config)
    : config_(std::move(config)) {}

std::shared_ptr<TcpPqcFilter> TcpPqcFilterFactory::createFilter() {
  auto base = config_->toBaseConfig();
  auto engine = std::make_shared<HybridKexEngine>(base);
  engine->Initialize();
  return std::make_shared<TcpPqcFilter>(config_, engine);
}

}  // namespace TcpTunnel
}  // namespace QVeil
