// starttls_handler.h — QVeil v0.3 Track D
//
// Handles upgrade-from-plaintext-to-TLS protocols. The L4 PQC tunnel must
// speak the upper-layer "please upgrade" exchange BEFORE the TLS handshake
// can begin, because the client only sends TLS bytes after we acknowledge.
//
// Supported upgrade flows:
//
//   PostgreSQL (RFC: protocol-flow.html):
//       client -> server : 8 bytes
//                          0x00 00 00 08  0x04 D2 16 2F   (SSLRequest)
//       server -> client : 1 byte
//                          'S'  -> proceed with TLS handshake
//                          'N'  -> server refuses; fall back to plaintext
//
//   MySQL (Protocol::HandshakeResponse41 with CLIENT_SSL bit):
//       After server greeting, client sends a HandshakeResponse with the
//       CLIENT_SSL capability bit. On detection, server begins TLS
//       handshake; no explicit "OK" reply byte is needed.
//
//   SMTP (RFC 3207):
//       client -> server : "STARTTLS\r\n"
//       server -> client : "220 2.0.0 Ready to start TLS\r\n"
//
//   IMAP (RFC 3501 §6.2.1):
//       client -> server : "<tag> STARTTLS\r\n"
//       server -> client : "<tag> OK Begin TLS negotiation now\r\n"

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "envoy/buffer/buffer.h"

#include "protocol_detector.h"

namespace QVeil {
namespace TcpTunnel {

enum class StarttlsStatus : uint8_t {
  // The buffer doesn't yet contain a full upgrade request; come back later.
  NeedMoreData,
  // Client requested upgrade, our reply_bytes should be sent, then TLS.
  Upgraded,
  // Client request was malformed or upgrade is not allowed.
  Reject,
};

struct StarttlsResult {
  StarttlsStatus status = StarttlsStatus::NeedMoreData;
  // Bytes the L4 filter must inject toward the client before TLS begins.
  std::vector<uint8_t> reply_bytes;
  // Free-form diagnostic for logs / tests.
  std::string error;
};

// StarttlsHandler is stateless across connections (one handler per filter
// instance is fine). The handle() method consumes the upgrade request from
// the inbound buffer and produces the reply that should be sent back.
class StarttlsHandler {
public:
  StarttlsHandler() = default;

  // Process an upgrade request. On Upgraded, the corresponding bytes have
  // been drained from `data`. On NeedMoreData / Reject, `data` is left
  // untouched.
  StarttlsResult handle(ProtocolType protocol,
                        Envoy::Buffer::Instance& data);

  // Pure-byte variant for unit testing without a full Envoy buffer.
  StarttlsResult handleBytes(ProtocolType protocol,
                             std::vector<uint8_t>& bytes);

private:
  StarttlsResult handlePostgres(std::vector<uint8_t>& bytes);
  StarttlsResult handleMySQL(std::vector<uint8_t>& bytes);
  StarttlsResult handleSMTP(std::vector<uint8_t>& bytes);
  StarttlsResult handleIMAP(std::vector<uint8_t>& bytes);
};

}  // namespace TcpTunnel
}  // namespace QVeil
