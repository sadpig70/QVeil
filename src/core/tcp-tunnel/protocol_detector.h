// protocol_detector.h — QVeil v0.3 Track D
//
// Lightweight byte-pattern sniffer for the upstream wire protocol. Runs on
// the first ~64 bytes of a TCP connection so the L4 filter can decide:
//   - Is this a STARTTLS-style upgrade protocol (PostgreSQL, MySQL, SMTP,
//     IMAP) where we must do a plaintext request/response BEFORE TLS?
//   - Or is this raw TLS-from-byte-zero (Redis with --tls, Kafka SSL,
//     RabbitMQ AMQPS, generic HTTPS)?
//
// Detection is best-effort. When ambiguous we return ProtocolType::Generic
// and let the caller assume "TLS from byte zero" (the safe default).

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace QVeil {
namespace TcpTunnel {

// ProtocolType enumerates the upstream wire protocols the tunnel knows
// how to negotiate.
enum class ProtocolType : uint8_t {
  // PostgreSQL frontend/backend protocol v3 (uses SSLRequest upgrade).
  PostgreSQL,
  // MySQL client/server protocol (capability bit CLIENT_SSL upgrade).
  MySQL,
  // Redis with --tls-port (TLS from byte zero, RESP after handshake).
  Redis,
  // Kafka with SSL listener (TLS from byte zero, then Kafka API).
  Kafka,
  // RabbitMQ / AMQP 0-9-1 over TLS (TLS from byte zero, then AMQP frames).
  AMQP,
  // SMTP STARTTLS (RFC 3207). Upgrade after EHLO/STARTTLS exchange.
  SMTP,
  // IMAP STARTTLS (RFC 3501). Upgrade after CAPABILITY/STARTTLS.
  IMAP,
  // Anything else; tunnel will assume TLS from byte zero.
  Generic,
};

// Human readable name (logging/metrics).
const char* protocolTypeName(ProtocolType p);

// Result of one detect() call.
struct ProtocolDetectionResult {
  // Detected protocol, or Generic if undetermined.
  ProtocolType protocol = ProtocolType::Generic;
  // True if `head` contained enough bytes to make a confident decision.
  // If false, the caller should accumulate more bytes and call detect()
  // again.
  bool conclusive = false;
  // Free-form reason / rule that matched (for debug).
  std::string rationale;
};

// ProtocolDetector inspects the first bytes of a connection.
//
// Detection rules (in priority order):
//   1. PostgreSQL SSLRequest:
//        first 8 bytes == 00 00 00 08 04 D2 16 2F  (length=8, code=80877103)
//   2. MySQL handshake (server-greeting only — Envoy is the server side here,
//      so on inbound traffic from a real MySQL client we look for packet
//      header [0..3] = length, [4] = sequence id == 0, payload byte 0 == 0x0A
//      (protocol version 10) is on the *server* side. On the client side we
//      detect by capability check — heuristic only).
//   3. AMQP: leading bytes "AMQP" + protocol version (RFC AMQP 0-9-1).
//   4. Redis: leading "*<n>\r\n" RESP array preamble (HELLO command).
//   5. Kafka: 32-bit length + 16-bit ApiKey in known Kafka range [0..70].
//   6. SMTP: leading "EHLO " or "HELO ".
//   7. IMAP: leading tag + " CAPABILITY" or " STARTTLS".
//   8. Otherwise: Generic.
class ProtocolDetector {
public:
  ProtocolDetector() = default;

  // Inspect `head` (the first bytes received on the connection) and return
  // a detection result.
  ProtocolDetectionResult detect(const std::vector<uint8_t>& head) const;

  // Convenience wrapper for raw buffers.
  ProtocolDetectionResult detect(const uint8_t* data, size_t len) const;

  // Constants used by the rules — exposed for unit tests.
  static constexpr uint8_t kPgSslRequest[8] = {
      0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F};
};

}  // namespace TcpTunnel
}  // namespace QVeil
