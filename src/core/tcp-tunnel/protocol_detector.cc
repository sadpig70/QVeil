// protocol_detector.cc — QVeil v0.3 Track D

#include "protocol_detector.h"

#include <cstring>

namespace QVeil {
namespace TcpTunnel {

const char* protocolTypeName(ProtocolType p) {
  switch (p) {
    case ProtocolType::PostgreSQL: return "postgresql";
    case ProtocolType::MySQL:      return "mysql";
    case ProtocolType::Redis:      return "redis";
    case ProtocolType::Kafka:      return "kafka";
    case ProtocolType::AMQP:       return "amqp";
    case ProtocolType::SMTP:       return "smtp";
    case ProtocolType::IMAP:       return "imap";
    case ProtocolType::Generic:    return "generic";
  }
  return "unknown";
}

namespace {

bool startsWith(const uint8_t* d, size_t len, const char* literal) {
  size_t n = std::strlen(literal);
  if (len < n) return false;
  return std::memcmp(d, literal, n) == 0;
}

bool equalBytes(const uint8_t* a, const uint8_t* b, size_t n) {
  return std::memcmp(a, b, n) == 0;
}

}  // namespace

ProtocolDetectionResult ProtocolDetector::detect(
    const std::vector<uint8_t>& head) const {
  return detect(head.data(), head.size());
}

ProtocolDetectionResult ProtocolDetector::detect(
    const uint8_t* data, size_t len) const {
  ProtocolDetectionResult r;

  if (len == 0) {
    r.conclusive = false;
    r.rationale = "empty buffer";
    return r;
  }

  // Rule 1: PostgreSQL SSLRequest (highest priority — exact 8-byte match).
  if (len >= 8 && equalBytes(data, ProtocolDetector::kPgSslRequest, 8)) {
    r.protocol = ProtocolType::PostgreSQL;
    r.conclusive = true;
    r.rationale = "matched Postgres SSLRequest 0x00000008/0x04D2162F";
    return r;
  }

  // Rule 3: AMQP magic header "AMQP" 0x00 + 3 version bytes (8 bytes total).
  if (len >= 8 && startsWith(data, len, "AMQP")) {
    r.protocol = ProtocolType::AMQP;
    r.conclusive = true;
    r.rationale = "matched AMQP protocol header";
    return r;
  }

  // Rule 6/7: Plain-text command-oriented protocols.
  if (startsWith(data, len, "EHLO ") || startsWith(data, len, "HELO ")) {
    r.protocol = ProtocolType::SMTP;
    r.conclusive = true;
    r.rationale = "matched SMTP greeting verb";
    return r;
  }

  // IMAP: tagged command "<tag> CAPABILITY" / "<tag> STARTTLS".
  // Cheap heuristic: alnum tag (1..16 chars) + space + uppercase verb.
  if (len >= 6) {
    size_t i = 0;
    while (i < len && i < 16 &&
           ((data[i] >= 'a' && data[i] <= 'z') ||
            (data[i] >= 'A' && data[i] <= 'Z') ||
            (data[i] >= '0' && data[i] <= '9'))) {
      ++i;
    }
    if (i > 0 && i < len && data[i] == ' ') {
      const uint8_t* tail = data + i + 1;
      size_t tail_len = len - i - 1;
      if (startsWith(tail, tail_len, "CAPABILITY") ||
          startsWith(tail, tail_len, "STARTTLS") ||
          startsWith(tail, tail_len, "LOGIN") ||
          startsWith(tail, tail_len, "AUTHENTICATE")) {
        r.protocol = ProtocolType::IMAP;
        r.conclusive = true;
        r.rationale = "matched IMAP tagged command";
        return r;
      }
    }
  }

  // Rule 4: Redis RESP — starts with '*' followed by ASCII digit.
  if (len >= 4 && data[0] == '*' &&
      data[1] >= '0' && data[1] <= '9') {
    r.protocol = ProtocolType::Redis;
    r.conclusive = true;
    r.rationale = "matched RESP array preamble";
    return r;
  }

  // Rule 2: MySQL — extremely heuristic. Real detection requires a server
  // greeting, but an L4 sniffer at the gateway typically sees the *client*
  // side first. We flag MySQL only when the operator hints at it via
  // declared_protocol; here we expose a weak rule based on packet header
  // shape: 3-byte LE length 0..16384 followed by sequence id 0/1.
  if (len >= 5) {
    uint32_t pkt_len = static_cast<uint32_t>(data[0]) |
                       (static_cast<uint32_t>(data[1]) << 8) |
                       (static_cast<uint32_t>(data[2]) << 16);
    uint8_t seq = data[3];
    if (pkt_len > 0 && pkt_len < 16 * 1024 && seq <= 1) {
      // Soft positive — only if the next byte is a printable ASCII like
      // SSLRequest capability flags would NOT match (already returned).
      // Mark conclusive to avoid spinning, but with low-confidence rationale.
      r.protocol = ProtocolType::MySQL;
      r.conclusive = true;
      r.rationale = "weak match on MySQL packet header shape";
      return r;
    }
  }

  // Rule 5: Kafka — 4-byte BE length, 2-byte ApiKey (0..70 today).
  if (len >= 8) {
    uint32_t kafka_len = (static_cast<uint32_t>(data[0]) << 24) |
                         (static_cast<uint32_t>(data[1]) << 16) |
                         (static_cast<uint32_t>(data[2]) << 8) |
                         static_cast<uint32_t>(data[3]);
    uint16_t api_key = (static_cast<uint16_t>(data[4]) << 8) |
                       static_cast<uint16_t>(data[5]);
    if (kafka_len > 0 && kafka_len < 16 * 1024 * 1024 && api_key <= 70) {
      r.protocol = ProtocolType::Kafka;
      r.conclusive = true;
      r.rationale = "matched Kafka length+ApiKey shape";
      return r;
    }
  }

  // Otherwise: assume generic / TLS-from-byte-zero.
  r.protocol = ProtocolType::Generic;
  r.conclusive = (len >= 5);  // we have at least a TLS record header
  r.rationale = "no specific protocol matched";
  return r;
}

// Out-of-line definition of the static constexpr array (required pre-C++17
// linkers in some Bazel/Envoy builds).
constexpr uint8_t ProtocolDetector::kPgSslRequest[8];

}  // namespace TcpTunnel
}  // namespace QVeil
