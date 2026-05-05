// starttls_handler.cc — QVeil v0.3 Track D

#include "starttls_handler.h"

#include <algorithm>
#include <cstring>

namespace QVeil {
namespace TcpTunnel {

namespace {

bool startsWithIgnoreCase(const std::vector<uint8_t>& v, const char* lit) {
  size_t n = std::strlen(lit);
  if (v.size() < n) return false;
  for (size_t i = 0; i < n; ++i) {
    uint8_t a = v[i];
    uint8_t b = static_cast<uint8_t>(lit[i]);
    if (a >= 'a' && a <= 'z') a = static_cast<uint8_t>(a - 32);
    if (b >= 'a' && b <= 'z') b = static_cast<uint8_t>(b - 32);
    if (a != b) return false;
  }
  return true;
}

void drainFront(std::vector<uint8_t>& v, size_t n) {
  if (n >= v.size()) {
    v.clear();
    return;
  }
  v.erase(v.begin(), v.begin() + static_cast<std::ptrdiff_t>(n));
}

}  // namespace

StarttlsResult StarttlsHandler::handle(ProtocolType protocol,
                                       Envoy::Buffer::Instance& data) {
  // Materialize the buffer head into a vector for easier matching. We only
  // copy the first 256 bytes — every supported upgrade fits in that.
  size_t take = std::min<size_t>(data.length(), 256);
  std::vector<uint8_t> bytes(take);
  if (take > 0) {
    data.copyOut(0, take, bytes.data());
  }

  StarttlsResult result = handleBytes(protocol, bytes);
  if (result.status == StarttlsStatus::Upgraded) {
    // Drain the bytes the upgrade consumed (handleBytes mutated `bytes`).
    size_t consumed = take - bytes.size();
    if (consumed > 0) {
      data.drain(consumed);
    }
  }
  return result;
}

StarttlsResult StarttlsHandler::handleBytes(ProtocolType protocol,
                                            std::vector<uint8_t>& bytes) {
  switch (protocol) {
    case ProtocolType::PostgreSQL: return handlePostgres(bytes);
    case ProtocolType::MySQL:      return handleMySQL(bytes);
    case ProtocolType::SMTP:       return handleSMTP(bytes);
    case ProtocolType::IMAP:       return handleIMAP(bytes);
    default: {
      // Non-STARTTLS protocols never go through this handler.
      StarttlsResult r;
      r.status = StarttlsStatus::Reject;
      r.error = "STARTTLS not applicable for this protocol";
      return r;
    }
  }
}

// ─── PostgreSQL ──────────────────────────────────────────────────────────────

StarttlsResult StarttlsHandler::handlePostgres(std::vector<uint8_t>& bytes) {
  StarttlsResult r;
  if (bytes.size() < 8) {
    r.status = StarttlsStatus::NeedMoreData;
    return r;
  }
  // Exact match required: length=8, code=0x04D2162F (80877103 = "1234.5679").
  static const uint8_t kReq[8] = {
      0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F};
  if (std::memcmp(bytes.data(), kReq, 8) != 0) {
    r.status = StarttlsStatus::Reject;
    r.error = "not a Postgres SSLRequest";
    return r;
  }
  drainFront(bytes, 8);
  r.status = StarttlsStatus::Upgraded;
  // Single byte 'S' tells the client TLS handshake follows.
  r.reply_bytes = {'S'};
  return r;
}

// ─── MySQL ───────────────────────────────────────────────────────────────────

StarttlsResult StarttlsHandler::handleMySQL(std::vector<uint8_t>& bytes) {
  StarttlsResult r;
  // Expect the MySQL HandshakeResponse41 packet:
  //   [0..3] : packet header (3-byte little-endian length + 1-byte sequence)
  //   [4..7] : capability_flags (little endian, 32 bits)
  //   bit 11 (0x0800) is CLIENT_SSL.
  if (bytes.size() < 8) {
    r.status = StarttlsStatus::NeedMoreData;
    return r;
  }
  uint32_t cap = static_cast<uint32_t>(bytes[4]) |
                 (static_cast<uint32_t>(bytes[5]) << 8) |
                 (static_cast<uint32_t>(bytes[6]) << 16) |
                 (static_cast<uint32_t>(bytes[7]) << 24);
  static constexpr uint32_t CLIENT_SSL = 0x0800;
  if ((cap & CLIENT_SSL) == 0) {
    r.status = StarttlsStatus::Reject;
    r.error = "MySQL client did not advertise CLIENT_SSL capability";
    return r;
  }
  // MySQL upgrade has no explicit reply byte — server immediately starts
  // TLS handshake. Do not drain the packet header; the inner TLS socket
  // will see the ClientHello immediately after.
  r.status = StarttlsStatus::Upgraded;
  return r;
}

// ─── SMTP ────────────────────────────────────────────────────────────────────

StarttlsResult StarttlsHandler::handleSMTP(std::vector<uint8_t>& bytes) {
  StarttlsResult r;
  // Look for "STARTTLS\r\n" possibly preceded by EHLO line. Simpler: scan
  // for a line ending with "STARTTLS\r\n".
  for (size_t i = 0; i + 10 <= bytes.size(); ++i) {
    if (startsWithIgnoreCase(
            std::vector<uint8_t>(bytes.begin() + i, bytes.end()),
            "STARTTLS\r\n")) {
      drainFront(bytes, i + 10);
      r.status = StarttlsStatus::Upgraded;
      const char* reply = "220 2.0.0 Ready to start TLS\r\n";
      r.reply_bytes.assign(reply, reply + std::strlen(reply));
      return r;
    }
  }
  // If we have CRLF but no STARTTLS, reject.
  for (size_t i = 0; i + 2 <= bytes.size(); ++i) {
    if (bytes[i] == '\r' && bytes[i + 1] == '\n') {
      r.status = StarttlsStatus::Reject;
      r.error = "SMTP line ended without STARTTLS verb";
      return r;
    }
  }
  r.status = StarttlsStatus::NeedMoreData;
  return r;
}

// ─── IMAP ────────────────────────────────────────────────────────────────────

StarttlsResult StarttlsHandler::handleIMAP(std::vector<uint8_t>& bytes) {
  StarttlsResult r;
  // Format: "<tag> STARTTLS\r\n"
  // Capture the tag (alnum, up to 16 chars), require space, then verb.
  size_t i = 0;
  while (i < bytes.size() && i < 16 &&
         ((bytes[i] >= 'a' && bytes[i] <= 'z') ||
          (bytes[i] >= 'A' && bytes[i] <= 'Z') ||
          (bytes[i] >= '0' && bytes[i] <= '9'))) {
    ++i;
  }
  if (i == 0) {
    r.status = StarttlsStatus::Reject;
    r.error = "IMAP missing tag";
    return r;
  }
  if (i >= bytes.size()) {
    r.status = StarttlsStatus::NeedMoreData;
    return r;
  }
  if (bytes[i] != ' ') {
    r.status = StarttlsStatus::Reject;
    r.error = "IMAP malformed tag-verb separator";
    return r;
  }
  std::string tag(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(i));
  std::vector<uint8_t> tail(bytes.begin() + static_cast<std::ptrdiff_t>(i + 1),
                            bytes.end());
  if (!startsWithIgnoreCase(tail, "STARTTLS\r\n")) {
    if (tail.size() < 10) {
      r.status = StarttlsStatus::NeedMoreData;
      return r;
    }
    r.status = StarttlsStatus::Reject;
    r.error = "IMAP verb is not STARTTLS";
    return r;
  }
  drainFront(bytes, i + 1 + 10);
  r.status = StarttlsStatus::Upgraded;
  std::string reply = tag + " OK Begin TLS negotiation now\r\n";
  r.reply_bytes.assign(reply.begin(), reply.end());
  return r;
}

}  // namespace TcpTunnel
}  // namespace QVeil
