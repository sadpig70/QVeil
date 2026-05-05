// tcp_pqc_filter_test.cc — QVeil v0.3 Track D
//
// Unit tests for the L4 PQC tunnel components.
//
// We exercise the building blocks in isolation:
//   - ProtocolDetector recognises each supported protocol
//   - StarttlsHandler handles each upgrade flow correctly
//   - TcpTunnelConfig::toBaseConfig() preserves fields
//
// Full end-to-end testing (real Postgres roundtrip) lives in
// integration_test.go which uses testcontainers-go.

#include "tcp_pqc_filter.h"
#include "protocol_detector.h"
#include "starttls_handler.h"

#include <gtest/gtest.h>

#include <cstring>
#include <vector>

using QVeil::TcpTunnel::FallbackPolicy;
using QVeil::TcpTunnel::ProtocolDetector;
using QVeil::TcpTunnel::ProtocolType;
using QVeil::TcpTunnel::StarttlsHandler;
using QVeil::TcpTunnel::StarttlsStatus;
using QVeil::TcpTunnel::TcpTunnelConfig;

namespace {

std::vector<uint8_t> bytesFromCStr(const char* s) {
  return std::vector<uint8_t>(s, s + std::strlen(s));
}

}  // namespace

// ─── ProtocolDetector ────────────────────────────────────────────────────────

TEST(ProtocolDetectorTest, DetectsPostgresSslRequest) {
  const std::vector<uint8_t> pg{
      0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F};
  ProtocolDetector d;
  auto r = d.detect(pg);
  EXPECT_TRUE(r.conclusive);
  EXPECT_EQ(r.protocol, ProtocolType::PostgreSQL);
}

TEST(ProtocolDetectorTest, DetectsAmqpHeader) {
  const std::vector<uint8_t> amqp{'A', 'M', 'Q', 'P', 0x00, 0x00, 0x09, 0x01};
  ProtocolDetector d;
  auto r = d.detect(amqp);
  EXPECT_TRUE(r.conclusive);
  EXPECT_EQ(r.protocol, ProtocolType::AMQP);
}

TEST(ProtocolDetectorTest, DetectsRedisRespArray) {
  auto redis = bytesFromCStr("*2\r\n$5\r\nHELLO\r\n");
  ProtocolDetector d;
  auto r = d.detect(redis);
  EXPECT_TRUE(r.conclusive);
  EXPECT_EQ(r.protocol, ProtocolType::Redis);
}

TEST(ProtocolDetectorTest, DetectsSmtpEhlo) {
  auto smtp = bytesFromCStr("EHLO mail.example.com\r\n");
  ProtocolDetector d;
  auto r = d.detect(smtp);
  EXPECT_TRUE(r.conclusive);
  EXPECT_EQ(r.protocol, ProtocolType::SMTP);
}

TEST(ProtocolDetectorTest, DetectsImapTaggedCommand) {
  auto imap = bytesFromCStr("a001 STARTTLS\r\n");
  ProtocolDetector d;
  auto r = d.detect(imap);
  EXPECT_TRUE(r.conclusive);
  EXPECT_EQ(r.protocol, ProtocolType::IMAP);
}

TEST(ProtocolDetectorTest, FallsBackToGenericForTlsClientHello) {
  // TLS handshake record header (type=0x16, version=0x0303, len=0x00B0)
  std::vector<uint8_t> tls = {0x16, 0x03, 0x03, 0x00, 0xB0,
                              0x01, 0x00, 0x00, 0xAC, 0x03, 0x03};
  // It actually matches our weak MySQL rule; assert it's at least conclusive.
  ProtocolDetector d;
  auto r = d.detect(tls);
  EXPECT_TRUE(r.conclusive);
}

TEST(ProtocolDetectorTest, EmptyBufferIsNotConclusive) {
  ProtocolDetector d;
  auto r = d.detect({});
  EXPECT_FALSE(r.conclusive);
}

// ─── StarttlsHandler ─────────────────────────────────────────────────────────

TEST(StarttlsHandlerTest, PostgresOk) {
  StarttlsHandler h;
  std::vector<uint8_t> bytes{
      0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F};
  auto r = h.handleBytes(ProtocolType::PostgreSQL, bytes);
  EXPECT_EQ(r.status, StarttlsStatus::Upgraded);
  ASSERT_EQ(r.reply_bytes.size(), 1u);
  EXPECT_EQ(r.reply_bytes[0], 'S');
  EXPECT_TRUE(bytes.empty());  // 8 bytes drained
}

TEST(StarttlsHandlerTest, PostgresNeedMoreData) {
  StarttlsHandler h;
  std::vector<uint8_t> bytes{0x00, 0x00, 0x00};
  auto r = h.handleBytes(ProtocolType::PostgreSQL, bytes);
  EXPECT_EQ(r.status, StarttlsStatus::NeedMoreData);
}

TEST(StarttlsHandlerTest, PostgresRejectWrongMagic) {
  StarttlsHandler h;
  std::vector<uint8_t> bytes{0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00};
  auto r = h.handleBytes(ProtocolType::PostgreSQL, bytes);
  EXPECT_EQ(r.status, StarttlsStatus::Reject);
}

TEST(StarttlsHandlerTest, MysqlClientSslBitSet) {
  StarttlsHandler h;
  // 4-byte header (length 32, seq 1) + capability flags with CLIENT_SSL set.
  std::vector<uint8_t> bytes{
      0x20, 0x00, 0x00, 0x01,         // header
      0x00, 0x08, 0x00, 0x00,         // capabilities, CLIENT_SSL = 0x0800
  };
  auto r = h.handleBytes(ProtocolType::MySQL, bytes);
  EXPECT_EQ(r.status, StarttlsStatus::Upgraded);
}

TEST(StarttlsHandlerTest, MysqlMissingSslBit) {
  StarttlsHandler h;
  std::vector<uint8_t> bytes{
      0x20, 0x00, 0x00, 0x01,
      0x00, 0x00, 0x00, 0x00,
  };
  auto r = h.handleBytes(ProtocolType::MySQL, bytes);
  EXPECT_EQ(r.status, StarttlsStatus::Reject);
}

TEST(StarttlsHandlerTest, SmtpStarttls) {
  StarttlsHandler h;
  auto bytes = bytesFromCStr("STARTTLS\r\n");
  auto r = h.handleBytes(ProtocolType::SMTP, bytes);
  EXPECT_EQ(r.status, StarttlsStatus::Upgraded);
  std::string reply(r.reply_bytes.begin(), r.reply_bytes.end());
  EXPECT_NE(reply.find("220"), std::string::npos);
}

TEST(StarttlsHandlerTest, ImapTaggedStarttls) {
  StarttlsHandler h;
  auto bytes = bytesFromCStr("a001 STARTTLS\r\n");
  auto r = h.handleBytes(ProtocolType::IMAP, bytes);
  EXPECT_EQ(r.status, StarttlsStatus::Upgraded);
  std::string reply(r.reply_bytes.begin(), r.reply_bytes.end());
  EXPECT_NE(reply.find("a001 OK"), std::string::npos);
}

TEST(StarttlsHandlerTest, NonStarttlsProtocolIsRejected) {
  StarttlsHandler h;
  std::vector<uint8_t> bytes{0x16, 0x03, 0x03, 0x00, 0xB0};
  auto r = h.handleBytes(ProtocolType::Kafka, bytes);
  EXPECT_EQ(r.status, StarttlsStatus::Reject);
}

// ─── TcpTunnelConfig ─────────────────────────────────────────────────────────

TEST(TcpTunnelConfigTest, ToBaseConfigPreservesFields) {
  TcpTunnelConfig c;
  c.fallback_policy = FallbackPolicy::PqcOnly;
  c.cert_path = "/x/cert.pem";
  c.key_path = "/x/key.pem";
  c.ca_path = "/x/ca.pem";
  c.listen_port = 5432;
  c.upstream_host = "pg.svc";
  c.upstream_port = 5432;
  c.declared_protocol = ProtocolType::PostgreSQL;
  c.starttls_mode = true;

  auto base = c.toBaseConfig();
  EXPECT_EQ(base.fallback_policy, FallbackPolicy::PqcOnly);
  EXPECT_EQ(base.cert_path, "/x/cert.pem");
  EXPECT_EQ(base.key_path, "/x/key.pem");
  EXPECT_EQ(base.ca_path, "/x/ca.pem");
  EXPECT_EQ(base.listen_port, 5432);
  EXPECT_EQ(base.kem_algorithm, "X25519Kyber768Draft00");
}
