// cert_selector_test.cc — Unit tests for DualCertSelector.
//
// QVeil v0.2 — Track A / Feature A1.
//
// Uses GoogleTest. Build: see CMakeLists.txt in the parent hybrid-tls-filter/
// target; this file is intended to be added to the test_dual_cert binary.

#include "cert_selector.h"

#include <vector>

#include "gtest/gtest.h"

namespace QVeil {
namespace Filter {
namespace {

CertChain MakeRsa() {
  CertChain c;
  c.kind = CertChainKind::Rsa2048;
  c.cert_pem_path = "/etc/qveil/rsa.crt";
  c.key_pem_path = "/etc/qveil/rsa.key";
  c.label = "rsa-2048";
  return c;
}

CertChain MakeMlDsa() {
  CertChain c;
  c.kind = CertChainKind::MlDsa65;
  c.cert_pem_path = "/etc/qveil/mldsa65.crt";
  c.key_pem_path = "/etc/qveil/mldsa65.key";
  c.label = "ml-dsa-65";
  return c;
}

TEST(DualCertSelectorTest, ClientSupportsMlDsaDetectsMlDsa65) {
  std::vector<uint16_t> algs = {kSigSchemeRsaPssRsaeSha256, kSigSchemeMlDsa65};
  EXPECT_TRUE(DualCertSelector::ClientSupportsMlDsa(algs));
}

TEST(DualCertSelectorTest, ClientSupportsMlDsaDetectsMlDsa44) {
  std::vector<uint16_t> algs = {kSigSchemeMlDsa44};
  EXPECT_TRUE(DualCertSelector::ClientSupportsMlDsa(algs));
}

TEST(DualCertSelectorTest, ClientSupportsMlDsaDetectsMlDsa87) {
  std::vector<uint16_t> algs = {kSigSchemeMlDsa87};
  EXPECT_TRUE(DualCertSelector::ClientSupportsMlDsa(algs));
}

TEST(DualCertSelectorTest, ClientWithOnlyClassicalReturnsFalse) {
  std::vector<uint16_t> algs = {
      kSigSchemeRsaPkcs1Sha256,
      kSigSchemeRsaPssRsaeSha256,
      kSigSchemeEcdsaSecp256r1Sha256,
  };
  EXPECT_FALSE(DualCertSelector::ClientSupportsMlDsa(algs));
}

TEST(DualCertSelectorTest, EmptySigAlgsReturnsFalse) {
  std::vector<uint16_t> algs;
  EXPECT_FALSE(DualCertSelector::ClientSupportsMlDsa(algs));
}

TEST(DualCertSelectorTest, PqcClientGetsMlDsaChain) {
  DualCertSelector sel(MakeRsa(), MakeMlDsa());
  std::vector<uint16_t> algs = {kSigSchemeMlDsa65, kSigSchemeRsaPssRsaeSha256};
  const CertChain& picked = sel.SelectCert(algs);
  EXPECT_EQ(picked.kind, CertChainKind::MlDsa65);
  EXPECT_EQ(picked.label, "ml-dsa-65");
}

TEST(DualCertSelectorTest, ClassicalClientGetsRsaChain) {
  DualCertSelector sel(MakeRsa(), MakeMlDsa());
  std::vector<uint16_t> algs = {kSigSchemeRsaPssRsaeSha256,
                                kSigSchemeEcdsaSecp256r1Sha256};
  const CertChain& picked = sel.SelectCert(algs);
  EXPECT_EQ(picked.kind, CertChainKind::Rsa2048);
}

TEST(DualCertSelectorTest, PqcClientFallsBackToRsaIfMlDsaUnconfigured) {
  DualCertSelector sel(MakeRsa(), CertChain{});
  std::vector<uint16_t> algs = {kSigSchemeMlDsa65};
  const CertChain& picked = sel.SelectCert(algs);
  EXPECT_EQ(picked.kind, CertChainKind::Rsa2048);
}

TEST(DualCertSelectorTest, ClassicalClientUsesMlDsaIfRsaUnconfigured) {
  // Degenerate but supported — server is PQC-only.
  DualCertSelector sel(CertChain{}, MakeMlDsa());
  std::vector<uint16_t> algs = {kSigSchemeRsaPssRsaeSha256};
  const CertChain& picked = sel.SelectCert(algs);
  EXPECT_EQ(picked.kind, CertChainKind::MlDsa65);
}

TEST(DualCertSelectorTest, NoChainsConfiguredReturnsEmpty) {
  DualCertSelector sel(CertChain{}, CertChain{});
  std::vector<uint16_t> algs = {kSigSchemeMlDsa65};
  const CertChain& picked = sel.SelectCert(algs);
  EXPECT_TRUE(picked.Empty());
}

TEST(DualCertSelectorTest, AccessorsReturnConfiguredChains) {
  DualCertSelector sel(MakeRsa(), MakeMlDsa());
  EXPECT_EQ(sel.RsaChain().kind, CertChainKind::Rsa2048);
  EXPECT_EQ(sel.MlDsaChain().kind, CertChainKind::MlDsa65);
}

}  // namespace
}  // namespace Filter
}  // namespace QVeil
