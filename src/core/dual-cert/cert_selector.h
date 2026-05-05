// cert_selector.h — Dual-certificate selection for hybrid PQC TLS handshake.
//
// QVeil v0.2 — Track A / Feature A1.
//
// Selects which X.509 certificate chain to present in the ServerHello based on
// the client's signature_algorithms extension (RFC 8446 Section 4.2.3).
// Supports concurrently serving an RSA-2048 chain (for legacy clients) and an
// ML-DSA-65 chain (FIPS 204) for PQC-aware clients.

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace QVeil {
namespace Filter {

// SignatureScheme IANA codepoints (TLS 1.3, RFC 8446 + draft-ietf-tls-mldsa).
//
// Classical:
//   rsa_pkcs1_sha256       = 0x0401
//   rsa_pss_rsae_sha256    = 0x0804
//   ecdsa_secp256r1_sha256 = 0x0403
//
// PQC (FIPS 204 — ML-DSA, draft-ietf-tls-mldsa-00):
//   ml_dsa_44 = 0x0903
//   ml_dsa_65 = 0x0904
//   ml_dsa_87 = 0x0905
constexpr uint16_t kSigSchemeMlDsa44 = 0x0903;
constexpr uint16_t kSigSchemeMlDsa65 = 0x0904;
constexpr uint16_t kSigSchemeMlDsa87 = 0x0905;

constexpr uint16_t kSigSchemeRsaPkcs1Sha256 = 0x0401;
constexpr uint16_t kSigSchemeRsaPssRsaeSha256 = 0x0804;
constexpr uint16_t kSigSchemeEcdsaSecp256r1Sha256 = 0x0403;

// CertChainKind tags the algorithm family of a CertChain.
enum class CertChainKind {
  Rsa2048,
  MlDsa65,
};

// CertChain holds a PEM-encoded certificate chain plus its private key path.
// Note: the key material is referenced by path; the actual loading is handled
// by the Envoy SSL context (BoringSSL/OpenSSL) elsewhere in the filter.
struct CertChain {
  CertChainKind kind = CertChainKind::Rsa2048;
  std::string cert_pem_path;
  std::string key_pem_path;
  // Human-readable label, e.g. "rsa-2048" or "ml-dsa-65". Surfaced in metrics.
  std::string label;

  // Empty() returns true if the chain has not been configured.
  bool Empty() const { return cert_pem_path.empty() || key_pem_path.empty(); }
};

// DualCertSelector picks a CertChain based on the client's advertised
// signature_algorithms list. Thread-safe after construction (read-only state).
class DualCertSelector {
 public:
  DualCertSelector(CertChain rsa_chain, CertChain mldsa_chain);

  // SelectCert chooses the chain to serve to a client. The decision rule is:
  //
  //   1. If the ML-DSA chain is configured AND the client advertises any of
  //      ml_dsa_{44,65,87}, return the ML-DSA chain.
  //   2. Otherwise, if the RSA chain is configured, return the RSA chain.
  //   3. Otherwise, return whichever non-empty chain exists (graceful
  //      degradation), preferring ML-DSA.
  //
  // The input is the raw IANA codepoint list as parsed from the client's
  // signature_algorithms extension. Order is preserved but not used for
  // priority — server policy wins.
  const CertChain& SelectCert(
      const std::vector<uint16_t>& client_sig_algs) const;

  // ClientSupportsMlDsa returns true if any ML-DSA codepoint is present.
  static bool ClientSupportsMlDsa(
      const std::vector<uint16_t>& client_sig_algs);

  // Accessors (mainly for tests and metrics).
  const CertChain& RsaChain() const { return rsa_chain_; }
  const CertChain& MlDsaChain() const { return mldsa_chain_; }

 private:
  CertChain rsa_chain_;
  CertChain mldsa_chain_;
};

}  // namespace Filter
}  // namespace QVeil
