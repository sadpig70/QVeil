// cert_selector.cc — Implementation of DualCertSelector.
//
// QVeil v0.2 — Track A / Feature A1.

#include "cert_selector.h"

#include <algorithm>
#include <utility>

namespace QVeil {
namespace Filter {

namespace {

// Singleton "empty" chain returned when neither side has a usable cert.
// Returning a const reference avoids dangling references from temporaries.
const CertChain& EmptyChain() {
  static const CertChain* kEmpty = new CertChain{};
  return *kEmpty;
}

}  // namespace

DualCertSelector::DualCertSelector(CertChain rsa_chain, CertChain mldsa_chain)
    : rsa_chain_(std::move(rsa_chain)),
      mldsa_chain_(std::move(mldsa_chain)) {
  // Auto-fill labels if the caller did not.
  if (rsa_chain_.label.empty()) {
    rsa_chain_.label = "rsa-2048";
  }
  if (mldsa_chain_.label.empty()) {
    mldsa_chain_.label = "ml-dsa-65";
  }
  rsa_chain_.kind = CertChainKind::Rsa2048;
  mldsa_chain_.kind = CertChainKind::MlDsa65;
}

bool DualCertSelector::ClientSupportsMlDsa(
    const std::vector<uint16_t>& client_sig_algs) {
  return std::any_of(
      client_sig_algs.begin(), client_sig_algs.end(),
      [](uint16_t s) {
        return s == kSigSchemeMlDsa44 || s == kSigSchemeMlDsa65 ||
               s == kSigSchemeMlDsa87;
      });
}

const CertChain& DualCertSelector::SelectCert(
    const std::vector<uint16_t>& client_sig_algs) const {
  const bool wants_pqc = ClientSupportsMlDsa(client_sig_algs);

  // Rule 1: client advertised ML-DSA and we have an ML-DSA chain.
  if (wants_pqc && !mldsa_chain_.Empty()) {
    return mldsa_chain_;
  }

  // Rule 2: serve RSA if available.
  if (!rsa_chain_.Empty()) {
    return rsa_chain_;
  }

  // Rule 3: graceful degradation — return whatever non-empty chain we have.
  if (!mldsa_chain_.Empty()) {
    return mldsa_chain_;
  }

  return EmptyChain();
}

}  // namespace Filter
}  // namespace QVeil
