// namespace_bridge.h — QVeil namespace alias header
//
// Historical context: v0.1 used the namespace `PqcGateway::Filter`.
// v0.2/v0.3 components were authored under the canonical `QVeil::*` namespace
// (matching the product name finalized after v0.1 implementation).
//
// This header provides namespace aliases so v0.2/v0.3 components can wire
// against the v0.1 `PqcGateway::Filter::HybridKexEngine` without renaming
// the original sources.
//
// Include this header before any cross-component header that mixes the two
// namespaces (e.g., when dual-cert/cert_selector.h needs to reference a type
// from hybrid-tls-filter/filter.h, or when tcp-tunnel uses HybridKexEngine).
//
// Long-term plan (v0.4): rename `PqcGateway` → `QVeil` across the v0.1
// sources and remove this bridge.

#pragma once

// Forward-declare the legacy namespace and bring it into the canonical name.
namespace PqcGateway {
namespace Filter {
class HybridKexEngine;
class PqcFilterConfig;
class PqcTransportSocket;
class PqcTransportSocketFactory;
}  // namespace Filter
}  // namespace PqcGateway

namespace QVeil {

// Alias: QVeil::LegacyFilter == PqcGateway::Filter
namespace LegacyFilter = ::PqcGateway::Filter;

// Re-export legacy types under canonical names so v0.2/v0.3 code can write
// `QVeil::HybridKexEngine` regardless of which namespace defined it.
namespace Filter {
using HybridKexEngine          = ::PqcGateway::Filter::HybridKexEngine;
using PqcFilterConfig          = ::PqcGateway::Filter::PqcFilterConfig;
using PqcTransportSocket       = ::PqcGateway::Filter::PqcTransportSocket;
using PqcTransportSocketFactory = ::PqcGateway::Filter::PqcTransportSocketFactory;
}  // namespace Filter

}  // namespace QVeil
