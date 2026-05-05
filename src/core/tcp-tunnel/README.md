# QVeil — TCP Tunnel (L4 PQC Filter)

QVeil v0.3 Track D introduces an Envoy **L4 (network) filter** that performs a
post-quantum hybrid TLS handshake on a raw TCP byte stream. This unlocks
PQC for protocols that the existing L7 HTTP filter cannot handle —
PostgreSQL, MySQL, Redis, Kafka, RabbitMQ, SMTP, IMAP, and any future
non-HTTP TLS protocol.

## How it relates to the L7 HTTP filter

| Aspect              | `src/core/hybrid-tls-filter` (L7)         | `src/core/tcp-tunnel` (L4)              |
| ------------------- | ----------------------------------------- | --------------------------------------- |
| Envoy filter type   | `Network::TransportSocket` for HTTPS      | `Network::Filter` for TCP listener      |
| Operates on         | HTTP/2 streams                            | Raw TCP bytes                           |
| Protocol awareness  | HTTP semantics (paths, headers)           | First-bytes sniff + STARTTLS upgrade    |
| Suitable for        | REST/gRPC/HTTP backends                   | Postgres, MySQL, Redis, Kafka, AMQP, …  |

Both filters share the same `HybridKexEngine` for X25519 + ML-KEM-768 KEM
(IETF `draft-tls-westerbaan-xyber768d00`, group `0x6399`). They can run on
the **same Envoy instance** — typically as separate listeners with separate
filter chains. There is no conflict because each filter chain is selected
by transport (TCP vs HTTPS) and listener address.

## Protocol Support Matrix

| Protocol     | Detection                                   | Upgrade Style       | STARTTLS Reply           | Status |
| ------------ | ------------------------------------------- | ------------------- | ------------------------ | ------ |
| PostgreSQL   | `0x00000008 0x04D2162F` (SSLRequest)        | Plaintext upgrade   | `'S'` (1 byte)           | GA     |
| MySQL        | HandshakeResponse41 + CLIENT_SSL bit (0x0800) | Plaintext upgrade | none (immediate TLS)     | GA     |
| Redis        | `*<n>\r\n` RESP preamble                    | TLS from byte 0     | n/a                      | GA     |
| Kafka        | `len(BE32) + ApiKey(BE16)` shape            | TLS from byte 0     | n/a                      | GA     |
| AMQP / RabbitMQ | `"AMQP"` magic header                    | TLS from byte 0     | n/a                      | GA     |
| SMTP         | `EHLO ` / `HELO ` greeting                  | Plaintext upgrade   | `220 2.0.0 Ready ...\r\n`| Beta   |
| IMAP         | tagged ` STARTTLS\r\n`                      | Plaintext upgrade   | `<tag> OK Begin ...\r\n` | Beta   |
| Generic      | fallback                                    | TLS from byte 0     | n/a                      | GA     |

## Components

```
src/core/tcp-tunnel/
├── tcp_pqc_filter.{h,cc}      Envoy Network::Filter implementation
├── protocol_detector.{h,cc}   First-bytes protocol sniffer
├── starttls_handler.{h,cc}    Per-protocol upgrade handler
├── tcp_config.go              Go config loader + Envoy bootstrap renderer
├── tcp_config_test.go         Unit tests for config validation
├── tcp_pqc_filter_test.cc     C++ unit tests (gtest)
├── integration_test.go        End-to-end test using testcontainers-go
├── BUILD                      Bazel build rules
├── CMakeLists.txt             Alternative CMake build
└── README.md                  this file
```

## Build

### Bazel

```bash
bazel build //src/core/tcp-tunnel:tcp_pqc_filter.so
bazel test  //src/core/tcp-tunnel:tcp_pqc_filter_test
```

### CMake

```bash
cmake -S src/core/tcp-tunnel -B build/tcp-tunnel
cmake --build build/tcp-tunnel -j
```

### Go (config + integration)

```bash
go test ./src/core/tcp-tunnel/...                    # unit tests
go test -tags=integration ./src/core/tcp-tunnel/...  # full e2e (requires Docker)
```

## Deployment patterns

1. **Sidecar in the data pod** — for in-cluster mTLS to a managed database.
2. **Centralized tunnel deployment** — one tunnel per logical database fleet.
3. **Edge tunnel** — terminate PQC TLS at the cluster ingress, plain TCP
   inside the cluster (use only when the cluster network is itself trusted).

See [`docs/tcp-tunnel-deployment.md`](../../../docs/tcp-tunnel-deployment.md)
for full operator-facing guidance.

## Limitations

- Protocols that mix encrypted and plaintext frames inside one connection
  (some legacy LDAP variants) are not supported.
- The protocol detector is **best-effort**. When in doubt, set
  `spec.protocol` explicitly on the `PqcTcpTunnel` CR.
- This filter does not yet support session resumption tickets across Envoy
  pod restarts; each new connection performs a full hybrid KEM.
