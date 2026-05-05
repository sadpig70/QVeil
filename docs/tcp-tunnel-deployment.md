# QVeil TCP Tunnel — Deployment Guide

> Operator-facing reference for QVeil v0.3 Track D (`src/core/tcp-tunnel`).
> Audience: SREs, platform engineers, security teams running QVeil in
> Kubernetes.

---

## 1. What this is and when to use it

QVeil's **L4 (TCP) PQC tunnel** is an Envoy network filter that performs a
hybrid `X25519 + ML-KEM-768` TLS handshake on a raw TCP connection,
regardless of the upper-layer protocol. Use it when:

- You need PQC protection for a **non-HTTP** TLS protocol (PostgreSQL,
  MySQL, Redis, Kafka, RabbitMQ, SMTP, IMAP, ...).
- The application can **upgrade plaintext to TLS** (`STARTTLS`-style) but
  the application code itself cannot be modified to speak hybrid KEM.
- You want **PQC and classical TLS to coexist** during the harvest-now-
  decrypt-later transition window.

If your traffic is HTTP/HTTPS, use the existing **L7 filter** at
`src/core/hybrid-tls-filter` instead.

---

## 2. Architecture

### TCP tunnel vs HTTP sidecar

```
                   ┌──────────────────────────────────────────────┐
                   │              Envoy proxy pod                 │
                   │                                              │
   HTTPS client ──►│ Listener :443  ▶ HTTP CM ▶ pqc_filter (L7) ──┼──► HTTP backend
                   │                                              │
   Postgres   ───► │ Listener :5432 ▶ tcp_pqc_filter (L4) ▶ tcp ──┼──► Postgres primary
                   │                  └─ STARTTLS handler         │
                   │                  └─ HybridKexEngine (shared) │
                   └──────────────────────────────────────────────┘
```

Both filter chains live in the **same Envoy binary** under different
listeners. They share `HybridKexEngine` (X25519 + ML-KEM-768) but have
independent listener addresses, ports, and TLS material — there is no
conflict.

### State machine inside `tcp_pqc_filter`

```
       ┌──────┐  bytes  ┌────────────┐  detect  ┌──────────────────┐
       │ Init │────────►│ Detecting  │─────────►│ StarttlsNegotiating│
       └──────┘         └────────────┘          └─────────┬─────────┘
                                                          │ upgrade ok
                                                          ▼
                                                ┌────────────────────┐
                                                │   TlsHandshaking    │
                                                │ HybridKexEngine.    │
                                                │ ServerKeyExchange() │
                                                └─────────┬──────────┘
                                                          │
                                                          ▼
                                                  ┌──────────────┐
                                                  │ Established  │
                                                  └──────────────┘
```

For TLS-from-byte-zero protocols (Redis, Kafka, AMQP) the `Detecting`
phase transitions directly to `TlsHandshaking`.

---

## 3. Per-protocol setup

### 3.1 PostgreSQL

```yaml
apiVersion: pqc.io/v1alpha1
kind: PqcTcpTunnel
metadata:
  name: postgres-tunnel
  namespace: production
spec:
  protocol: postgresql
  listen:
    port: 5432
  upstream:
    host: postgres-primary.production.svc
    port: 5432
  tls:
    fallbackPolicy: hybrid
    clientCertRequired: true
    certManagerRef:
      name: postgres-pqc-cert
```

Client connection string:

```
host=postgres-tunnel-svc.production.svc port=5432 sslmode=require
```

The tunnel handles the `0x00000008 0x04D2162F` SSLRequest, replies `'S'`,
then performs the hybrid TLS handshake.

### 3.2 MySQL

```yaml
spec:
  protocol: mysql
  listen: { port: 3306 }
  upstream: { host: mysql-primary.production.svc, port: 3306 }
  tls: { fallbackPolicy: hybrid }
```

Client must set `--ssl-mode=REQUIRED`. The tunnel detects the
`CLIENT_SSL` bit (0x0800) in the HandshakeResponse41 packet and proceeds
with TLS.

### 3.3 Redis

```yaml
spec:
  protocol: redis
  listen: { port: 6379 }
  upstream: { host: redis-master.cache.svc, port: 6379 }
  tls: { fallbackPolicy: hybrid }
```

Use Redis built with `--tls-port` on the upstream, OR enable in-cluster
TLS at the tunnel and run plaintext to the upstream (only when the cluster
network is trusted). Client examples:

```
redis-cli --tls --cacert /etc/pqc/ca.crt -h redis-tunnel-svc -p 6379
```

### 3.4 Kafka

```yaml
spec:
  protocol: kafka
  listen: { port: 9093 }
  upstream: { host: kafka-bootstrap.streaming.svc, port: 9093 }
  tls: { fallbackPolicy: hybrid }
  replicas: 3
```

Producer/consumer config:

```
security.protocol=SSL
ssl.truststore.location=/etc/pqc/truststore.jks
bootstrap.servers=kafka-tunnel-svc.streaming.svc:9093
```

### 3.5 RabbitMQ (AMQP)

```yaml
spec:
  protocol: amqp
  listen: { port: 5671 }
  upstream: { host: rabbit-cluster.mq.svc, port: 5671 }
  tls: { fallbackPolicy: hybrid }
```

Connection URL:

```
amqps://user:pass@rabbit-tunnel-svc.mq.svc:5671/
```

---

## 4. Performance considerations

| Cost source                | Magnitude on commodity hardware       |
| -------------------------- | -------------------------------------- |
| Hybrid KEM keygen (ML-KEM-768) | ~ 30 µs                            |
| Hybrid KEM encap (server side) | ~ 50 µs                            |
| X25519 ECDH                 | ~ 20 µs                                |
| Protocol detection (64 B sniff) | < 1 µs                            |
| STARTTLS round-trip overhead | 1 RTT (Postgres/SMTP/IMAP)            |

Aggregate handshake overhead is dominated by **2 × RTT** plus ML-KEM-768
crypto. Steady-state throughput is identical to a classical-TLS Envoy
deployment because only the handshake uses PQC primitives.

Protocol detection only runs on the first 64 bytes of each connection and
adds **negligible latency** (single-digit microseconds).

---

## 5. Operational concerns

### 5.1 Health

- Envoy admin: `:9901/ready`, `:9901/stats?filter=qveil_tcp_tunnel`
- Key counters:
  - `qveil_tcp_tunnel.connections_total`
  - `qveil_tcp_tunnel.handshakes_ok`
  - `qveil_tcp_tunnel.handshakes_failed`
  - `qveil_tcp_tunnel.pqc_negotiated`
  - `qveil_tcp_tunnel.classical_fallback`
  - `qveil_tcp_tunnel.starttls_upgrades`

### 5.2 Certificates

`certManagerRef` points at a cert-manager `Certificate` resource. Rotation
is handled by cert-manager itself; Envoy reloads the `tls-certs` Secret
volume on each rotation through the operator's reconciler.

### 5.3 mTLS

Set `tls.clientCertRequired: true` and supply a `ca_path` (via the
operator-generated bootstrap) to pin client certificates.

---

## 6. Limitations

- **Mixed-frame protocols** (e.g. some LDAP variants that interleave
  cleartext and ciphertext frames) are not supported. Use a dedicated
  protocol-aware gateway instead.
- **Session resumption** across Envoy pod restarts is not yet supported;
  every new connection performs a full hybrid KEM. Acceptable for
  database/MQ workloads which keep long-lived connections.
- **Protocol detection is heuristic.** Always set `spec.protocol`
  explicitly when you know the upstream — this also lets the tunnel skip
  the sniff phase entirely.
- **Path MTU**: ML-KEM-768 ciphertext is 1088 B and the public key is
  1184 B. The TLS ClientHello may exceed the typical 1500-byte MTU and
  fragment. This is normal but can interact poorly with stateful network
  middleboxes (legacy load balancers).

---

## 7. Troubleshooting

| Symptom                                | Likely cause / fix                          |
| -------------------------------------- | ------------------------------------------- |
| `handshakes_failed` is high            | `liboqs` not loaded — check pod startup log |
| `classical_fallback` > 0 unexpectedly  | Client lacks group 0x6399 support           |
| Postgres client hangs after `SSLRequest` | Wrong `protocol:`; should be `postgresql`  |
| `failure_reason: first record is not a TLS handshake` | Client not actually using TLS, or `sslmode=disable` |
| MTU-related stalls during ClientHello   | Enable PMTUD or reduce upstream MSS          |

For deeper diagnostics, set `--component-log-level filter:debug` on the
tunnel Deployment and inspect the `[qveil-tcp-tunnel]` log lines.
