// ffi_bridge.h — C header for Rust pqc-primitives FFI bridge.
// Auto-generated counterpart of ffi_bridge.rs.
// Include this in filter.cc to call into the Rust library.

#pragma once

#include <cstddef>
#include <cstdint>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// ─── Memory Management ────────────────────────────────────────────────────────

/// Free a buffer allocated by the Rust pqc-primitives library.
void pqc_free_buffer(uint8_t* ptr, size_t len);

// ─── ML-KEM-768 ───────────────────────────────────────────────────────────────

/// C-compatible ML-KEM-768 keypair. Caller frees pk and sk via pqc_free_buffer.
typedef struct {
    uint8_t* pk;
    size_t   pk_len;
    uint8_t* sk;
    size_t   sk_len;
} PqcKemKeyPair;

/// C-compatible ML-KEM-768 encapsulation result.
typedef struct {
    uint8_t* ct;
    size_t   ct_len;
    uint8_t* ss;
    size_t   ss_len;
} PqcEncapResult;

/// C-compatible ML-KEM-768 decapsulation result.
typedef struct {
    uint8_t* ss;
    size_t   ss_len;
} PqcDecapResult;

/// Generate ML-KEM-768 keypair. Returns true on success.
bool pqc_mlkem768_keygen(PqcKemKeyPair* out);

/// Encapsulate to a public key. Returns true on success.
bool pqc_mlkem768_encap(const uint8_t* pk, size_t pk_len, PqcEncapResult* out);

/// Decapsulate a ciphertext. Returns true on success.
bool pqc_mlkem768_decap(
    const uint8_t* ct, size_t ct_len,
    const uint8_t* sk, size_t sk_len,
    PqcDecapResult* out);

/// Key size queries
size_t pqc_mlkem768_public_key_bytes(void);
size_t pqc_mlkem768_secret_key_bytes(void);
size_t pqc_mlkem768_ciphertext_bytes(void);
size_t pqc_mlkem768_shared_secret_bytes(void);

// ─── ML-DSA-65 ────────────────────────────────────────────────────────────────

/// C-compatible ML-DSA-65 keypair.
typedef struct {
    uint8_t* sk;
    size_t   sk_len;
    uint8_t* vk;
    size_t   vk_len;
} PqcDsaKeyPair;

/// C-compatible ML-DSA-65 signature result.
typedef struct {
    uint8_t* sig;
    size_t   sig_len;
} PqcSignResult;

/// Generate ML-DSA-65 keypair. Returns true on success.
bool pqc_mldsa65_keygen(PqcDsaKeyPair* out);

/// Sign a message with ML-DSA-65. Returns true on success.
bool pqc_mldsa65_sign(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sk,  size_t sk_len,
    PqcSignResult* out);

/// Verify an ML-DSA-65 signature. Returns 1=valid, 0=invalid, -1=error.
int pqc_mldsa65_verify(
    const uint8_t* msg, size_t msg_len,
    const uint8_t* sig, size_t sig_len,
    const uint8_t* vk,  size_t vk_len);

/// Key size queries
size_t pqc_mldsa65_signing_key_bytes(void);
size_t pqc_mldsa65_verify_key_bytes(void);
size_t pqc_mldsa65_signature_bytes(void);

#ifdef __cplusplus
}
#endif
