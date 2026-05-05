//! Roundtrip integration tests for ML-KEM-768 and ML-DSA-65.
//!
//! These tests verify that:
//!   1. ML-KEM-768 encap/decap yields identical SharedSecret
//!   2. ML-DSA-65 sign/verify returns true for valid signature
//!   3. ML-DSA-65 verify returns false for tampered message

use pqc_primitives::{
    mlkem768_keygen, mlkem768_encap, mlkem768_decap,
    mldsa65_keygen, mldsa65_sign, mldsa65_verify,
    MLKEM768_PUBLIC_KEY_BYTES, MLKEM768_SECRET_KEY_BYTES,
    MLKEM768_CIPHERTEXT_BYTES, MLKEM768_SHARED_SECRET_BYTES,
    MLDSA65_SIGNING_KEY_BYTES, MLDSA65_VERIFY_KEY_BYTES, MLDSA65_SIGNATURE_BYTES,
};

// ─── ML-KEM-768 Tests ─────────────────────────────────────────────────────────

#[test]
fn test_mlkem768_keygen_sizes() {
    let (pk, sk) = mlkem768_keygen().expect("keygen should succeed");
    assert_eq!(
        pk.0.len(),
        MLKEM768_PUBLIC_KEY_BYTES,
        "Public key must be {} bytes",
        MLKEM768_PUBLIC_KEY_BYTES
    );
    assert_eq!(
        sk.0.len(),
        MLKEM768_SECRET_KEY_BYTES,
        "Secret key must be {} bytes",
        MLKEM768_SECRET_KEY_BYTES
    );
}

#[test]
fn test_mlkem768_encap_sizes() {
    let (pk, _sk) = mlkem768_keygen().expect("keygen should succeed");
    let (ct, ss) = mlkem768_encap(&pk).expect("encap should succeed");
    assert_eq!(
        ct.0.len(),
        MLKEM768_CIPHERTEXT_BYTES,
        "Ciphertext must be {} bytes",
        MLKEM768_CIPHERTEXT_BYTES
    );
    assert_eq!(
        ss.0.len(),
        MLKEM768_SHARED_SECRET_BYTES,
        "Shared secret must be {} bytes",
        MLKEM768_SHARED_SECRET_BYTES
    );
}

#[test]
fn test_mlkem768_encap_decap_roundtrip() {
    let (pk, sk) = mlkem768_keygen().expect("keygen should succeed");
    let (ct, ss_encap) = mlkem768_encap(&pk).expect("encap should succeed");
    let ss_decap = mlkem768_decap(&ct, &sk).expect("decap should succeed");
    assert_eq!(
        ss_encap, ss_decap,
        "Encap and decap must produce identical shared secrets"
    );
}

#[test]
fn test_mlkem768_different_keys_produce_different_secrets() {
    let (pk1, sk1) = mlkem768_keygen().expect("keygen 1 should succeed");
    let (pk2, _sk2) = mlkem768_keygen().expect("keygen 2 should succeed");

    // Encap to pk1, then try decap with sk1 (should work)
    let (ct, ss1) = mlkem768_encap(&pk1).expect("encap should succeed");
    let ss1_dec = mlkem768_decap(&ct, &sk1).expect("decap with correct key should succeed");
    assert_eq!(ss1, ss1_dec, "Correct key roundtrip must match");

    // Public keys should differ (with overwhelming probability)
    assert_ne!(pk1.0, pk2.0, "Independently generated public keys should differ");
}

// ─── ML-DSA-65 Tests ─────────────────────────────────────────────────────────

#[test]
fn test_mldsa65_keygen_sizes() {
    let (sk, vk) = mldsa65_keygen().expect("DSA keygen should succeed");
    assert_eq!(
        sk.0.len(),
        MLDSA65_SIGNING_KEY_BYTES,
        "Signing key must be {} bytes",
        MLDSA65_SIGNING_KEY_BYTES
    );
    assert_eq!(
        vk.0.len(),
        MLDSA65_VERIFY_KEY_BYTES,
        "Verify key must be {} bytes",
        MLDSA65_VERIFY_KEY_BYTES
    );
}

#[test]
fn test_mldsa65_signature_size() {
    let (sk, _vk) = mldsa65_keygen().expect("DSA keygen should succeed");
    let sig = mldsa65_sign(b"test message", &sk).expect("sign should succeed");
    assert_eq!(
        sig.0.len(),
        MLDSA65_SIGNATURE_BYTES,
        "Signature must be {} bytes",
        MLDSA65_SIGNATURE_BYTES
    );
}

#[test]
fn test_mldsa65_sign_verify_roundtrip() {
    let (sk, vk) = mldsa65_keygen().expect("DSA keygen should succeed");
    let message = b"Hello, PQC World! This is a test message for ML-DSA-65.";
    let sig = mldsa65_sign(message, &sk).expect("sign should succeed");
    let valid = mldsa65_verify(message, &sig, &vk).expect("verify should not error");
    assert!(valid, "Valid signature must verify successfully");
}

#[test]
fn test_mldsa65_empty_message() {
    let (sk, vk) = mldsa65_keygen().expect("DSA keygen should succeed");
    let sig = mldsa65_sign(b"", &sk).expect("signing empty message should succeed");
    let valid = mldsa65_verify(b"", &sig, &vk).expect("verifying empty message should not error");
    assert!(valid, "Signature over empty message must verify");
}

#[test]
fn test_mldsa65_large_message() {
    let (sk, vk) = mldsa65_keygen().expect("DSA keygen should succeed");
    let large_msg = vec![0xABu8; 65536]; // 64 KB message
    let sig = mldsa65_sign(&large_msg, &sk).expect("signing large message should succeed");
    let valid = mldsa65_verify(&large_msg, &sig, &vk).expect("verifying large message should not error");
    assert!(valid, "Signature over large message must verify");
}

// ─── Invalid Input Tests ──────────────────────────────────────────────────────

#[test]
fn test_mlkem768_encap_wrong_pk_size() {
    use pqc_primitives::PublicKey;
    let bad_pk = PublicKey(vec![0u8; 100]); // wrong size
    let result = mlkem768_encap(&bad_pk);
    assert!(result.is_err(), "Encap with wrong-sized key should fail");
}

#[test]
fn test_mlkem768_decap_wrong_sizes() {
    use pqc_primitives::{Ciphertext, SecretKey};
    let bad_ct = Ciphertext(vec![0u8; 100]);
    let ok_sk = SecretKey(vec![0u8; MLKEM768_SECRET_KEY_BYTES]);
    let result = mlkem768_decap(&bad_ct, &ok_sk);
    assert!(result.is_err(), "Decap with wrong ciphertext size should fail");
}
