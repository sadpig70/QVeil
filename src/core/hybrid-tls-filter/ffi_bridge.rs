// ffi_bridge.rs — C-compatible FFI bridge from HybridTlsFilter (C++) to pqc-primitives (Rust).
//
// This module re-exports the C FFI functions from pqc-primitives with additional
// wrappers suitable for the Envoy filter's usage patterns.
//
// The C++ filter includes `ffi_bridge.h` (generated from this file's exports)
// and links against the Rust crate's cdylib output: libpqc_primitives.so

use std::slice;

// Re-use types from the parent crate
use pqc_primitives::{
    mlkem768_keygen, mlkem768_encap, mlkem768_decap,
    mldsa65_keygen, mldsa65_sign, mldsa65_verify,
    PublicKey, SecretKey, Ciphertext,
    MLKEM768_PUBLIC_KEY_BYTES, MLKEM768_SECRET_KEY_BYTES,
    MLKEM768_CIPHERTEXT_BYTES, MLKEM768_SHARED_SECRET_BYTES,
    MLDSA65_SIGNING_KEY_BYTES, MLDSA65_VERIFY_KEY_BYTES, MLDSA65_SIGNATURE_BYTES,
};

// ─── C ABI Structs ────────────────────────────────────────────────────────────

/// C-compatible ML-KEM-768 keypair result.
/// Caller must free `pk` and `sk` using `pqc_free_buffer`.
#[repr(C)]
pub struct PqcKemKeyPair {
    pub pk: *mut u8,
    pub pk_len: usize,
    pub sk: *mut u8,
    pub sk_len: usize,
}

/// C-compatible ML-KEM-768 encapsulation result.
/// Caller must free `ct` and `ss` using `pqc_free_buffer`.
#[repr(C)]
pub struct PqcEncapResult {
    pub ct: *mut u8,
    pub ct_len: usize,
    pub ss: *mut u8,
    pub ss_len: usize,
}

/// C-compatible ML-KEM-768 decapsulation result.
/// Caller must free `ss` using `pqc_free_buffer`.
#[repr(C)]
pub struct PqcDecapResult {
    pub ss: *mut u8,
    pub ss_len: usize,
}

/// C-compatible ML-DSA-65 keypair result.
#[repr(C)]
pub struct PqcDsaKeyPair {
    pub sk: *mut u8,
    pub sk_len: usize,
    pub vk: *mut u8,
    pub vk_len: usize,
}

/// C-compatible ML-DSA-65 signature result.
#[repr(C)]
pub struct PqcSignResult {
    pub sig: *mut u8,
    pub sig_len: usize,
}

// ─── Memory Management ────────────────────────────────────────────────────────

/// Free a buffer previously allocated by this library.
///
/// # Safety
/// `ptr` must be a pointer previously returned by this library,
/// and `len` must match the reported length.
#[no_mangle]
pub unsafe extern "C" fn pqc_free_buffer(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = Box::from_raw(slice::from_raw_parts_mut(ptr, len));
    }
}

// ─── ML-KEM-768 FFI ───────────────────────────────────────────────────────────

/// Generate an ML-KEM-768 keypair.
///
/// On success: fills `out` with allocated pk/sk buffers and returns true.
/// On failure: returns false and leaves `out` zeroed.
///
/// Caller must call `pqc_free_buffer(out.pk, out.pk_len)` and
/// `pqc_free_buffer(out.sk, out.sk_len)` after use.
///
/// # Safety
/// `out` must be a valid non-null pointer to a `PqcKemKeyPair`.
#[no_mangle]
pub unsafe extern "C" fn pqc_mlkem768_keygen(out: *mut PqcKemKeyPair) -> bool {
    if out.is_null() {
        return false;
    }
    match mlkem768_keygen() {
        Ok((pk, sk)) => {
            let pk_vec = pk.0.into_boxed_slice();
            let sk_vec = sk.0.into_boxed_slice();
            let pk_len = pk_vec.len();
            let sk_len = sk_vec.len();
            let pk_ptr = Box::into_raw(pk_vec) as *mut u8;
            let sk_ptr = Box::into_raw(sk_vec) as *mut u8;
            (*out).pk = pk_ptr;
            (*out).pk_len = pk_len;
            (*out).sk = sk_ptr;
            (*out).sk_len = sk_len;
            true
        }
        Err(_) => false,
    }
}

/// Encapsulate to an ML-KEM-768 public key.
///
/// `pk_bytes` must point to `pk_len` bytes of a valid ML-KEM-768 public key (1184 bytes).
/// On success: fills `out` with allocated ct/ss buffers and returns true.
///
/// # Safety
/// `pk_bytes` must be valid for `pk_len` bytes.
/// `out` must be a valid non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn pqc_mlkem768_encap(
    pk_bytes: *const u8,
    pk_len: usize,
    out: *mut PqcEncapResult,
) -> bool {
    if pk_bytes.is_null() || out.is_null() {
        return false;
    }
    if pk_len != MLKEM768_PUBLIC_KEY_BYTES {
        return false;
    }
    let pk_slice = slice::from_raw_parts(pk_bytes, pk_len);
    let pk = PublicKey(pk_slice.to_vec());

    match mlkem768_encap(&pk) {
        Ok((ct, ss)) => {
            let ct_vec = ct.0.into_boxed_slice();
            let ss_vec = ss.0.into_boxed_slice();
            let ct_len = ct_vec.len();
            let ss_len = ss_vec.len();
            (*out).ct = Box::into_raw(ct_vec) as *mut u8;
            (*out).ct_len = ct_len;
            (*out).ss = Box::into_raw(ss_vec) as *mut u8;
            (*out).ss_len = ss_len;
            true
        }
        Err(_) => false,
    }
}

/// Decapsulate an ML-KEM-768 ciphertext using the secret key.
///
/// # Safety
/// All pointer arguments must be valid and non-null.
#[no_mangle]
pub unsafe extern "C" fn pqc_mlkem768_decap(
    ct_bytes: *const u8,
    ct_len: usize,
    sk_bytes: *const u8,
    sk_len: usize,
    out: *mut PqcDecapResult,
) -> bool {
    if ct_bytes.is_null() || sk_bytes.is_null() || out.is_null() {
        return false;
    }
    if ct_len != MLKEM768_CIPHERTEXT_BYTES || sk_len != MLKEM768_SECRET_KEY_BYTES {
        return false;
    }
    let ct = Ciphertext(slice::from_raw_parts(ct_bytes, ct_len).to_vec());
    let sk = SecretKey(slice::from_raw_parts(sk_bytes, sk_len).to_vec());

    match mlkem768_decap(&ct, &sk) {
        Ok(ss) => {
            let ss_vec = ss.0.into_boxed_slice();
            let ss_len = ss_vec.len();
            (*out).ss = Box::into_raw(ss_vec) as *mut u8;
            (*out).ss_len = ss_len;
            true
        }
        Err(_) => false,
    }
}

// ─── ML-DSA-65 FFI ────────────────────────────────────────────────────────────

/// Generate an ML-DSA-65 signing keypair.
///
/// # Safety
/// `out` must be a valid non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn pqc_mldsa65_keygen(out: *mut PqcDsaKeyPair) -> bool {
    if out.is_null() {
        return false;
    }
    match mldsa65_keygen() {
        Ok((sk, vk)) => {
            let sk_vec = sk.0.into_boxed_slice();
            let vk_vec = vk.0.into_boxed_slice();
            let sk_len = sk_vec.len();
            let vk_len = vk_vec.len();
            (*out).sk = Box::into_raw(sk_vec) as *mut u8;
            (*out).sk_len = sk_len;
            (*out).vk = Box::into_raw(vk_vec) as *mut u8;
            (*out).vk_len = vk_len;
            true
        }
        Err(_) => false,
    }
}

/// Sign a message with ML-DSA-65.
///
/// # Safety
/// All pointer arguments must be valid and non-null.
#[no_mangle]
pub unsafe extern "C" fn pqc_mldsa65_sign(
    msg: *const u8,
    msg_len: usize,
    sk_bytes: *const u8,
    sk_len: usize,
    out: *mut PqcSignResult,
) -> bool {
    if msg.is_null() || sk_bytes.is_null() || out.is_null() {
        return false;
    }
    if sk_len != MLDSA65_SIGNING_KEY_BYTES {
        return false;
    }
    use pqc_primitives::SigningKey;
    let message = slice::from_raw_parts(msg, msg_len);
    let sk = SigningKey(slice::from_raw_parts(sk_bytes, sk_len).to_vec());

    match mldsa65_sign(message, &sk) {
        Ok(sig) => {
            let sig_vec = sig.0.into_boxed_slice();
            let sig_len = sig_vec.len();
            (*out).sig = Box::into_raw(sig_vec) as *mut u8;
            (*out).sig_len = sig_len;
            true
        }
        Err(_) => false,
    }
}

/// Verify an ML-DSA-65 signature.
///
/// Returns 1 if valid, 0 if invalid, -1 on error.
///
/// # Safety
/// All pointer arguments must be valid and non-null.
#[no_mangle]
pub unsafe extern "C" fn pqc_mldsa65_verify(
    msg: *const u8,
    msg_len: usize,
    sig_bytes: *const u8,
    sig_len: usize,
    vk_bytes: *const u8,
    vk_len: usize,
) -> i32 {
    if msg.is_null() || sig_bytes.is_null() || vk_bytes.is_null() {
        return -1;
    }
    if vk_len != MLDSA65_VERIFY_KEY_BYTES {
        return -1;
    }
    use pqc_primitives::{Signature, VerifyKey};
    let message = slice::from_raw_parts(msg, msg_len);
    let sig = Signature(slice::from_raw_parts(sig_bytes, sig_len).to_vec());
    let vk = VerifyKey(slice::from_raw_parts(vk_bytes, vk_len).to_vec());

    match mldsa65_verify(message, &sig, &vk) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

// ─── Key Size Query Functions ─────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn pqc_mlkem768_public_key_bytes() -> usize {
    MLKEM768_PUBLIC_KEY_BYTES
}

#[no_mangle]
pub extern "C" fn pqc_mlkem768_secret_key_bytes() -> usize {
    MLKEM768_SECRET_KEY_BYTES
}

#[no_mangle]
pub extern "C" fn pqc_mlkem768_ciphertext_bytes() -> usize {
    MLKEM768_CIPHERTEXT_BYTES
}

#[no_mangle]
pub extern "C" fn pqc_mlkem768_shared_secret_bytes() -> usize {
    MLKEM768_SHARED_SECRET_BYTES
}

#[no_mangle]
pub extern "C" fn pqc_mldsa65_signing_key_bytes() -> usize {
    MLDSA65_SIGNING_KEY_BYTES
}

#[no_mangle]
pub extern "C" fn pqc_mldsa65_verify_key_bytes() -> usize {
    MLDSA65_VERIFY_KEY_BYTES
}

#[no_mangle]
pub extern "C" fn pqc_mldsa65_signature_bytes() -> usize {
    MLDSA65_SIGNATURE_BYTES
}
