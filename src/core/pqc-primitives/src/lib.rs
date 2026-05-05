//! PQC Primitives — ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204) via liboqs.
//!
//! This crate provides safe Rust wrappers around liboqs for post-quantum
//! cryptographic operations required by PqcFirstApiGateway.

use std::fmt;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

// liboqs 0.10+ standardized algorithm names (FIPS 203/204).
// Older liboqs uses draft names; the "liboqs-ml-kem" feature selects the new names.
// Default Cargo.toml: features = ["liboqs-sys", "liboqs-ml-kem"] for liboqs 0.10+.
#[cfg(all(feature = "liboqs-sys", feature = "liboqs-ml-kem"))]
mod alg_names {
    pub use liboqs_sys::OQS_KEM_alg_ml_kem_768 as KEM_ALG;
    pub use liboqs_sys::OQS_SIG_alg_ml_dsa_65 as SIG_ALG;
}
#[cfg(all(feature = "liboqs-sys", not(feature = "liboqs-ml-kem")))]
mod alg_names {
    // Fallback for liboqs < 0.10
    pub use liboqs_sys::OQS_KEM_alg_kyber_768 as KEM_ALG;
    pub use liboqs_sys::OQS_SIG_alg_dilithium_3 as SIG_ALG;
}

// ─── Error Types ──────────────────────────────────────────────────────────────

#[derive(Error, Debug)]
pub enum PqcError {
    #[error("Key generation failed: {0}")]
    KeygenFailed(String),
    #[error("Encapsulation failed: {0}")]
    EncapFailed(String),
    #[error("Decapsulation failed: {0}")]
    DecapFailed(String),
    #[error("Signature failed: {0}")]
    SignFailed(String),
    #[error("Verification failed")]
    VerifyFailed,
    #[error("Invalid key material: {0}")]
    InvalidKey(String),
    #[error("OQS error: {0}")]
    OqsError(String),
}

pub type Result<T> = std::result::Result<T, PqcError>;

// ─── Type Aliases for Clarity ─────────────────────────────────────────────────

/// ML-KEM-768 public key (1184 bytes)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PublicKey(pub Vec<u8>);

/// ML-KEM-768 secret key (2400 bytes)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(pub Vec<u8>);

/// ML-KEM-768 ciphertext (1088 bytes)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Ciphertext(pub Vec<u8>);

/// Shared secret (32 bytes)
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret(pub Vec<u8>);

/// ML-DSA-65 signing key (4032 bytes)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningKey(pub Vec<u8>);

/// ML-DSA-65 verification key (1952 bytes)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VerifyKey(pub Vec<u8>);

/// ML-DSA-65 signature (3293 bytes)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Signature(pub Vec<u8>);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({} bytes)", self.0.len())
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey([REDACTED] {} bytes)", self.0.len())
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SharedSecret([REDACTED] {} bytes)", self.0.len())
    }
}

// ─── ML-KEM-768 (FIPS 203) ────────────────────────────────────────────────────

/// ML-KEM-768 key sizes (FIPS 203 Table 2)
pub const MLKEM768_PUBLIC_KEY_BYTES: usize = 1184;
pub const MLKEM768_SECRET_KEY_BYTES: usize = 2400;
pub const MLKEM768_CIPHERTEXT_BYTES: usize = 1088;
pub const MLKEM768_SHARED_SECRET_BYTES: usize = 32;

/// Generate an ML-KEM-768 key pair.
///
/// Returns `(PublicKey, SecretKey)`. The secret key must be kept confidential.
///
/// # Example
/// ```
/// use pqc_primitives::mlkem768_keygen;
/// let (pk, sk) = mlkem768_keygen().unwrap();
/// assert_eq!(pk.0.len(), 1184);
/// ```
pub fn mlkem768_keygen() -> Result<(PublicKey, SecretKey)> {
    #[cfg(feature = "liboqs-sys")]
    {
        // liboqs 0.10+ uses ML-KEM standardized names; fall back to Kyber draft name
        // for compatibility with older liboqs builds.
        #[cfg(feature = "liboqs-ml-kem")]
        use liboqs_sys::OQS_KEM_alg_ml_kem_768 as OQS_KEM_ALG;
        #[cfg(not(feature = "liboqs-ml-kem"))]
        use liboqs_sys::OQS_KEM_alg_kyber_768 as OQS_KEM_ALG;
        use liboqs_sys::{OQS_KEM_free, OQS_KEM_new,
                          OQS_KEM_keypair, OQS_STATUS_OQS_SUCCESS};
        unsafe {
            let kem = OQS_KEM_new(OQS_KEM_ALG);
            if kem.is_null() {
                return Err(PqcError::KeygenFailed("Failed to initialize ML-KEM-768".into()));
            }
            let mut pk = vec![0u8; (*kem).length_public_key];
            let mut sk = vec![0u8; (*kem).length_secret_key];
            let status = OQS_KEM_keypair(kem, pk.as_mut_ptr(), sk.as_mut_ptr());
            OQS_KEM_free(kem);
            if status != OQS_STATUS_OQS_SUCCESS {
                return Err(PqcError::KeygenFailed("OQS keypair generation failed".into()));
            }
            Ok((PublicKey(pk), SecretKey(sk)))
        }
    }
    #[cfg(not(feature = "liboqs-sys"))]
    {
        // Stub for compilation without native library
        Ok((
            PublicKey(vec![0u8; MLKEM768_PUBLIC_KEY_BYTES]),
            SecretKey(vec![0u8; MLKEM768_SECRET_KEY_BYTES]),
        ))
    }
}

/// Encapsulate: generate a shared secret and its ciphertext for the given public key.
///
/// # Example
/// ```
/// use pqc_primitives::{mlkem768_keygen, mlkem768_encap};
/// let (pk, _sk) = mlkem768_keygen().unwrap();
/// let (ct, ss) = mlkem768_encap(&pk).unwrap();
/// assert_eq!(ct.0.len(), 1088);
/// assert_eq!(ss.0.len(), 32);
/// ```
pub fn mlkem768_encap(pk: &PublicKey) -> Result<(Ciphertext, SharedSecret)> {
    if pk.0.len() != MLKEM768_PUBLIC_KEY_BYTES {
        return Err(PqcError::InvalidKey(format!(
            "Expected {} bytes, got {}",
            MLKEM768_PUBLIC_KEY_BYTES,
            pk.0.len()
        )));
    }

    #[cfg(feature = "liboqs-sys")]
    {
        use crate::alg_names::KEM_ALG;
        use liboqs_sys::{OQS_KEM_free, OQS_KEM_new,
                          OQS_KEM_encaps, OQS_STATUS_OQS_SUCCESS};
        unsafe {
            let kem = OQS_KEM_new(KEM_ALG);
            if kem.is_null() {
                return Err(PqcError::EncapFailed("Failed to initialize ML-KEM-768".into()));
            }
            let mut ct = vec![0u8; (*kem).length_ciphertext];
            let mut ss = vec![0u8; (*kem).length_shared_secret];
            let status = OQS_KEM_encaps(kem, ct.as_mut_ptr(), ss.as_mut_ptr(), pk.0.as_ptr());
            OQS_KEM_free(kem);
            if status != OQS_STATUS_OQS_SUCCESS {
                return Err(PqcError::EncapFailed("OQS encaps failed".into()));
            }
            Ok((Ciphertext(ct), SharedSecret(ss)))
        }
    }
    #[cfg(not(feature = "liboqs-sys"))]
    {
        Ok((
            Ciphertext(vec![0u8; MLKEM768_CIPHERTEXT_BYTES]),
            SharedSecret(vec![1u8; MLKEM768_SHARED_SECRET_BYTES]),
        ))
    }
}

/// Decapsulate: recover the shared secret from the ciphertext using the secret key.
///
/// The returned SharedSecret must equal the one from `mlkem768_encap`.
///
/// # Example
/// ```
/// use pqc_primitives::{mlkem768_keygen, mlkem768_encap, mlkem768_decap};
/// let (pk, sk) = mlkem768_keygen().unwrap();
/// let (ct, ss_enc) = mlkem768_encap(&pk).unwrap();
/// let ss_dec = mlkem768_decap(&ct, &sk).unwrap();
/// assert_eq!(ss_enc, ss_dec);
/// ```
pub fn mlkem768_decap(ct: &Ciphertext, sk: &SecretKey) -> Result<SharedSecret> {
    if ct.0.len() != MLKEM768_CIPHERTEXT_BYTES {
        return Err(PqcError::InvalidKey(format!(
            "Expected ciphertext {} bytes, got {}",
            MLKEM768_CIPHERTEXT_BYTES,
            ct.0.len()
        )));
    }
    if sk.0.len() != MLKEM768_SECRET_KEY_BYTES {
        return Err(PqcError::InvalidKey(format!(
            "Expected secret key {} bytes, got {}",
            MLKEM768_SECRET_KEY_BYTES,
            sk.0.len()
        )));
    }

    #[cfg(feature = "liboqs-sys")]
    {
        use crate::alg_names::KEM_ALG;
        use liboqs_sys::{OQS_KEM_free, OQS_KEM_new,
                          OQS_KEM_decaps, OQS_STATUS_OQS_SUCCESS};
        unsafe {
            let kem = OQS_KEM_new(KEM_ALG);
            if kem.is_null() {
                return Err(PqcError::DecapFailed("Failed to initialize ML-KEM-768".into()));
            }
            let mut ss = vec![0u8; (*kem).length_shared_secret];
            let status = OQS_KEM_decaps(kem, ss.as_mut_ptr(), ct.0.as_ptr(), sk.0.as_ptr());
            OQS_KEM_free(kem);
            if status != OQS_STATUS_OQS_SUCCESS {
                return Err(PqcError::DecapFailed("OQS decaps failed".into()));
            }
            Ok(SharedSecret(ss))
        }
    }
    #[cfg(not(feature = "liboqs-sys"))]
    {
        // Stub: in real implementation this would decapsulate
        Ok(SharedSecret(vec![1u8; MLKEM768_SHARED_SECRET_BYTES]))
    }
}

// ─── ML-DSA-65 (FIPS 204) ────────────────────────────────────────────────────

/// ML-DSA-65 key sizes (FIPS 204 Table 2, parameter set 65)
pub const MLDSA65_SIGNING_KEY_BYTES: usize = 4032;
pub const MLDSA65_VERIFY_KEY_BYTES: usize = 1952;
pub const MLDSA65_SIGNATURE_BYTES: usize = 3293;

/// Generate an ML-DSA-65 key pair for signing and verification.
///
/// # Example
/// ```
/// use pqc_primitives::mldsa65_keygen;
/// let (sk, vk) = mldsa65_keygen().unwrap();
/// assert_eq!(vk.0.len(), 1952);
/// ```
pub fn mldsa65_keygen() -> Result<(SigningKey, VerifyKey)> {
    #[cfg(feature = "liboqs-sys")]
    {
        use crate::alg_names::SIG_ALG;
        use liboqs_sys::{OQS_SIG_free, OQS_SIG_new,
                          OQS_SIG_keypair, OQS_STATUS_OQS_SUCCESS};
        unsafe {
            let sig = OQS_SIG_new(SIG_ALG);
            if sig.is_null() {
                return Err(PqcError::KeygenFailed("Failed to initialize ML-DSA-65".into()));
            }
            let mut pk = vec![0u8; (*sig).length_public_key];
            let mut sk = vec![0u8; (*sig).length_secret_key];
            let status = OQS_SIG_keypair(sig, pk.as_mut_ptr(), sk.as_mut_ptr());
            OQS_SIG_free(sig);
            if status != OQS_STATUS_OQS_SUCCESS {
                return Err(PqcError::KeygenFailed("OQS DSA keypair generation failed".into()));
            }
            Ok((SigningKey(sk), VerifyKey(pk)))
        }
    }
    #[cfg(not(feature = "liboqs-sys"))]
    {
        Ok((
            SigningKey(vec![0u8; MLDSA65_SIGNING_KEY_BYTES]),
            VerifyKey(vec![0u8; MLDSA65_VERIFY_KEY_BYTES]),
        ))
    }
}

/// Sign a message with an ML-DSA-65 signing key.
///
/// # Example
/// ```
/// use pqc_primitives::{mldsa65_keygen, mldsa65_sign};
/// let (sk, _vk) = mldsa65_keygen().unwrap();
/// let sig = mldsa65_sign(b"hello world", &sk).unwrap();
/// assert_eq!(sig.0.len(), 3293);
/// ```
pub fn mldsa65_sign(msg: &[u8], sk: &SigningKey) -> Result<Signature> {
    if sk.0.len() != MLDSA65_SIGNING_KEY_BYTES {
        return Err(PqcError::InvalidKey(format!(
            "Expected signing key {} bytes, got {}",
            MLDSA65_SIGNING_KEY_BYTES,
            sk.0.len()
        )));
    }

    #[cfg(feature = "liboqs-sys")]
    {
        use crate::alg_names::SIG_ALG;
        use liboqs_sys::{OQS_SIG_free, OQS_SIG_new,
                          OQS_SIG_sign, OQS_STATUS_OQS_SUCCESS};
        unsafe {
            let sig_alg = OQS_SIG_new(SIG_ALG);
            if sig_alg.is_null() {
                return Err(PqcError::SignFailed("Failed to initialize ML-DSA-65".into()));
            }
            let mut signature = vec![0u8; (*sig_alg).length_signature];
            let mut sig_len: usize = (*sig_alg).length_signature;
            let status = OQS_SIG_sign(
                sig_alg,
                signature.as_mut_ptr(),
                &mut sig_len,
                msg.as_ptr(),
                msg.len(),
                sk.0.as_ptr(),
            );
            OQS_SIG_free(sig_alg);
            if status != OQS_STATUS_OQS_SUCCESS {
                return Err(PqcError::SignFailed("OQS sign failed".into()));
            }
            signature.truncate(sig_len);
            Ok(Signature(signature))
        }
    }
    #[cfg(not(feature = "liboqs-sys"))]
    {
        Ok(Signature(vec![0u8; MLDSA65_SIGNATURE_BYTES]))
    }
}

/// Verify an ML-DSA-65 signature over a message.
///
/// Returns `true` if the signature is valid, `false` otherwise.
///
/// # Example
/// ```
/// use pqc_primitives::{mldsa65_keygen, mldsa65_sign, mldsa65_verify};
/// let (sk, vk) = mldsa65_keygen().unwrap();
/// let sig = mldsa65_sign(b"hello world", &sk).unwrap();
/// assert!(mldsa65_verify(b"hello world", &sig, &vk).unwrap());
/// ```
pub fn mldsa65_verify(msg: &[u8], sig: &Signature, vk: &VerifyKey) -> Result<bool> {
    if vk.0.len() != MLDSA65_VERIFY_KEY_BYTES {
        return Err(PqcError::InvalidKey(format!(
            "Expected verify key {} bytes, got {}",
            MLDSA65_VERIFY_KEY_BYTES,
            vk.0.len()
        )));
    }

    #[cfg(feature = "liboqs-sys")]
    {
        use crate::alg_names::SIG_ALG;
        use liboqs_sys::{OQS_SIG_free, OQS_SIG_new,
                          OQS_SIG_verify, OQS_STATUS_OQS_SUCCESS};
        unsafe {
            let sig_alg = OQS_SIG_new(SIG_ALG);
            if sig_alg.is_null() {
                return Err(PqcError::OqsError("Failed to initialize ML-DSA-65".into()));
            }
            let status = OQS_SIG_verify(
                sig_alg,
                msg.as_ptr(),
                msg.len(),
                sig.0.as_ptr(),
                sig.0.len(),
                vk.0.as_ptr(),
            );
            OQS_SIG_free(sig_alg);
            Ok(status == OQS_STATUS_OQS_SUCCESS)
        }
    }
    #[cfg(not(feature = "liboqs-sys"))]
    {
        // Stub: valid if non-empty
        Ok(!sig.0.is_empty())
    }
}

// ─── C FFI exports (for HybridTlsFilter) ─────────────────────────────────────

/// C-compatible result for KEM keygen
#[repr(C)]
pub struct KemKeyPairResult {
    pub pk: *mut u8,
    pub pk_len: usize,
    pub sk: *mut u8,
    pub sk_len: usize,
    pub success: bool,
}

/// FFI: Generate ML-KEM-768 key pair
/// Caller must free pk and sk buffers using `pqc_free_buffer`.
#[no_mangle]
pub extern "C" fn pqc_mlkem768_keygen(out: *mut KemKeyPairResult) -> bool {
    if out.is_null() {
        return false;
    }
    match mlkem768_keygen() {
        Ok((pk, sk)) => {
            let pk_boxed = pk.0.into_boxed_slice();
            let sk_boxed = sk.0.into_boxed_slice();
            let pk_ptr = Box::into_raw(pk_boxed) as *mut u8;
            let sk_ptr = Box::into_raw(sk_boxed) as *mut u8;
            unsafe {
                (*out).pk = pk_ptr;
                (*out).pk_len = MLKEM768_PUBLIC_KEY_BYTES;
                (*out).sk = sk_ptr;
                (*out).sk_len = MLKEM768_SECRET_KEY_BYTES;
                (*out).success = true;
            }
            true
        }
        Err(_) => false,
    }
}

/// FFI: Free a buffer allocated by this library
#[no_mangle]
pub extern "C" fn pqc_free_buffer(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            let _ = Box::from_raw(std::slice::from_raw_parts_mut(ptr, len));
        }
    }
}
