//! This crate contains utility functions which are used by FN-DSA for
//! key pair generation, signing, and verifying. It is not meant to
//! be used directly.

/// Encoding/decoding primitives.
pub mod codec;

/// Computations with polynomials modulo X^n+1 and modulo q = 12289.
pub mod mq;

/// SHAKE implementation.
pub mod shake;

/// Poseidon hashing over the Aleo `field` (Edwards-BLS12 base field).
pub mod poseidon;

use poseidon::{Field, RawPreimage, field_from_bytes, field_low_u128, field_to_bytes};

/// Specialized versions of `mq` which use AVX2 opcodes (on x86 CPUs).
#[cfg(all(not(feature = "no_avx2"),
    any(target_arch = "x86_64", target_arch = "x86")))]
pub mod mq_avx2;

// Re-export RNG traits to get a smooth dependency management.
pub use rand_core::{CryptoRng, RngCore, Error as RngError};

/// Symbolic constant for FN-DSA with degree 512 (`logn = 9`).
pub const FN_DSA_LOGN_512: u32 = 9;

/// Symbolic constant for FN-DSA with degree 1024 (`logn = 10`).
pub const FN_DSA_LOGN_1024: u32 = 10;

/// Get the size (in bytes) of a signing key for the provided degree
/// (degree is `n = 2^logn`, with `2 <= logn <= 10`).
pub const fn sign_key_size(logn: u32) -> usize {
    let n = 1usize << logn;
    let nbits_fg = match logn {
        2..=5 => 8,
        6..=7 => 7,
        8..=9 => 6,
        _ => 5,
    };
    1 + HASHED_VK_LEN + (nbits_fg << (logn - 2)) + n
}

/// Get the size (in bytes) of a verifying key for the provided degree
/// (degree is `n = 2^logn`, with `2 <= logn <= 10`).
pub const fn vrfy_key_size(logn: u32) -> usize {
    1 + (7 << (logn - 2))
}

/// Get the size (in bytes) of a signature for the provided degree
/// (degree is `n = 2^logn`, with `2 <= logn <= 10`).
pub const fn signature_size(logn: u32) -> usize {
    // logn   n      size
    //   2      4      47
    //   3      8      52
    //   4     16      63
    //   5     32      82
    //   6     64     122
    //   7    128     200
    //   8    256     356
    //   9    512     666
    //  10   1024    1280
    44 + 3 * (256 >> (10 - logn)) + 2 * (128 >> (10 - logn))
        + 3 * (64 >> (10 - logn)) + 2 * (16 >> (10 - logn))
        - 2 * (2 >> (10 - logn)) - 8 * (1 >> (10 - logn))
}

/// Size (in bytes) of the hash of a verifying key.
///
/// The hash is a single Poseidon8 output (an Aleo `field` element),
/// encoded over 32 bytes in unsigned little-endian convention.
pub const HASHED_VK_LEN: usize = poseidon::FIELD_BYTES;

/// Size (in bytes) of a message representative `mu`.
///
/// `mu` is a single Poseidon8 output (an Aleo `field` element), encoded
/// over 32 bytes in unsigned little-endian convention.
pub const MU_LEN: usize = poseidon::FIELD_BYTES;

/// Number of coefficients of the hashed message point extracted from each
/// Poseidon8 output block in `hash_to_point()`.
pub const COEFFS_PER_BLOCK: usize = 2;

/// Get the hash of the public (verifying) key from the private (signing) key.
///
/// This is a 32-byte value (a Poseidon8 output, see
/// `hashed_vrfykey_from_vrfykey()`) stored at the end of the signing key.
/// It is used for computing message representatives (`mu`).
pub fn hashed_vrfykey_from_signkey(sk: &[u8]) -> [u8; HASHED_VK_LEN] {
    assert!(sk.len() > HASHED_VK_LEN);
    let mut r = [0u8; HASHED_VK_LEN];
    r.copy_from_slice(&sk[sk.len() - HASHED_VK_LEN..]);
    r
}

/// Get the hash of the public (verifying) key from the key itself.
///
/// The hash is Poseidon8 (Aleo `hash.psd8.raw`) over the key bytes, i.e.
/// over the raw encoding of a `[u8; len]` value. The output field element
/// is encoded over 32 bytes. This hash value is used for computing message
/// representatives (`mu`).
pub fn hashed_vrfykey_from_vrfykey(vk: &[u8]) -> [u8; HASHED_VK_LEN] {
    let mut pre = RawPreimage::new();
    pre.push_bytes(vk);
    field_to_bytes(&pre.hash())
}

/// The message for which a signature is to be generated or verified is
/// pre-hashed by the caller and provided as a hash value along with
/// an identifier of the used hash function. The identifier is normally
/// an encoded ASN.1 OID. A special identifier is used for "raw" messages
/// (i.e. not pre-hashed at all); it uses a single byte of value 0x00.
pub struct HashIdentifier<'a>(pub &'a [u8]);

/// Hash function identifier: none.
///
/// This is the identifier used internally to specify that signature
/// generation and verification are performed over a raw message, without
/// pre-hashing.
pub const HASH_ID_RAW: HashIdentifier = HashIdentifier(&[0x00]);

/// Hash function identifier: external mu.
///
/// With this identifier, the message representative `mu` (32 bytes) is
/// expected as message input; the provided context string is ignored.
/// The computation of `mu` can be performed externally; see functions
/// `compute_mu()` and `compute_mu_start()`.
pub const HASH_ID_EXTMU: HashIdentifier = HashIdentifier(&[0xFE]);

/// Hash function identifier: SHA-256
pub const HASH_ID_SHA256: HashIdentifier = HashIdentifier(
    &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);

/// Hash function identifier: SHA-384
pub const HASH_ID_SHA384: HashIdentifier = HashIdentifier(
    &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]);

/// Hash function identifier: SHA-512
pub const HASH_ID_SHA512: HashIdentifier = HashIdentifier(
    &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]);

/// Hash function identifier: SHA-512-256
pub const HASH_ID_SHA512_256: HashIdentifier = HashIdentifier(
    &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06]);

/// Hash function identifier: SHA3-256
pub const HASH_ID_SHA3_256: HashIdentifier = HashIdentifier(
    &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08]);

/// Hash function identifier: SHA3-384
pub const HASH_ID_SHA3_384: HashIdentifier = HashIdentifier(
    &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09]);

/// Hash function identifier: SHA3-512
pub const HASH_ID_SHA3_512: HashIdentifier = HashIdentifier(
    &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A]);

/// Hash function identifier: SHAKE128
pub const HASH_ID_SHAKE128: HashIdentifier = HashIdentifier(
    &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0B]);

/// Hash function identifier: SHAKE256
pub const HASH_ID_SHAKE256: HashIdentifier = HashIdentifier(
    &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0C]);

/// When a message is signed or verified, it is accompanied with a domain
/// separation context, which is an arbitrary sequence of bytes of length
/// at most 255. Such a context is wrapped in a `DomainContext` structure.
pub struct DomainContext<'a>(pub &'a [u8]);

/// Empty domain separation context.
pub const DOMAIN_NONE: DomainContext = DomainContext(b"");

/// Compute a message representative `mu`.
///
/// Parameters are:
///
///  - `hashed_vrfy_key`:  hash of public (verifying) key (32 bytes)
///  - `ctx`:              domain separation context
///  - `id`:               identifier for pre-hash function
///  - `hv`:               message (pre-hashed)
///
/// If `id` is `HASH_ID_RAW`, then no-prehashing is applied and the message
/// itself should be provided as `hv`. Otherwise, the caller is responsible
/// for applying the pre-hashing, and `hv` shall be the hashed message. See
/// `hashed_vrfykey_from_signkey()` and `hashed_vrfykey_from_vrfykey()`
/// for functions that can yield the hashed verifying key from the signing
/// and verifying keys, respectively.
///
/// `mu` is the Poseidon8 hash (Aleo `hash.psd8.raw`) of the raw encoding of:
///
/// ```text
///   With pre-hashing:
///     hvk: field || 0x01u8 || len(ctx): u8 || ctx: [u8] || id: [u8] || hv: [u8]
///   Without pre-hashing:
///     hvk: field || 0x00u8 || len(ctx): u8 || ctx: [u8] || message: [u8]
/// ```
///
/// This function panics if `hashed_vrfy_key` is not a canonical encoding
/// of a field element.
pub fn compute_mu(hashed_vrfy_key: &[u8],
    ctx: &DomainContext, id: &HashIdentifier, hv: &[u8]) -> [u8; MU_LEN]
{
    assert!(!(id.0.len() == 1 && id.0[0] == 0xFE));
    let raw_message = id.0.len() == 1 && id.0[0] == 0x00;
    let mut mb = mu_start(hashed_vrfy_key, ctx, raw_message);
    if !raw_message {
        mb.inject(id.0);
    }
    mb.inject(hv);
    mb.finalize()
}

/// Streaming computation of a message representative `mu`.
///
/// This is obtained from `compute_mu_start()`; the message is injected
/// with `inject()` (possibly in several chunks), then `finalize()`
/// returns `mu`. Since a Poseidon hash input is prefixed with its length,
/// the data is buffered until `finalize()` is called.
#[derive(Clone, Debug)]
pub struct MuBuilder {
    pre: RawPreimage,
}

impl MuBuilder {
    /// Inject some more message bytes.
    pub fn inject(&mut self, data: &[u8]) {
        self.pre.push_bytes(data);
    }

    /// Finish the computation and get the 32-byte `mu` value.
    pub fn finalize(&self) -> [u8; MU_LEN] {
        field_to_bytes(&self.pre.hash())
    }
}

fn mu_start(hashed_vrfy_key: &[u8], ctx: &DomainContext, raw_message: bool)
    -> MuBuilder
{
    assert!(hashed_vrfy_key.len() == HASHED_VK_LEN);
    assert!(ctx.0.len() <= 255);
    let hvk = field_from_bytes(hashed_vrfy_key)
        .expect("hashed verifying key is not a canonical field element");
    let mut pre = RawPreimage::new();
    pre.push_field(&hvk);
    pre.push_bytes(&[if raw_message { 0u8 } else { 1u8 }]);
    pre.push_bytes(&[ctx.0.len() as u8]);
    pre.push_bytes(ctx.0);
    MuBuilder { pre }
}

/// Start a computation of a message representative `mu`.
///
/// This function is meant for processing long messages in a streamed
/// fashion (i.e. by successive chunks). One way to support streaming is
/// to use pre-hashing (HashFN-DSA); if use of raw messages (not pre-hashed)
/// is mandated for some compatibility reason, then this function can be
/// used. Parameters are:
///
///  - `hashed_vrfy_key`:  hash of public (verifying) key (32 bytes)
///  - `ctx`:              domain separation context
///
/// Returned value is a `MuBuilder` with the hashed public key and context
/// string already injected. The caller should then inject the message
/// itself, and then call `finalize()` to obtain the 32-byte `mu` value.
/// The message representative `mu` can be used as input message to the
/// signing and verifying functions, using `HASH_ID_EXTMU` as hash function
/// identifier. See `hashed_vrfykey_from_signkey()` and
/// `hashed_vrfykey_from_vrfykey()` for functions that can yield the hashed
/// verifying key from the signing and verifying keys, respectively.
pub fn compute_mu_start(hashed_vrfy_key: &[u8], ctx: &DomainContext)
    -> MuBuilder
{
    mu_start(hashed_vrfy_key, ctx, true)
}

/// Check that a `mu` value (e.g. provided externally with `HASH_ID_EXTMU`)
/// is a canonical encoding of a field element.
pub fn mu_is_valid(mu: &[u8]) -> bool {
    field_from_bytes(mu).is_some()
}

/// Hash a message into a polynomial modulo q = 12289.
///
/// Parameters are:
///
///  - `nonce`:            40-byte random nonce
///  - `mu`:               message representative (32 bytes, canonical)
///
/// The hashing uses Poseidon8 (Aleo `hash.psd8.raw`):
///
/// ```text
///   seed = H(nonce: [u8; 40] || mu: field)
///   for i in 0..(n / 2):
///       h = low 128 bits of H(seed: field || i: u16)   (Aleo: `as u128`)
///       c[2*i]     = h mod q
///       c[2*i + 1] = (h / q) mod q
/// ```
///
/// This function panics if `mu` is not a canonical encoding of a field
/// element (see `mu_is_valid()`).
pub fn hash_to_point(nonce: &[u8], mu: &[u8], c: &mut [u16])
{
    const Q: u128 = 12289;
    assert!(nonce.len() == 40);
    assert!(mu.len() == MU_LEN);
    assert!(c.len().is_multiple_of(COEFFS_PER_BLOCK));
    let mu = field_from_bytes(mu)
        .expect("mu is not a canonical field element");
    let mut pre = RawPreimage::new();
    pre.push_bytes(nonce);
    pre.push_field(&mu);
    let seed: Field = pre.hash();
    for (i, cc) in c.chunks_mut(COEFFS_PER_BLOCK).enumerate() {
        let mut pre = RawPreimage::new();
        pre.push_field(&seed);
        pre.push_u16(i as u16);
        let mut h = field_low_u128(&pre.hash());
        for x in cc.iter_mut() {
            *x = (h % Q) as u16;
            h /= Q;
        }
    }
}

/// Trait for a deterministic pseudorandom generator.
///
/// The trait `PRNG` characterizes a stateful object that produces
/// pseudorandom bytes (and larger values) in a cryptographically secure
/// way; the object is created with a source seed, and the output is
/// indistinguishable from uniform randomness up to exhaustive enumeration
/// of the possible values of the seed.
///
/// `PRNG` instances must also implement `Copy` and `Clone` so that they
/// may be embedded in clonable structures. This implies that copying a
/// `PRNG` instance is supposed to clone its internal state, and the copy
/// will output the same values as the original.
pub trait PRNG: Copy + Clone {
    /// Create a new instance over the provided seed.
    fn new(seed: &[u8]) -> Self;
    /// Get the next byte from the PRNG.
    fn next_u8(&mut self) -> u8;
    /// Get the 16-bit value from the PRNG.
    fn next_u16(&mut self) -> u16;
    /// Get the 64-bit value from the PRNG.
    fn next_u64(&mut self) -> u64;
    /// Get some bytes from the PRNG.
    fn next_bytes(&mut self, dst: &mut [u8]);
}

#[cfg(all(not(feature = "no_avx2"),
    any(target_arch = "x86_64", target_arch = "x86")))]
cpufeatures::new!(cpuid_avx2, "avx2");

/// Do a rutime check for AVX2 support (x86 and x86_64 only).
///
/// This is a specialized subcase of the is_x86_feature_detected macro,
/// except that this function is compatible with `no_std` builds.
#[cfg(all(not(feature = "no_avx2"),
    any(target_arch = "x86_64", target_arch = "x86")))]
pub fn has_avx2() -> bool {
    cpuid_avx2::get()
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_console_network::{MainnetV0, Network};
    use snarkvm_console_program::{Literal, LiteralType, Plaintext, ToFieldsRaw};
    use std::str::FromStr;
    use std::string::String;
    use std::vec::Vec;
    use std::format;

    type N = MainnetV0;

    fn u8_array_str(data: &[u8]) -> String {
        let v: Vec<String> = data.iter().map(|b| format!("{b}u8")).collect();
        format!("[{}]", v.join(", "))
    }

    // Reference: `hash.psd8.raw <pt> into r as <ty>` for a parsed Aleo value.
    fn psd8_raw(pt: &str, ty: LiteralType) -> Literal<N> {
        let pt = Plaintext::<N>::from_str(pt).unwrap();
        let h = N::hash_psd8(&pt.to_fields_raw().unwrap()).unwrap();
        Literal::Field(h).cast_lossy(ty).unwrap()
    }

    // Test vector (inputs) for an Aleo/Leo implementation.
    const TV_VK: [u8; 16] = *b"verifying-key-tv";
    const TV_CTX: &[u8] = b"context";
    const TV_MSG: &[u8] = b"message";
    const TV_NONCE: [u8; 40] = *b"nonce-nonce-nonce-nonce-nonce-nonce-0123";

    #[test]
    fn hashes_match_aleo_opcodes() {
        // hvk = hash.psd8.raw over [u8; len]
        let hvk = hashed_vrfykey_from_vrfykey(&TV_VK);
        let hvk_f = field_from_bytes(&hvk).unwrap();
        assert_eq!(psd8_raw(&u8_array_str(&TV_VK), LiteralType::Field).to_string(),
            hvk_f.to_string());

        // mu = hash.psd8.raw over struct { hvk, flag, ctx_len, ctx, msg }
        let mu = compute_mu(&hvk, &DomainContext(TV_CTX), &HASH_ID_RAW, TV_MSG);
        let mu_f = field_from_bytes(&mu).unwrap();
        let s = format!("{{ hvk: {}, flag: 0u8, ctx_len: {}u8, ctx: {}, msg: {} }}",
            hvk_f, TV_CTX.len(), u8_array_str(TV_CTX), u8_array_str(TV_MSG));
        assert_eq!(psd8_raw(&s, LiteralType::Field).to_string(), mu_f.to_string());

        // Pre-hashed variant: struct { hvk, flag, ctx_len, ctx, id, hv }
        let hv = [0xA5u8; 32];
        let mu2 = compute_mu(&hvk, &DomainContext(TV_CTX), &HASH_ID_SHA3_256, &hv);
        let s = format!("{{ hvk: {}, flag: 1u8, ctx_len: {}u8, ctx: {}, id: {}, hv: {} }}",
            hvk_f, TV_CTX.len(), u8_array_str(TV_CTX),
            u8_array_str(HASH_ID_SHA3_256.0), u8_array_str(&hv));
        assert_eq!(psd8_raw(&s, LiteralType::Field).to_string(),
            field_from_bytes(&mu2).unwrap().to_string());

        // Streaming computation gives the same mu.
        let mut mb = compute_mu_start(&hvk, &DomainContext(TV_CTX));
        mb.inject(&TV_MSG[..3]);
        mb.inject(&TV_MSG[3..]);
        assert_eq!(mb.finalize(), mu);

        // hash_to_point:
        //   seed = hash.psd8.raw over struct { nonce: [u8; 40], mu: field }
        //   h_i  = hash.psd8.raw over struct { seed: field, ctr: u16 } as u128
        let mut c = [0u16; 512];
        hash_to_point(&TV_NONCE, &mu, &mut c);
        let seed = psd8_raw(&format!("{{ nonce: {}, mu: {} }}",
            u8_array_str(&TV_NONCE), mu_f), LiteralType::Field);
        for i in 0..256u16 {
            let h = match psd8_raw(&format!("{{ seed: {}, ctr: {}u16 }}", seed, i),
                LiteralType::U128)
            {
                Literal::U128(v) => *v,
                _ => unreachable!(),
            };
            assert_eq!(c[2 * i as usize] as u128, h % 12289);
            assert_eq!(c[2 * i as usize + 1] as u128, (h / 12289) % 12289);
        }

        // Fixed outputs, for cross-checking other implementations.
        assert_eq!(hvk_f.to_string(), TV_HVK);
        assert_eq!(mu_f.to_string(), TV_MU);
        assert_eq!(seed.to_string(), TV_SEED);
        assert_eq!(c[..8], TV_C8);
    }

    const TV_HVK: &str =
        "7803450724710030122587702711219062597393320311165011303546291748917079827821field";
    const TV_MU: &str =
        "1815426726825830009630592732764410231526384316640965056299432924258112820763field";
    const TV_SEED: &str =
        "6675601086141606620054152800982045181443303276279972638616535119899786644599field";
    const TV_C8: [u16; 8] = [5928, 12084, 2764, 10979, 3075, 5019, 4130, 752];

    #[test]
    fn non_canonical_mu() {
        // p - 1 is the largest canonical value; p (= p - 1 + 1) is not.
        let p = Field::from_str(
            "8444461749428370424248824938781546531375899335154063827935233455917409239040field")
            .unwrap();
        let mut b = field_to_bytes(&p);
        assert!(mu_is_valid(&b));
        b[0] = b[0].wrapping_add(1);
        assert!(!mu_is_valid(&b));
        assert!(!mu_is_valid(&[0xFFu8; 32]));
    }
}
