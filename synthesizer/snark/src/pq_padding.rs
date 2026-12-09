// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkVM library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Load-test settings that make proofs cost what a post-quantum proof would.
//!
//! A version 2 [`Proof`](crate::Proof) carries a padding blob after the Varuna proof. The blob stands in
//! for the bytes of a larger proof: it travels, is stored and is decoded, but verification ignores it.
//! The extra verification time stands in for a slower verifier: it is spent by busy-spinning on the
//! verifying thread after each real Varuna verification.
//!
//! Every setting is read once, from the environment, on first use:
//! - `PQ_PROOF_PADDING_DECODE`: `none` (default) or `field`. With `field`, a proof whose padding is not a
//!   sequence of canonical 32-byte little-endian scalar field elements fails to deserialize.
//! - `PQ_VERIFY_EXTRA_US_EXECUTION`: microseconds to spin after verifying an execution proof (default 0).
//! - `PQ_VERIFY_EXTRA_US_FEE`: microseconds to spin after verifying a fee proof (default 0).
//!
//! Hazard: every node of a network must use the same `PQ_PROOF_PADDING_DECODE`, as it decides which
//! transactions deserialize.

use console::network::prelude::*;

use std::{
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// The environment variable that selects the [`PaddingDecode`] mode.
pub const ENV_DECODE: &str = "PQ_PROOF_PADDING_DECODE";
/// The environment variable that sets the extra verification time per execution proof, in microseconds.
pub const ENV_EXTRA_US_EXECUTION: &str = "PQ_VERIFY_EXTRA_US_EXECUTION";
/// The environment variable that sets the extra verification time per fee proof, in microseconds.
pub const ENV_EXTRA_US_FEE: &str = "PQ_VERIFY_EXTRA_US_FEE";

/// The size of one padding element in `field` mode, in bytes.
pub const FIELD_ELEMENT_SIZE: usize = 32;

/// How a node decodes the padding blob of a version 2 proof.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PaddingDecode {
    /// The blob is read and kept, with no check.
    None,
    /// Every 32-byte chunk of the blob must decode to a canonical scalar field element.
    Field,
}

impl FromStr for PaddingDecode {
    type Err = Error;

    fn from_str(string: &str) -> Result<Self> {
        match string {
            "none" => Ok(Self::None),
            "field" => Ok(Self::Field),
            _ => bail!("Invalid padding decode mode '{string}' (expected 'none' or 'field')"),
        }
    }
}

/// How the padding tool fills a padding blob.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PaddingKind {
    /// Uniformly random scalar field elements, each 32 bytes, little-endian and canonical.
    /// They pass both decode modes.
    Field,
    /// Uniformly random bytes. They pass only the `none` decode mode.
    Bytes,
}

impl FromStr for PaddingKind {
    type Err = Error;

    fn from_str(string: &str) -> Result<Self> {
        match string {
            "field" => Ok(Self::Field),
            "bytes" => Ok(Self::Bytes),
            _ => bail!("Invalid padding kind '{string}' (expected 'field' or 'bytes')"),
        }
    }
}

/// The load-test settings, read once from the environment.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PaddingConfig {
    /// How the padding blob is decoded.
    pub decode: PaddingDecode,
    /// The extra time spent after verifying an execution proof.
    pub extra_verify_execution: Duration,
    /// The extra time spent after verifying a fee proof.
    pub extra_verify_fee: Duration,
}

impl Default for PaddingConfig {
    fn default() -> Self {
        Self { decode: PaddingDecode::None, extra_verify_execution: Duration::ZERO, extra_verify_fee: Duration::ZERO }
    }
}

impl PaddingConfig {
    /// Reads the settings from the environment. An unset variable takes its default.
    pub fn from_env() -> Result<Self> {
        let read_micros = |name: &str| -> Result<Duration> {
            match std::env::var(name) {
                Ok(value) => Ok(Duration::from_micros(
                    value.trim().parse::<u64>().map_err(|e| anyhow!("Invalid '{name}' value '{value}': {e}"))?,
                )),
                Err(std::env::VarError::NotPresent) => Ok(Duration::ZERO),
                Err(e) => bail!("Invalid '{name}': {e}"),
            }
        };
        let decode = match std::env::var(ENV_DECODE) {
            Ok(value) => PaddingDecode::from_str(value.trim())?,
            Err(std::env::VarError::NotPresent) => PaddingDecode::None,
            Err(e) => bail!("Invalid '{ENV_DECODE}': {e}"),
        };
        Ok(Self {
            decode,
            extra_verify_execution: read_micros(ENV_EXTRA_US_EXECUTION)?,
            extra_verify_fee: read_micros(ENV_EXTRA_US_FEE)?,
        })
    }
}

static CONFIG: OnceLock<PaddingConfig> = OnceLock::new();

/// Returns the load-test settings, reading them from the environment on the first call.
///
/// # Panics
/// Panics if a variable is set to an invalid value. Call this at startup to fail early.
pub fn config() -> &'static PaddingConfig {
    CONFIG.get_or_init(|| match PaddingConfig::from_env() {
        Ok(config) => config,
        Err(error) => panic!("Invalid proof padding settings: {error}"),
    })
}

/// Counts of proof verifications and of the time spun after them, since the process started.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct VerificationCounters {
    /// The execution proofs verified.
    pub execution_proofs: u64,
    /// The fee proofs verified.
    pub fee_proofs: u64,
    /// The total time spun after verifications, in microseconds.
    pub spin_micros: u64,
}

static EXECUTION_PROOFS: AtomicU64 = AtomicU64::new(0);
static FEE_PROOFS: AtomicU64 = AtomicU64::new(0);
static SPIN_MICROS: AtomicU64 = AtomicU64::new(0);

/// Returns the verification counters.
pub fn verification_counters() -> VerificationCounters {
    VerificationCounters {
        execution_proofs: EXECUTION_PROOFS.load(Ordering::Relaxed),
        fee_proofs: FEE_PROOFS.load(Ordering::Relaxed),
        spin_micros: SPIN_MICROS.load(Ordering::Relaxed),
    }
}

/// Counts an execution proof verification, then spins for the configured extra time.
pub fn after_execution_proof_verification() {
    EXECUTION_PROOFS.fetch_add(1, Ordering::Relaxed);
    spin(config().extra_verify_execution);
}

/// Counts a fee proof verification, then spins for the configured extra time.
pub fn after_fee_proof_verification() {
    FEE_PROOFS.fetch_add(1, Ordering::Relaxed);
    spin(config().extra_verify_fee);
}

/// Busy-waits on the calling thread for `duration`, so the time is spent on a core, as a verifier would.
fn spin(duration: Duration) {
    if duration.is_zero() {
        return;
    }
    let start = Instant::now();
    while start.elapsed() < duration {
        std::hint::spin_loop();
    }
    SPIN_MICROS.fetch_add(u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX), Ordering::Relaxed);
}

/// Reads a padding blob of `length` bytes and checks it as `decode` requires.
pub(crate) fn read_padding<N: Network, R: Read>(
    mut reader: R,
    length: usize,
    decode: PaddingDecode,
) -> IoResult<Vec<u8>> {
    // Bound the blob by the largest transaction, so a length prefix cannot force a large allocation.
    if length > N::LATEST_MAX_TRANSACTION_SIZE() {
        return Err(error(format!("Proof padding of {length} bytes exceeds the maximum transaction size")));
    }
    let mut padding = Vec::with_capacity(length);
    reader.by_ref().take(length as u64).read_to_end(&mut padding)?;
    if padding.len() != length {
        return Err(error("Proof padding is shorter than its length prefix"));
    }
    if decode == PaddingDecode::Field {
        check_field_elements::<N>(&padding)?;
    }
    Ok(padding)
}

/// Decodes every 32-byte chunk of `padding` as a scalar field element, failing on a non-canonical one.
fn check_field_elements<N: Network>(padding: &[u8]) -> IoResult<()> {
    if !padding.len().is_multiple_of(FIELD_ELEMENT_SIZE) {
        return Err(error("Proof padding is not a whole number of field elements"));
    }
    for chunk in padding.chunks_exact(FIELD_ELEMENT_SIZE) {
        // The decoded element is passed to `black_box`, so the conversion out of bytes is not optimized away.
        std::hint::black_box(N::Field::read_le(chunk)?);
    }
    Ok(())
}

/// Returns a padding blob of `num_bytes` bytes, filled as `kind` says.
///
/// With [`PaddingKind::Field`], `num_bytes` is rounded down to a whole number of field elements.
pub fn sample_padding<N: Network, R: Rng + CryptoRng>(num_bytes: usize, kind: PaddingKind, rng: &mut R) -> Vec<u8> {
    match kind {
        PaddingKind::Field => {
            let num_elements = num_bytes / FIELD_ELEMENT_SIZE;
            let mut padding = Vec::with_capacity(num_elements * FIELD_ELEMENT_SIZE);
            for _ in 0..num_elements {
                // Writing a field element to a vector cannot fail.
                N::Field::rand(rng).write_le(&mut padding).expect("Failed to write a field element");
            }
            padding
        }
        PaddingKind::Bytes => {
            let mut padding = vec![0u8; num_bytes];
            rng.fill_bytes(&mut padding);
            padding
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_field_padding_is_canonical() {
        let rng = &mut TestRng::default();
        let padding = sample_padding::<CurrentNetwork, _>(1000, PaddingKind::Field, rng);
        assert_eq!(padding.len(), 992);
        read_padding::<CurrentNetwork, _>(&padding[..], padding.len(), PaddingDecode::Field).unwrap();
    }

    #[test]
    fn test_field_mode_rejects_non_canonical_element() {
        let rng = &mut TestRng::default();
        let mut padding = sample_padding::<CurrentNetwork, _>(320, PaddingKind::Field, rng);
        // An element with every bit set exceeds the scalar field modulus.
        padding[64..96].fill(0xFF);
        assert!(read_padding::<CurrentNetwork, _>(&padding[..], padding.len(), PaddingDecode::Field).is_err());
        // The `none` mode accepts the same bytes and keeps them.
        let kept = read_padding::<CurrentNetwork, _>(&padding[..], padding.len(), PaddingDecode::None).unwrap();
        assert_eq!(kept, padding);
    }

    #[test]
    fn test_field_mode_rejects_partial_element() {
        let rng = &mut TestRng::default();
        let padding = sample_padding::<CurrentNetwork, _>(100, PaddingKind::Bytes, rng);
        assert!(read_padding::<CurrentNetwork, _>(&padding[..], 100, PaddingDecode::Field).is_err());
        assert!(read_padding::<CurrentNetwork, _>(&padding[..], 100, PaddingDecode::None).is_ok());
    }

    #[test]
    fn test_random_bytes_fail_field_mode() {
        let rng = &mut TestRng::default();
        let padding = sample_padding::<CurrentNetwork, _>(32 * 64, PaddingKind::Bytes, rng);
        assert!(read_padding::<CurrentNetwork, _>(&padding[..], padding.len(), PaddingDecode::Field).is_err());
    }

    #[test]
    fn test_read_padding_bounds() {
        // A length prefix past the end of the input fails.
        assert!(read_padding::<CurrentNetwork, _>(&[0u8; 10][..], 11, PaddingDecode::None).is_err());
        // A length prefix past the largest transaction fails before reading.
        let too_long = CurrentNetwork::LATEST_MAX_TRANSACTION_SIZE() + 1;
        assert!(read_padding::<CurrentNetwork, _>(&[][..], too_long, PaddingDecode::None).is_err());
    }

    #[test]
    fn test_decode_and_kind_parse() {
        assert_eq!(PaddingDecode::from_str("none").unwrap(), PaddingDecode::None);
        assert_eq!(PaddingDecode::from_str("field").unwrap(), PaddingDecode::Field);
        assert!(PaddingDecode::from_str("Field").is_err());
        assert_eq!(PaddingKind::from_str("field").unwrap(), PaddingKind::Field);
        assert_eq!(PaddingKind::from_str("bytes").unwrap(), PaddingKind::Bytes);
        assert!(PaddingKind::from_str("zero").is_err());
    }
}
