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

use snarkvm_algorithms::snark::varuna::{VarunaVersion, proof_size as varuna_proof_size};

use super::*;
use crate::pq_padding::{PaddingKind, sample_padding};

mod bytes;
mod parse;
mod serialize;

/// A proof: a Varuna proof, and for a version 2 proof a padding blob that verification ignores.
///
/// The padding stands in for the bytes of a larger proof in load tests; see [`crate::pq_padding`].
#[derive(Clone, PartialEq, Eq)]
pub struct Proof<N: Network> {
    /// The proof.
    proof: varuna::Proof<N::PairingCurve>,
    /// The padding blob. `None` is a version 1 proof, and `Some` a version 2 proof.
    padding: Option<Vec<u8>>,
}

impl<N: Network> Proof<N> {
    /// Initializes a new version 1 proof.
    pub const fn new(proof: varuna::Proof<N::PairingCurve>) -> Self {
        Self { proof, padding: None }
    }

    /// Returns the padding blob, if this is a version 2 proof.
    pub fn padding(&self) -> Option<&[u8]> {
        self.padding.as_deref()
    }

    /// Returns the number of bytes the padding adds to the serialized proof: the blob and its length prefix.
    /// It is zero for a version 1 proof.
    pub fn padding_size_in_bytes(&self) -> usize {
        self.padding.as_ref().map_or(0, |padding| PADDING_LENGTH_PREFIX_SIZE + padding.len())
    }

    /// Returns this proof as a version 2 proof with the given padding blob.
    pub fn with_padding(self, padding: Vec<u8>) -> Self {
        Self { proof: self.proof, padding: Some(padding) }
    }

    /// Returns this proof as a version 1 proof, without padding.
    pub fn without_padding(self) -> Self {
        Self { proof: self.proof, padding: None }
    }

    /// Returns this proof padded so that it serializes to about `target_size` bytes.
    ///
    /// The blob is as large as fits within `target_size`, rounded down to whole field elements for
    /// [`PaddingKind::Field`]. If the unpadded proof already reaches `target_size`, it is returned unpadded.
    pub fn padded_to_size<R: Rng + CryptoRng>(
        self,
        target_size: usize,
        kind: PaddingKind,
        rng: &mut R,
    ) -> Result<Self> {
        let proof = self.without_padding();
        let unpadded_size = proof.to_bytes_le()?.len();
        match target_size.checked_sub(unpadded_size + PADDING_LENGTH_PREFIX_SIZE) {
            Some(blob_size) if target_size > unpadded_size => {
                let padding = sample_padding::<N, R>(blob_size, kind, rng);
                Ok(proof.with_padding(padding))
            }
            _ => Ok(proof),
        }
    }
}

/// The size of the little-endian `u32` length prefix on a version 2 proof's padding blob.
pub const PADDING_LENGTH_PREFIX_SIZE: usize = 4;

impl<N: Network> Deref for Proof<N> {
    type Target = varuna::Proof<N::PairingCurve>;

    fn deref(&self) -> &Self::Target {
        &self.proof
    }
}

/// Computes the size in bytes of the proof as produced by
/// `Proof::write_le` without needing to receive the proof itself.
///
/// *Arguments*:
///  - `batch_sizes`: the batch sizes of the circuits and instances being
///    proved.
///  - `varuna_version`: the version of Varuna being used
///  - `hiding`: indicates whether the proof system is run in ZK mode
///
/// *Returns*:
///  - `Ok(size)` for `VarunaVersion::V2` and `VarunaVersion::V3`, where `size` is the size of the proof
///    in bytes.
///  - `Err` for `VarunaVersion::V1`.
pub fn proof_size<N: Network>(
    batch_sizes: &[usize],
    varuna_version: VarunaVersion,
    hiding_mode: bool,
) -> Result<usize> {
    // The extra 1 byte comes from the serialised version number
    varuna_proof_size::<N::PairingCurve>(batch_sizes, varuna_version, hiding_mode).map(|size| 1 + size)
}
