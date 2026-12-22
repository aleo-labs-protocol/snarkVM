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

mod metadata;
pub use metadata::*;

mod bytes;
mod genesis;
mod merkle;
mod serialize;
mod string;
mod verify;

use crate::{Ratifications, Transactions};
use console::{
    network::prelude::*,
    program::{HEADER_DEPTH, HeaderLeaf, HeaderPath, HeaderTree},
    types::Field,
};
use snarkvm_synthesizer_program::FinalizeOperation;

use anyhow::Context;

/// The number of bytes in a root of a version 2 header.
const DIGEST_ROOT_SIZE_IN_BYTES: usize = 64;
/// The digits of lowercase hex.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Returns the lowercase hex string of the given bytes.
fn to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        hex.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    hex
}

/// Returns the bytes that the given string encodes, if it is `2 * SIZE` characters of lowercase hex.
fn from_hex<const SIZE: usize>(hex: &str) -> Option<[u8; SIZE]> {
    let hex = hex.as_bytes();
    if hex.len() != 2 * SIZE {
        return None;
    }
    let digit = |character: u8| match character {
        b'0'..=b'9' => Some(character - b'0'),
        b'a'..=b'f' => Some(character - b'a' + 10),
        _ => None,
    };
    let mut bytes = [0u8; SIZE];
    for (byte, pair) in bytes.iter_mut().zip_eq(hex.chunks_exact(2)) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(bytes)
}

/// The header for the block contains metadata that uniquely identifies the block.
///
/// A version 1 header holds five roots that are field elements. A version 2 header holds the five roots as
/// 64-byte digests, and also the 64-byte root of the record commitment tree.
///
/// `FromBytes`, `FromStr` and `Deserialize` read a version 1 header only. They reject a version 2 header, because
/// they read data from peers, and a node that accepts a version 2 header there disagrees with a node that rejects it.
/// [`Header::read_le_any_version`] and [`Header::from_str_any_version`] read both versions.
/// `ToBytes`, `Display` and `Serialize` write both versions.
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct Header<N: Network> {
    /// The Merkle root representing the blocks in the ledger up to the previous block.
    previous_state_root: N::StateRoot,
    /// The roots of the block contents, in the layout of the header version.
    roots: HeaderRoots<N>,
    /// The metadata of the block.
    metadata: Metadata<N>,
}

/// The roots of the block contents in a block header, in the layout of one header version.
// The header is `Copy`, so the larger variant cannot be in a `Box`.
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
enum HeaderRoots<N: Network> {
    /// The roots in a version 1 header.
    V1 {
        /// The Merkle root representing the transactions in the block.
        transactions_root: Field<N>,
        /// The Merkle root representing the on-chain finalize including the current block.
        finalize_root: Field<N>,
        /// The Merkle root representing the ratifications in the block.
        ratifications_root: Field<N>,
        /// The solutions root of the puzzle.
        solutions_root: Field<N>,
        /// The subdag Merkle root of the authority.
        subdag_root: Field<N>,
    },
    /// The roots in a version 2 header.
    V2 {
        /// The root representing the transactions in the block.
        transactions_root: [u8; DIGEST_ROOT_SIZE_IN_BYTES],
        /// The root representing the on-chain finalize including the current block.
        finalize_root: [u8; DIGEST_ROOT_SIZE_IN_BYTES],
        /// The root representing the ratifications in the block.
        ratifications_root: [u8; DIGEST_ROOT_SIZE_IN_BYTES],
        /// The solutions root of the puzzle.
        solutions_root: [u8; DIGEST_ROOT_SIZE_IN_BYTES],
        /// The subdag root of the authority.
        subdag_root: [u8; DIGEST_ROOT_SIZE_IN_BYTES],
        /// The root of the record commitment tree.
        commitments_root: [u8; DIGEST_ROOT_SIZE_IN_BYTES],
    },
}

/// A root in a block header: a field element in a version 1 header, or a 64-byte digest in a version 2 header.
///
/// A digest has no field element. [`HeaderRoot::to_legacy_field`] returns an error for it.
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub enum HeaderRoot<N: Network> {
    /// A field element.
    Legacy(Field<N>),
    /// A 64-byte digest.
    Digest([u8; 64]),
}

impl<N: Network> HeaderRoot<N> {
    /// Returns the field element of a version 1 root. Returns an error if the root is a digest.
    pub fn to_legacy_field(&self) -> Result<Field<N>> {
        match self {
            Self::Legacy(field) => Ok(*field),
            Self::Digest(..) => bail!("The header root '{self}' is a digest, not a field element"),
        }
    }

    /// Returns the digest of a version 2 root. Returns an error if the root is a field element.
    pub fn to_digest(&self) -> Result<[u8; 64]> {
        match self {
            Self::Legacy(..) => bail!("The header root '{self}' is a field element, not a digest"),
            Self::Digest(digest) => Ok(*digest),
        }
    }
}

impl<N: Network> Header<N> {
    /// Initializes a new version 1 block header with the given inputs.
    pub fn from(
        previous_state_root: N::StateRoot,
        transactions_root: Field<N>,
        finalize_root: Field<N>,
        ratifications_root: Field<N>,
        solutions_root: Field<N>,
        subdag_root: Field<N>,
        metadata: Metadata<N>,
    ) -> Result<Self> {
        // Construct a new block header.
        let header = Self {
            previous_state_root,
            roots: HeaderRoots::V1 {
                transactions_root,
                finalize_root,
                ratifications_root,
                solutions_root,
                subdag_root,
            },
            metadata,
        };
        // Ensure the header is valid.
        header.check_validity().with_context(|| "Invalid block header")?;
        Ok(header)
    }

    /// Initializes a new version 2 block header with the given inputs.
    ///
    /// No consensus version accepts a version 2 header: [`Self::check_validity`] and [`Self::verify`] return an
    /// error for it, and it has no header root.
    pub fn from_digest_roots(
        previous_state_root: N::StateRoot,
        transactions_root: [u8; 64],
        finalize_root: [u8; 64],
        ratifications_root: [u8; 64],
        solutions_root: [u8; 64],
        subdag_root: [u8; 64],
        commitments_root: [u8; 64],
        metadata: Metadata<N>,
    ) -> Result<Self> {
        // The genesis header is a version 1 header.
        ensure!(metadata.height() != 0u32, "Invalid block header: a version 2 header cannot be at height 0");
        // Ensure the header is well-formed.
        metadata.check_validity().with_context(|| "Invalid block header: invalid metadata")?;
        ensure!(*previous_state_root != Field::zero(), "Invalid block header: previous state root cannot be zero");
        let zero = [0u8; 64];
        ensure!(transactions_root != zero, "Invalid block header: transactions root cannot be zero");
        ensure!(finalize_root != zero, "Invalid block header: finalize root cannot be zero");
        ensure!(ratifications_root != zero, "Invalid block header: ratifications root cannot be zero");
        // Construct a new block header.
        Ok(Self {
            previous_state_root,
            roots: HeaderRoots::V2 {
                transactions_root,
                finalize_root,
                ratifications_root,
                solutions_root,
                subdag_root,
                commitments_root,
            },
            metadata,
        })
    }

    /// Returns `true` if the block header is a well-formed version 1 header.
    ///
    /// Consider using [`Self::check_validity`] to get more information on invalid block headers.
    pub fn is_valid(&self) -> bool {
        self.check_validity().is_ok()
    }

    /// Returns `Ok(())` if the block header is well-formed, and error describing (one of) the problem(s) in the block header.
    ///
    /// Returns an error for a version 2 header, which no consensus version accepts.
    pub fn check_validity(&self) -> Result<()> {
        let HeaderRoots::V1 { transactions_root, finalize_root, ratifications_root, .. } = &self.roots else {
            bail!("Block header version {} is not supported", self.version());
        };

        if self.height() == 0u32 {
            if !self.is_genesis()? {
                bail!("Block at height 0 is not a gensis block");
            }
            return Ok(());
        }

        self.metadata.check_validity().with_context(|| "Invalid metadata")?;

        ensure!(*self.previous_state_root != Field::zero(), "Previous state root cannot be zero");
        ensure!(*transactions_root != Field::zero(), "Transactions root cannot be zero");
        ensure!(*finalize_root != Field::zero(), "Finalize root cannot be zero");
        ensure!(*ratifications_root != Field::zero(), "Ratifications root cannot be zero");

        Ok(())
    }

    /// Returns the version of the block header.
    pub const fn version(&self) -> u8 {
        match self.roots {
            HeaderRoots::V1 { .. } => 1,
            HeaderRoots::V2 { .. } => 2,
        }
    }

    /// Returns the previous state root from the block header.
    pub const fn previous_state_root(&self) -> N::StateRoot {
        self.previous_state_root
    }

    /// Returns the transactions root in the block header.
    pub const fn transactions_root(&self) -> HeaderRoot<N> {
        match self.roots {
            HeaderRoots::V1 { transactions_root, .. } => HeaderRoot::Legacy(transactions_root),
            HeaderRoots::V2 { transactions_root, .. } => HeaderRoot::Digest(transactions_root),
        }
    }

    /// Returns the finalize root in the block header.
    pub const fn finalize_root(&self) -> HeaderRoot<N> {
        match self.roots {
            HeaderRoots::V1 { finalize_root, .. } => HeaderRoot::Legacy(finalize_root),
            HeaderRoots::V2 { finalize_root, .. } => HeaderRoot::Digest(finalize_root),
        }
    }

    /// Returns the ratifications root in the block header.
    pub const fn ratifications_root(&self) -> HeaderRoot<N> {
        match self.roots {
            HeaderRoots::V1 { ratifications_root, .. } => HeaderRoot::Legacy(ratifications_root),
            HeaderRoots::V2 { ratifications_root, .. } => HeaderRoot::Digest(ratifications_root),
        }
    }

    /// Returns the solutions root in the block header.
    pub const fn solutions_root(&self) -> HeaderRoot<N> {
        match self.roots {
            HeaderRoots::V1 { solutions_root, .. } => HeaderRoot::Legacy(solutions_root),
            HeaderRoots::V2 { solutions_root, .. } => HeaderRoot::Digest(solutions_root),
        }
    }

    /// Returns the subdag root in the block header.
    pub const fn subdag_root(&self) -> HeaderRoot<N> {
        match self.roots {
            HeaderRoots::V1 { subdag_root, .. } => HeaderRoot::Legacy(subdag_root),
            HeaderRoots::V2 { subdag_root, .. } => HeaderRoot::Digest(subdag_root),
        }
    }

    /// Returns the root of the record commitment tree in the block header. A version 1 header has none.
    pub const fn commitments_root(&self) -> Option<[u8; 64]> {
        match self.roots {
            HeaderRoots::V1 { .. } => None,
            HeaderRoots::V2 { commitments_root, .. } => Some(commitments_root),
        }
    }

    /// Returns the metadata in the block header.
    pub const fn metadata(&self) -> &Metadata<N> {
        &self.metadata
    }

    /// Returns the network ID of the block.
    pub const fn network(&self) -> u16 {
        self.metadata.network()
    }

    /// Returns the round number of the block.
    pub const fn round(&self) -> u64 {
        self.metadata.round()
    }

    /// Returns the height of the block.
    pub const fn height(&self) -> u32 {
        self.metadata.height()
    }

    /// Returns the cumulative weight for this block.
    pub const fn cumulative_weight(&self) -> u128 {
        self.metadata.cumulative_weight()
    }

    /// Returns the cumulative proof target for this block.
    pub const fn cumulative_proof_target(&self) -> u128 {
        self.metadata.cumulative_proof_target()
    }

    /// Returns the coinbase target for this block.
    pub const fn coinbase_target(&self) -> u64 {
        self.metadata.coinbase_target()
    }

    /// Returns the proof target for this block.
    pub const fn proof_target(&self) -> u64 {
        self.metadata.proof_target()
    }

    /// Returns the coinbase target of the last coinbase.
    pub const fn last_coinbase_target(&self) -> u64 {
        self.metadata.last_coinbase_target()
    }

    /// Returns the Unix timestamp (UTC) of the last coinbase.
    pub const fn last_coinbase_timestamp(&self) -> i64 {
        self.metadata.last_coinbase_timestamp()
    }

    /// Returns the Unix timestamp (UTC) for this block.
    pub const fn timestamp(&self) -> i64 {
        self.metadata.timestamp()
    }
}

#[cfg(test)]
pub mod test_helpers {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    /// Samples a block header.
    pub(crate) fn sample_block_header(rng: &mut TestRng) -> Header<CurrentNetwork> {
        *crate::test_helpers::sample_genesis_block(rng).header()
    }

    /// The bytes of a version 1 header at height 1,000,000 with random roots, encoded as hex.
    pub(crate) const PINNED_V1_HEADER_HEX: &str = "015ab9f3f9cc24632dad1e73e44b36a278f2d3cbfdeab143c43fb2c75fa2588d0ef95102c558bb8aba146cc7ac42603651046895714c7f63a457610324cb659a0c46e02b0d9a525a6b06c7cfbda41fb2183decacc559cbd8e4bd5ae83aa934f609bc9d12ad81a060d27784caaa9d4399527da8deb39e286503528c838897a305096a626b605cb62038e928692e0d9a85d5caf0a40228f271b1f97e39932803d203b28f1942e9fb7a3ff6f8624fbae5fb228d30716ae07911ea3d2650971644710501000051420f000000000040420f0079df0d86487000000000000000000000b168de3a00000000000000000000000000000040000000000000001000000000fbffff3f000000000084d866000000001092d86600000000";

    /// The header root of the header in [`PINNED_V1_HEADER_HEX`].
    pub(crate) const PINNED_V1_HEADER_ROOT: &str =
        "640923598981203231823416050480109508142196817828750392974948059160262885621field";

    /// Returns the bytes encoded by the hex string `hex`.
    pub(crate) fn decode_hex(hex: &str) -> Vec<u8> {
        // The hex constants in these tests are well-formed, so `unwrap` does not panic.
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    /// Returns the header in [`PINNED_V1_HEADER_HEX`].
    pub(crate) fn pinned_v1_header() -> Header<CurrentNetwork> {
        // The pinned bytes encode a valid header, so `unwrap` does not panic.
        Header::read_le(&decode_hex(PINNED_V1_HEADER_HEX)[..]).unwrap()
    }

    /// The JSON-string of the header in [`PINNED_V1_HEADER_HEX`].
    pub(crate) const PINNED_V1_HEADER_JSON: &str = r#"{"previous_state_root":"sr1t2ul87wvy33jmtg7w0jykd4z0red8jlaa2c583plktr4lgjc358qpjfnv4","transactions_root":"5700551184017900177373118934952432244543062246938500912890287982014120481273field","finalize_root":"4505823468429597895720947114456241365803193176773322017240272865759003926598field","ratifications_root":"4080778942556350445959629100068232009363031225385723724444204869059083410876field","solutions_root":"1727998228494726288812002644341811767017448305178785269085032081140593943146field","subdag_root":"2461687889041825392147938658027390849245878690337123959590288754612297633714field","metadata":{"network":0,"round":1000017,"height":1000000,"cumulative_weight":"123456789012345","cumulative_proof_target":"987654321","coinbase_target":1073741824,"proof_target":268435456,"last_coinbase_target":1073741819,"last_coinbase_timestamp":1725465600,"timestamp":1725469200}}"#;

    /// The bytes of the header that [`pinned_v2_header`] returns, encoded as hex.
    pub(crate) const PINNED_V2_HEADER_HEX: &str = "025ab9f3f9cc24632dad1e73e44b36a278f2d3cbfdeab143c43fb2c75fa2588d0e000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfefffffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0dfdedddcdbdad9d8d7d6d5d4d3d2d1d0cfcecdcccbcac9c8c7c6c5c4c3c2c1c00104070a0d101316191c1f2225282b2e3134373a3d404346494c4f5255585b5e6164676a6d707376797c7f8285888b8e9194979a9da0a3a6a9acafb2b5b8bbbe01000051420f000000000040420f0079df0d86487000000000000000000000b168de3a00000000000000000000000000000040000000000000001000000000fbffff3f000000000084d866000000001092d86600000000";

    /// The JSON-string of the header that [`pinned_v2_header`] returns.
    pub(crate) const PINNED_V2_HEADER_JSON: &str = r#"{"previous_state_root":"sr1t2ul87wvy33jmtg7w0jykd4z0red8jlaa2c583plktr4lgjc358qpjfnv4","transactions_root":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f","finalize_root":"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f","ratifications_root":"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf","solutions_root":"c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff","subdag_root":"fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0dfdedddcdbdad9d8d7d6d5d4d3d2d1d0cfcecdcccbcac9c8c7c6c5c4c3c2c1c0","commitments_root":"0104070a0d101316191c1f2225282b2e3134373a3d404346494c4f5255585b5e6164676a6d707376797c7f8285888b8e9194979a9da0a3a6a9acafb2b5b8bbbe","metadata":{"network":0,"round":1000017,"height":1000000,"cumulative_weight":"123456789012345","cumulative_proof_target":"987654321","coinbase_target":1073741824,"proof_target":268435456,"last_coinbase_target":1073741819,"last_coinbase_timestamp":1725465600,"timestamp":1725469200}}"#;

    /// The number of bytes in the byte form of a version 2 header.
    pub(crate) const V2_HEADER_SIZE_IN_BYTES: usize = 504;

    /// Returns the bytes `start`, `start + step`, `start + 2 * step`, and so on, modulo 256.
    pub(crate) fn byte_pattern<const SIZE: usize>(start: u8, step: u8) -> [u8; SIZE] {
        let mut bytes = [0u8; SIZE];
        let mut value = start;
        for byte in bytes.iter_mut() {
            *byte = value;
            value = value.wrapping_add(step);
        }
        bytes
    }

    /// Returns a version 2 header with fixed roots, and with the previous state root and the metadata of
    /// [`pinned_v1_header`].
    pub(crate) fn pinned_v2_header() -> Header<CurrentNetwork> {
        let header = pinned_v1_header();
        // The header is not at height 0, and its state root and its roots are not zero, so `unwrap` does not panic.
        Header::from_digest_roots(
            header.previous_state_root(),
            byte_pattern(0x00, 1),
            byte_pattern(0x40, 1),
            byte_pattern(0x80, 1),
            byte_pattern(0xc0, 1),
            byte_pattern(0xff, 0xff),
            byte_pattern(0x01, 3),
            *header.metadata(),
        )
        .unwrap()
    }

    /// Samples a version 1 header with random roots, and with the metadata of [`pinned_v1_header`].
    pub(crate) fn sample_block_header_v1(rng: &mut TestRng) -> Header<CurrentNetwork> {
        // The header is not at height 0, and a random field is zero with negligible probability, so `unwrap`
        // does not panic.
        Header::from(
            Field::<CurrentNetwork>::rand(rng).into(),
            Field::rand(rng),
            Field::rand(rng),
            Field::rand(rng),
            Field::rand(rng),
            Field::rand(rng),
            *pinned_v1_header().metadata(),
        )
        .unwrap()
    }

    /// Samples a version 2 header with random roots, and with the metadata of [`pinned_v1_header`].
    pub(crate) fn sample_block_header_v2(rng: &mut TestRng) -> Header<CurrentNetwork> {
        // The header is not at height 0, and a random root is zero with negligible probability, so `unwrap`
        // does not panic.
        Header::from_digest_roots(
            Field::<CurrentNetwork>::rand(rng).into(),
            rng.random(),
            rng.random(),
            rng.random(),
            rng.random(),
            rng.random(),
            rng.random(),
            *pinned_v1_header().metadata(),
        )
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::{test_helpers::*, *};

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_hex() {
        let rng = &mut TestRng::default();

        assert_eq!(to_hex(&[]), "");
        assert_eq!(to_hex(&[0x00, 0x09, 0x0a, 0x7f, 0x80, 0xff]), "00090a7f80ff");
        assert_eq!(from_hex::<6>("00090a7f80ff"), Some([0x00, 0x09, 0x0a, 0x7f, 0x80, 0xff]));

        for _ in 0..100 {
            let bytes: [u8; 64] = rng.random();
            let hex = to_hex(&bytes);
            assert_eq!(hex.len(), 128);
            assert_eq!(from_hex::<64>(&hex), Some(bytes));
            // The string has another number of bytes.
            assert_eq!(from_hex::<63>(&hex), None);
            assert_eq!(from_hex::<65>(&hex), None);
            assert_eq!(from_hex::<64>(&hex[1..]), None);
            assert_eq!(from_hex::<64>(&format!("{hex}0")), None);
            // A digit is not lowercase hex.
            for invalid in ["A", "F", "g", "x", " ", "+", "/", ":", "`", "é"] {
                assert_eq!(from_hex::<64>(&format!("{invalid}{}", &hex[invalid.len()..])), None);
                assert_eq!(from_hex::<64>(&format!("{}{invalid}", &hex[..128 - invalid.len()])), None);
            }
        }
    }

    #[test]
    fn test_header_root() -> Result<()> {
        let rng = &mut TestRng::default();

        let field = Field::<CurrentNetwork>::rand(rng);
        let legacy = HeaderRoot::Legacy(field);
        assert_eq!(legacy.to_legacy_field()?, field);
        assert!(legacy.to_digest().is_err());
        assert_eq!(legacy.to_string(), field.to_string());
        assert_eq!(format!("{legacy:?}"), field.to_string());

        let bytes: [u8; 64] = rng.random();
        let digest = HeaderRoot::<CurrentNetwork>::Digest(bytes);
        assert_eq!(digest.to_digest()?, bytes);
        assert!(digest.to_legacy_field().is_err());
        assert_eq!(digest.to_string(), to_hex(&bytes));
        assert_eq!(format!("{digest:?}"), to_hex(&bytes));

        // A digest is not equal to a field, also when the field has the same first 32 bytes.
        let mut padded = [0u8; 64];
        padded[..32].copy_from_slice(&field.to_bytes_le()?);
        assert_ne!(HeaderRoot::Digest(padded), legacy);
        Ok(())
    }

    #[test]
    fn test_version_1_accessors() -> Result<()> {
        let rng = &mut TestRng::default();

        let state_root = Field::<CurrentNetwork>::rand(rng).into();
        let roots: [Field<CurrentNetwork>; 5] = core::array::from_fn(|_| Field::rand(rng));
        let metadata = *pinned_v1_header().metadata();
        let header = Header::from(state_root, roots[0], roots[1], roots[2], roots[3], roots[4], metadata)?;

        assert_eq!(header.version(), 1);
        assert!(header.is_valid());
        assert_eq!(header.previous_state_root(), state_root);
        assert_eq!(header.transactions_root(), HeaderRoot::Legacy(roots[0]));
        assert_eq!(header.finalize_root(), HeaderRoot::Legacy(roots[1]));
        assert_eq!(header.ratifications_root(), HeaderRoot::Legacy(roots[2]));
        assert_eq!(header.solutions_root(), HeaderRoot::Legacy(roots[3]));
        assert_eq!(header.subdag_root(), HeaderRoot::Legacy(roots[4]));
        assert_eq!(header.commitments_root(), None);
        assert_eq!(header.metadata(), &metadata);
        Ok(())
    }

    #[test]
    fn test_version_2_accessors() -> Result<()> {
        let rng = &mut TestRng::default();

        let state_root = Field::<CurrentNetwork>::rand(rng).into();
        let roots: [[u8; 64]; 5] = rng.random();
        let commitments_root: [u8; 64] = rng.random();
        let metadata = *pinned_v1_header().metadata();
        let header = Header::<CurrentNetwork>::from_digest_roots(
            state_root,
            roots[0],
            roots[1],
            roots[2],
            roots[3],
            roots[4],
            commitments_root,
            metadata,
        )?;

        assert_eq!(header.version(), 2);
        assert_eq!(header.previous_state_root(), state_root);
        assert_eq!(header.transactions_root(), HeaderRoot::Digest(roots[0]));
        assert_eq!(header.finalize_root(), HeaderRoot::Digest(roots[1]));
        assert_eq!(header.ratifications_root(), HeaderRoot::Digest(roots[2]));
        assert_eq!(header.solutions_root(), HeaderRoot::Digest(roots[3]));
        assert_eq!(header.subdag_root(), HeaderRoot::Digest(roots[4]));
        assert_eq!(header.commitments_root(), Some(commitments_root));
        assert_eq!(header.metadata(), &metadata);

        // No root of a version 2 header gives a field.
        assert!(header.transactions_root().to_legacy_field().is_err());
        assert!(header.finalize_root().to_legacy_field().is_err());
        assert!(header.ratifications_root().to_legacy_field().is_err());
        assert!(header.solutions_root().to_legacy_field().is_err());
        assert!(header.subdag_root().to_legacy_field().is_err());
        Ok(())
    }

    #[test]
    fn test_version_2_is_not_valid() {
        let rng = &mut TestRng::default();

        for header in [pinned_v2_header(), sample_block_header_v2(rng)] {
            assert!(!header.is_valid());
            let error = header.check_validity().unwrap_err();
            assert_eq!(error.to_string(), "Block header version 2 is not supported");
            assert!(!header.is_genesis().unwrap());
        }
    }

    #[test]
    fn test_from_digest_roots_rejects_malformed_headers() {
        let rng = &mut TestRng::default();

        let state_root: <CurrentNetwork as Network>::StateRoot = Field::<CurrentNetwork>::rand(rng).into();
        let root: [u8; 64] = rng.random();
        let commitments_root: [u8; 64] = rng.random();
        let metadata = *pinned_v1_header().metadata();
        let zero = [0u8; 64];
        let zero_state_root: <CurrentNetwork as Network>::StateRoot = Field::<CurrentNetwork>::zero().into();

        // Returns the error message for the given inputs.
        let error = |state_root, roots: [[u8; 64]; 5], commitments_root, metadata| {
            Header::<CurrentNetwork>::from_digest_roots(
                state_root,
                roots[0],
                roots[1],
                roots[2],
                roots[3],
                roots[4],
                commitments_root,
                metadata,
            )
            .map(|_| ())
            .map_err(|error| error.to_string())
        };

        // The control is accepted. A zero solutions root, subdag root and commitments root are accepted.
        assert_eq!(error(state_root, [root; 5], commitments_root, metadata), Ok(()));
        assert_eq!(error(state_root, [root, root, root, zero, zero], [0u8; 64], metadata), Ok(()));

        // A version 2 header at height 0 is rejected.
        let genesis_metadata = Metadata::genesis().unwrap();
        let message = error(state_root, [root; 5], commitments_root, genesis_metadata).unwrap_err();
        assert!(message.contains("cannot be at height 0"), "{message}");
        let message = error(zero_state_root, [root; 5], commitments_root, genesis_metadata).unwrap_err();
        assert!(message.contains("cannot be at height 0"), "{message}");

        // A zero previous state root, transactions root, finalize root or ratifications root is rejected.
        let message = error(zero_state_root, [root; 5], commitments_root, metadata).unwrap_err();
        assert!(message.contains("previous state root cannot be zero"), "{message}");
        let message = error(state_root, [zero, root, root, root, root], commitments_root, metadata).unwrap_err();
        assert!(message.contains("transactions root cannot be zero"), "{message}");
        let message = error(state_root, [root, zero, root, root, root], commitments_root, metadata).unwrap_err();
        assert!(message.contains("finalize root cannot be zero"), "{message}");
        let message = error(state_root, [root, root, zero, root, root], commitments_root, metadata).unwrap_err();
        assert!(message.contains("ratifications root cannot be zero"), "{message}");
    }
}
