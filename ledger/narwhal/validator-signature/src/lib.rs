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

//! Validator signatures for batch headers and batch certificates.
//!
//! The author of a batch signs its batch ID, and every validator that endorses the batch signs the
//! same batch ID. Both use the scheme named by [`ActiveScheme`]. Verifying a signature needs the
//! signer's verifying key, which this crate looks up by address in the [`ValidatorKeyRegistry`]
//! of the process.
//!
//! The types here carry signatures and keys as byte strings whose lengths the scheme fixes, so
//! another scheme can replace [`ActiveScheme`] without a change to the types that hold them.

#![forbid(unsafe_code)]
#![warn(clippy::cast_possible_truncation)]

extern crate snarkvm_console as console;

mod registry;
mod scheme;
mod signature;
mod signing_key;
mod verifying_key;

pub use registry::ValidatorKeyRegistry;
pub use scheme::{MlDsa44, ValidatorSignatureScheme};
pub use signature::ValidatorSignature;
pub use signing_key::ValidatorSigningKey;
pub use verifying_key::ValidatorVerifyingKey;

use console::{prelude::*, types::Field};

/// The scheme that signs batch IDs.
pub type ActiveScheme = MlDsa44;

/// The context string that every batch ID signature is bound to.
///
/// FIPS 204 mixes it into the signed message, so a signature made for another purpose with the
/// same key does not verify as a batch ID signature.
pub const BATCH_ID_SIGNATURE_CONTEXT: &[u8] = b"aleo/narwhal/batch-id/v1";

/// Returns the message that a signature on `batch_id` covers: the little-endian bytes of the batch ID.
pub fn batch_id_message<N: Network>(batch_id: Field<N>) -> Result<Vec<u8>> {
    batch_id.to_bytes_le()
}

/// Reads exactly `size` bytes from `reader`.
fn read_exact_vec<R: Read>(mut reader: R, size: usize) -> IoResult<Vec<u8>> {
    let mut bytes = vec![0u8; size];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}
