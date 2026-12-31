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

use super::*;

impl<N: Network> Literal<N> {
    pub(crate) const SHORT_IDENTITY_BITS: usize = ShortIdentity::SIZE_IN_BYTES * 8;
    pub(crate) const SHORT_IDENTITY_VARIANT: u8 = 18;

    /// The byte encoding distinguishes the two forms of an address.
    pub fn variant(&self) -> u8 {
        match self {
            Self::Address(crate::Identity::New(_)) => Self::SHORT_IDENTITY_VARIANT,
            _ => self.to_type().type_id(),
        }
    }

    /// Plaintext bits identify an address by its type ID and distinguish the two forms by length.
    pub(crate) fn variant_from_plaintext(type_id: u8, size: u16) -> Result<u8> {
        ensure!(type_id != Self::SHORT_IDENTITY_VARIANT, "The plaintext type ID of an address is zero");
        if type_id == LiteralType::Address.type_id() && usize::from(size) == Self::SHORT_IDENTITY_BITS {
            Ok(Self::SHORT_IDENTITY_VARIANT)
        } else {
            Ok(type_id)
        }
    }
}
