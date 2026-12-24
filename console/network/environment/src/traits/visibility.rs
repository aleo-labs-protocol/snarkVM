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

use crate::prelude::*;

pub trait Visibility:
    Equal<Self, Output = Self::Boolean> + ToBytes + FromBytes + ToBits + FromBits + ToFields + FromFields
{
    type Boolean: BooleanTrait;

    /// Ciphertext is opaque until decryption. Plaintext rejects identities outside the record pool.
    fn contains_record_identity(&self) -> bool {
        false
    }

    /// Returns the number of field elements to encode `self`.
    fn size_in_fields(&self) -> Result<u16>;
}
