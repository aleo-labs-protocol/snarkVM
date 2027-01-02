// Copyright (c) 2019-2027 Provable Inc.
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

impl<N: Network, Private: Visibility> Record<N, Private> {
    /// A helper method to derive the tag from the `sk_tag` and commitment.
    pub fn tag(sk_tag: Field<N>, commitment: Field<N>) -> Result<Field<N>> {
        // Compute the tag as `Hash(sk_tag, commitment)`.
        N::hash_psd2(&[sk_tag, commitment])
    }
}
