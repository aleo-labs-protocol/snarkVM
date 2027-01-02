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

impl<A: Aleo> Record<A, Plaintext<A>> {
    /// Returns the record commitment.
    pub fn to_commitment(
        &self,
        program_id: &ProgramID<A>,
        record_name: &Identifier<A>,
        record_view_key: &Field<A>,
    ) -> Field<A> {
        // Construct the input as `(program_id || record_name || record)`.
        let mut input = program_id.to_bits_le();
        record_name.write_bits_le(&mut input);
        self.write_bits_le(&mut input);

        // Version 0 - Construct the input as the *record bits* without the version bits.
        let input_v0 = input[..input.len() - 8].to_vec();
        // Version 0 - Compute the BHP hash of the program record.
        let digest = A::hash_bhp1024(&input_v0);

        // Version 1 - Construct the input as the *digest* with the version bits.
        let mut input_v1 = digest.to_bits_le();
        // Append the version bits.
        input_v1.extend_from_slice(&input[input.len() - 8..]);

        // Construct the cm_nonce.
        let cm_nonce = A::hash_to_scalar_psd2(&[A::commitment_domain(), record_view_key.clone()]);
        // Version 1 - Compute the BHP commitment of the program record.
        let commitment = A::commit_bhp512(&input_v1, &cm_nonce);

        // If the record is non-hiding, then return the digest. Otherwise, return the commitment.
        Ternary::ternary(&!self.is_hiding(), &digest, &commitment)
    }
}

impl<A: Aleo> Record<A, Ciphertext<A>> {
    /// Returns the record commitment.
    pub fn to_commitment(
        &self,
        _program_id: &ProgramID<A>,
        _record_name: &Identifier<A>,
        _record_view_key: &Field<A>,
    ) -> Field<A> {
        A::halt("Illegal operation: Record::to_commitment() cannot be invoked on the `Ciphertext` variant.")
    }
}
