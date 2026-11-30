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
use crate::stack::deploy::NoRng;

impl<N: Network> Stack<N> {
    /// Synthesizes the proving key and verifying key for the given function name.
    #[inline]
    pub fn synthesize_key<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        &self,
        function_name: &Identifier<N>,
        // Unused. Key synthesis draws no randomness.
        _rng: &mut R,
    ) -> Result<()> {
        // If the proving and verifying key already exist, skip the synthesis for this function.
        if self.contains_proving_key(function_name) && self.contains_verifying_key(function_name) {
            return Ok(());
        }

        // Retrieve the function input types.
        let input_types = self.get_function(function_name)?.input_types();
        // Initialize the burner private key. Without values, no request is signed with it.
        let burner_private_key = PrivateKey::try_from(Field::zero())?;
        // The circuit is synthesized without values, so the values of the request are placeholders.
        let request = Request::placeholder(
            Address::zero(),
            *self.program_id(),
            *function_name,
            self.placeholder_inputs(&input_types)?,
            &input_types,
            false,
        )?;

        // Initialize the authorization.
        let authorization = Authorization::new(request.clone());
        // Initialize the call stack.
        let call_stack = CallStack::Synthesize(vec![request], burner_private_key, authorization);
        // Synthesize the circuit. A root call has no caller and no root `tvk`.
        let _response = self.execute_function::<A, _>(call_stack, None, None, &mut NoRng)?;

        // Ensure the proving key exists.
        ensure!(self.contains_proving_key(function_name), "Function '{function_name}' is missing a proving key.");
        // Ensure the verifying key exists.
        ensure!(self.contains_verifying_key(function_name), "Function '{function_name}' is missing a verifying key.");
        Ok(())
    }

    /// Synthesizes and stores the `(proving_key, verifying_key)` for the given function name and assignment.
    #[inline]
    pub fn synthesize_from_assignment(
        &self,
        function_name: &Identifier<N>,
        assignment: &circuit::Assignment<N::Field>,
    ) -> Result<()> {
        // If the proving and verifying key already exist, skip the synthesis for this function.
        if self.contains_proving_key(function_name) && self.contains_verifying_key(function_name) {
            return Ok(());
        }

        // Synthesize the proving and verifying key.
        let (proving_key, verifying_key) = self.universal_srs.to_circuit_key(&function_name.to_string(), assignment)?;
        // Insert the proving key.
        self.insert_proving_key(function_name, proving_key)?;
        // Insert the verifying key.
        self.insert_verifying_key(function_name, verifying_key)
    }

    /// Synthesizes the proving key and verifying key for the translation circuit of the record with the given name.
    #[inline]
    pub fn synthesize_translation_key<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        &self,
        record_name: &Identifier<N>,
        // Unused. Key synthesis draws no randomness.
        _rng: &mut R,
    ) -> Result<()> {
        // If the translation proving and verifying key already exist, skip the synthesis for this record.
        if self.contains_proving_key(record_name) && self.contains_verifying_key(record_name) {
            return Ok(());
        }

        // The circuit is synthesized without values, so the values of the translation assignment are placeholders.
        let (translation_index, translation_assignment) = self.placeholder_translation_assignment(record_name)?;

        // Construct the translation circuit.
        let circuit_assignment = translation_assignment.to_circuit_assignment_with_mode::<A>(
            translation_index,
            None,
            None,
            None,
            circuit::SynthesisMode::WithoutValues,
        )?;

        // Synthesize the proving and verifying key.
        let (proving_key, verifying_key) =
            self.universal_srs.to_circuit_key(&record_name.to_string(), &circuit_assignment)?;
        // Insert the proving key.
        self.insert_proving_key(record_name, proving_key)?;
        // Insert the verifying key.
        self.insert_verifying_key(record_name, verifying_key)
    }
}
