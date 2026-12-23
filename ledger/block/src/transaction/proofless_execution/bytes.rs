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

impl<N: Network> ToBytes for ProoflessCall<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        if self.inputs.len() > N::MAX_INPUTS {
            return Err(error(format!("A proof-less call holds at most {} inputs", N::MAX_INPUTS)));
        }
        self.program_id.write_le(&mut writer)?;
        self.edition.write_le(&mut writer)?;
        self.function_name.write_le(&mut writer)?;
        u8::try_from(self.inputs.len()).map_err(error)?.write_le(&mut writer)?;
        self.inputs.iter().try_for_each(|input| input.write_le(&mut writer))
    }
}

impl<N: Network> FromBytes for ProoflessCall<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        let program_id = ProgramID::read_le(&mut reader)?;
        let edition = u16::read_le(&mut reader)?;
        let function_name = Identifier::read_le(&mut reader)?;
        let num_inputs = u8::read_le(&mut reader)?;
        if usize::from(num_inputs) > N::MAX_INPUTS {
            return Err(error(format!("A proof-less call holds at most {} inputs", N::MAX_INPUTS)));
        }
        let inputs = (0..num_inputs).map(|_| Plaintext::read_le(&mut reader)).collect::<IoResult<Vec<_>>>()?;
        Ok(Self { program_id, edition, function_name, inputs })
    }
}

impl<N: Network> ToBytes for ProoflessBody<N> {
    fn write_le<W: Write>(&self, writer: W) -> IoResult<()> {
        self.header.write_body(&self.call, writer)
    }
}

impl<N: Network> FromBytes for ProoflessBody<N> {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        let (header, call) = IntentHeader::read_body(reader)?;
        Ok(Self { header, call })
    }

    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let body = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing bytes in proof-less execution body");
        Ok(body)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl<N: Network> ProoflessExecution<N> {
    /// Reads the body and authorization without checking the signature.
    pub(in crate::transaction) fn read_unverified<R: Read>(mut reader: R) -> IoResult<Self> {
        let body = ProoflessBody::read_le(&mut reader)?;
        let authorization = IntentAuthorization::read_le(&body.header.signer, reader)?;
        Ok(Self { body, authorization })
    }
}

impl<N: Network> FromBytes for ProoflessExecution<N> {
    /// Reads the body and its authorization, and checks the authorization. The call is not checked: a
    /// proof-less execution of a function outside the allowed set has an encoding.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        let signed = Self::read_unverified(reader)?;
        signed.verify_authorization().map_err(|e| error(e.to_string()))?;
        Ok(signed)
    }

    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let signed = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing bytes in proof-less execution");
        Ok(signed)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl<N: Network> ToBytes for ProoflessExecution<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.body.write_le(&mut writer)?;
        self.authorization.write_le(&self.body.header.signer, writer)
    }
}
