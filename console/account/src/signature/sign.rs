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

/// The kinds of transaction that an account signature authorizes in place of a proof. Each kind has
/// its own domain field (see `Signature::intent_domain_field`), so a signature for one kind never
/// authorizes a transaction of another kind.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IntentDomain {
    /// A signed execution: a call of a program function, whose finalize the node runs.
    Execution,
    /// A built-in: an action that the node implements in its own code.
    Builtin,
}

impl IntentDomain {
    /// Every domain. `Signature::sign` refuses a message that starts with the domain field of any of them.
    const ALL: [Self; 2] = [Self::Execution, Self::Builtin];

    /// Execution messages reserve two fields for the domain and byte length. Built-ins
    /// can contain many voter signatures. The ledger enforces their exact wire size.
    fn max_body_bytes<N: Network>(self) -> usize {
        match self {
            Self::Execution => (N::MAX_DATA_SIZE_IN_FIELDS as usize - 2) * Field::<N>::size_in_data_bits() / 8,
            Self::Builtin => N::LATEST_MAX_TRANSACTION_SIZE(),
        }
    }

    /// Returns the name whose ASCII bytes derive the domain field.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Execution => "aleo/signed_execution/v1",
            Self::Builtin => "aleo/builtin/v1",
        }
    }
}

impl<N: Network> Signature<N> {
    /// Returns a signature `(challenge, response, compute_key)` for a given message and RNG, where:
    ///     challenge := HashToScalar(nonce * G, pk_sig, pr_sig, address, message)
    ///     response := nonce - challenge * private_key.sk_sig()
    ///
    /// A message that starts with the domain field of a `IntentDomain` is refused: only
    /// `sign_intent` signs it.
    pub fn sign<R: Rng + CryptoRng>(private_key: &PrivateKey<N>, message: &[Field<N>], rng: &mut R) -> Result<Self> {
        Self::ensure_message_size(message)?;
        // Disallowing the case message[1] == N::hash_psd2(message[0]) to separate Signature::sign from Request::sign.
        if message.len() >= 2 && message[1] == N::hash_psd2(&[message[0]])? {
            bail!(
                "Invalid message: message[1] == N::hash_psd2([message[0]]) is disallowed. Please construct a different message or use Request::sign."
            );
        }
        // Disallowing the case message[0] == an intent domain field to separate Signature::sign from
        // Signature::sign_intent.
        for domain in IntentDomain::ALL {
            if message.first() == Some(&Self::intent_domain_field(domain)?) {
                bail!(
                    "Invalid message: a message that starts with an intent domain field is disallowed. Please construct a different message or use Signature::sign_intent."
                );
            }
        }
        Self::sign_unchecked(private_key, message, rng)
    }

    /// Returns the signature that authorizes a transaction of the kind `domain` whose body bytes are
    /// `body`: a signature over `Signature::intent_message(domain, body)`.
    pub fn sign_intent<R: Rng + CryptoRng>(
        private_key: &PrivateKey<N>,
        domain: IntentDomain,
        body: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let message = Self::intent_message(domain, body)?;
        Self::sign_unchecked(private_key, &message, rng)
    }

    /// Returns the message that the authorization of a transaction of the kind `domain` signs, for the
    /// body bytes `body`: the domain field, then the byte length of the body as a field, then the bits
    /// of the body, packed into fields as `sign_bits` packs them.
    ///
    /// `sign_bits` and `sign_bytes` pack at most `Field::size_in_data_bits()` bits into a field, so
    /// no message they sign starts with a domain field, and `sign` refuses a message that does.
    pub fn intent_message(domain: IntentDomain, body: &[u8]) -> Result<Vec<Field<N>>> {
        ensure!(body.len() <= domain.max_body_bytes::<N>(), "Signed intent exceeds maximum size");
        let bits = body.to_bits_le();
        let chunks = bits.chunks(Field::<N>::size_in_data_bits());
        let mut message = Vec::with_capacity(2 + chunks.len());
        message.push(Self::intent_domain_field(domain)?);
        message.push(Field::from_u64(u64::try_from(body.len())?));
        for chunk in chunks {
            message.push(Field::from_bits_le(chunk)?);
        }
        Ok(message)
    }

    /// Returns the domain field of `domain`: `2^252 + n`, where `n` is the little-endian integer of
    /// the ASCII bytes of `domain.name()`, and `252` is `Field::size_in_data_bits()`. In hex, the
    /// fields are `0x100000000000000031762f6e6f697475636578655f64656e6769732f6f656c61` for
    /// `aleo/signed_execution/v1` and `0x100000000000000000000000000000000031762f6e69746c6975622f6f656c61`
    /// for `aleo/builtin/v1`. Both are below the field modulus.
    fn intent_domain_field(domain: IntentDomain) -> Result<Field<N>> {
        let mut bits = domain.name().as_bytes().to_bits_le();
        bits.resize(Field::<N>::size_in_data_bits(), false);
        bits.push(true);
        Field::from_bits_le(&bits)
    }

    /// Ensures the number of field elements does not exceed the maximum allowed size.
    fn ensure_message_size(message: &[Field<N>]) -> Result<()> {
        if message.len() > N::MAX_DATA_SIZE_IN_FIELDS as usize {
            bail!("Cannot sign the message: the message exceeds maximum allowed size")
        }
        Ok(())
    }

    /// Returns a signature for the given message, without the checks of `sign` on the message.
    fn sign_unchecked<R: Rng + CryptoRng>(
        private_key: &PrivateKey<N>,
        message: &[Field<N>],
        rng: &mut R,
    ) -> Result<Self> {
        // Sample a random nonce from the scalar field.
        let nonce = Scalar::rand(rng);
        // Compute `g_r` as `nonce * G`.
        let g_r = N::g_scalar_multiply(&nonce);

        // Derive the compute key from the private key.
        let compute_key = ComputeKey::try_from(private_key)?;
        // Retrieve pk_sig.
        let pk_sig = compute_key.pk_sig();
        // Retrieve pr_sig.
        let pr_sig = compute_key.pr_sig();

        // Derive the address from the compute key.
        let address = Address::try_from(compute_key)?;

        // Construct the hash input as (r * G, pk_sig, pr_sig, address, message).
        let mut preimage = Vec::with_capacity(4 + message.len());
        preimage.extend([g_r, pk_sig, pr_sig, *address].map(|point| point.to_x_coordinate()));
        preimage.extend(message);

        // Compute the verifier challenge.
        let challenge = N::hash_to_scalar_psd8(&preimage)?;
        // Compute the prover response.
        let response = nonce - (challenge * private_key.sk_sig());

        // Output the signature.
        Ok(Self { challenge, response, compute_key })
    }

    /// Returns a signature for the given message (as bytes) using the private key.
    pub fn sign_bytes<R: Rng + CryptoRng>(
        private_key: &PrivateKey<N>,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Signature<N>> {
        // Convert the message into bits, and sign the message.
        Self::sign_bits(private_key, &message.to_bits_le(), rng)
    }

    /// Returns a signature for the given message (as bits) using the private key.
    pub fn sign_bits<R: Rng + CryptoRng>(
        private_key: &PrivateKey<N>,
        message: &[bool],
        rng: &mut R,
    ) -> Result<Signature<N>> {
        // Pack the bits into field elements.
        let fields =
            message.chunks(Field::<N>::size_in_data_bits()).map(Field::from_bits_le).collect::<Result<Vec<_>>>()?;
        // Sign the message.
        Self::sign(private_key, &fields, rng)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_console_network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    const ITERATIONS: u64 = 100;

    #[test]
    fn test_sign_rejects_request_like_messages() -> Result<()> {
        let mut rng = TestRng::default();

        for _ in 0..ITERATIONS {
            // Sample a new private key.
            let private_key = PrivateKey::<CurrentNetwork>::new(&mut rng)?;

            // Request signatures begin with (tvk, tcm) where tcm = hash_psd2(tvk).
            let tvk = Field::<CurrentNetwork>::rand(&mut rng);
            let tcm = CurrentNetwork::hash_psd2(&[tvk])?;

            // Add a small number of extra field elements to the message.
            let extra_fields =
                (0..rng.random_range(0..10)).map(|_| Field::rand(&mut rng)).collect::<Vec<Field<CurrentNetwork>>>();

            let mut message = Vec::with_capacity(2 + extra_fields.len());
            message.extend([tvk, tcm]);
            message.extend(extra_fields);

            let error = Signature::sign(&private_key, &message, &mut rng).unwrap_err();
            assert!(
                error.to_string().contains("message[1] == N::hash_psd2([message[0]])"),
                "unexpected error: {error}"
            );
        }
        Ok(())
    }

    #[test]
    fn test_intent_domain_fields() -> Result<()> {
        // `sign_bits` packs 252 bits into a field, and a domain field is 2^252 plus the bytes of the domain name.
        assert_eq!(Field::<CurrentNetwork>::size_in_data_bits(), 252);
        let expected = [
            (
                IntentDomain::Execution,
                "aleo/signed_execution/v1",
                "7237005577332262215185982967884667206713561101399139466861883543272982670433field",
            ),
            (
                IntentDomain::Builtin,
                "aleo/builtin/v1",
                "7237005577332262213973186563042994240829630861230831166173197841851595713633field",
            ),
        ];
        assert_eq!(IntentDomain::ALL.to_vec(), expected.iter().map(|(domain, ..)| *domain).collect::<Vec<_>>());
        for (domain, name, field) in expected {
            assert_eq!(domain.name(), name);
            let domain_field = Signature::<CurrentNetwork>::intent_domain_field(domain)?;
            assert_eq!(domain_field, Field::<CurrentNetwork>::from_str(field)?);
            let mut bytes = [0u8; 32];
            bytes[..name.len()].copy_from_slice(name.as_bytes());
            bytes[31] = 0x10;
            assert_eq!(domain_field.to_bytes_le()?, bytes);
            // The domain field is at least 2^252, so a field that packs 252 bits is never equal to it.
            assert!(domain_field.to_bits_le()[252]);
        }
        Ok(())
    }

    #[test]
    fn test_builtin_message_bound() -> Result<()> {
        let mut rng = TestRng::default();
        let key = PrivateKey::<CurrentNetwork>::new(&mut rng)?;
        let address = Address::try_from(&key)?;
        let execution_limit = IntentDomain::Execution.max_body_bytes::<CurrentNetwork>();
        let body = vec![0; execution_limit + 1];
        let fields = Signature::<CurrentNetwork>::intent_message(IntentDomain::Builtin, &body)?;
        let sig = Signature::sign_intent(&key, IntentDomain::Builtin, &body, &mut rng)?;
        assert!(sig.verify_builtin(&address, &body)?);
        assert!(!sig.verify(&address, &fields));
        assert!(Signature::sign_intent(&key, IntentDomain::Execution, &body, &mut rng).is_err());
        assert!(Signature::<CurrentNetwork>::intent_message(IntentDomain::Execution, &body[..execution_limit]).is_ok());
        let oversized = vec![0; CurrentNetwork::LATEST_MAX_TRANSACTION_SIZE() + 1];
        assert!(Signature::<CurrentNetwork>::intent_message(IntentDomain::Builtin, &oversized).is_err());
        assert!(sig.verify_builtin(&address, &oversized).is_err());
        Ok(())
    }

    #[test]
    fn test_sign_intent() -> Result<()> {
        let mut rng = TestRng::default();
        let private_key = PrivateKey::<CurrentNetwork>::new(&mut rng)?;
        let address = Address::try_from(&private_key)?;

        for (domain, other) in
            [(IntentDomain::Execution, IntentDomain::Builtin), (IntentDomain::Builtin, IntentDomain::Execution)]
        {
            let domain_field = Signature::<CurrentNetwork>::intent_domain_field(domain)?;
            for length in [0, 1, 31, 32, 194, 300] {
                let body: Vec<u8> = (0..length).map(|_| rng.random()).collect();
                let message = Signature::<CurrentNetwork>::intent_message(domain, &body)?;
                assert_eq!(message[0], domain_field);
                assert_eq!(message[1], Field::from_u64(length as u64));
                let packed = body.to_bits_le().chunks(252).map(Field::from_bits_le).collect::<Result<Vec<_>>>()?;
                assert_eq!(message[2..], packed);

                // A round trip.
                let signature = Signature::sign_intent(&private_key, domain, &body, &mut rng)?;
                assert!(signature.verify(&address, &message));
                // A signature for the other domain over the same body is not an authorization.
                let other_signature = Signature::sign_intent(&private_key, other, &body, &mut rng)?;
                assert!(!other_signature.verify(&address, &message));
                assert!(!signature.verify(&address, &Signature::<CurrentNetwork>::intent_message(other, &body)?));
                // A signature of the bytes, as a wallet signs a message, is not an authorization.
                let bytes_signature =
                    Signature::sign_bytes(&private_key, &[domain.name().as_bytes(), &body].concat(), &mut rng)?;
                assert!(!bytes_signature.verify(&address, &message));
                let bytes_signature = Signature::sign_bytes(&private_key, &body, &mut rng)?;
                assert!(!bytes_signature.verify(&address, &message));

                // A changed length, or a changed body, fails.
                let mut changed = message.clone();
                changed[1] = Field::from_u64(length as u64 + 1);
                assert!(!signature.verify(&address, &changed));
                if length > 0 {
                    let mut body = body.clone();
                    body[length - 1] ^= 1;
                    let changed = Signature::<CurrentNetwork>::intent_message(domain, &body)?;
                    assert!(!signature.verify(&address, &changed));
                }
                // A trailing zero byte changes the length, so it changes the message.
                let longer = [body.as_slice(), &[0]].concat();
                assert!(!signature.verify(&address, &Signature::<CurrentNetwork>::intent_message(domain, &longer)?));

                // `sign` refuses the message, and any message that starts with the domain field.
                let error = Signature::sign(&private_key, &message, &mut rng).unwrap_err();
                assert!(error.to_string().contains("intent domain field"), "unexpected error: {error}");
            }
            let error = Signature::sign(&private_key, &[domain_field], &mut rng).unwrap_err();
            assert!(error.to_string().contains("intent domain field"), "unexpected error: {error}");
            // A message that holds the domain field after its first element is signed.
            Signature::sign(&private_key, &[Field::one(), domain_field], &mut rng)?;
        }
        Ok(())
    }
}
