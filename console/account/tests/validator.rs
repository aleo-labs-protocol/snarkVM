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

use snarkvm_console_account::{
    AccountSignature,
    Address,
    Field,
    Identity,
    IdentitySigningKey,
    MlDsa65SigningKey,
    P521SigningKey,
    PrivateKey,
    ReceiveHash,
    ShortIdentity,
    Signature,
    ValidatorSigningContext,
    ValidatorSigningKey,
};
use snarkvm_console_network::{MainnetV0, TestnetV0, prelude::*};

type N = TestnetV0;

fn p521_key(scalar: u8) -> Result<Box<P521SigningKey>> {
    let mut key = [0; 66];
    key[65] = scalar;
    Ok(Box::new(P521SigningKey::from_slice(&key)?))
}

#[test]
fn legacy_uses_the_existing_field_and_peer_binding_messages() -> Result<()> {
    let key = PrivateKey::<N>::try_from(Field::from_u64(7))?;
    let signer = ValidatorSigningKey::Legacy(key);
    let identity = Identity::Old(Address::try_from(&key)?);
    assert_eq!(signer.identity()?, identity);
    let batch_id = Field::from_u64(19);
    let author = ValidatorSigningContext::BatchAuthor { batch_id };
    let endorsement = ValidatorSigningContext::BatchEndorsement { batch_id };
    let expected = key.sign(&[batch_id], &mut TestRng::fixed(2))?;
    for role in [author, endorsement] {
        let signature = signer.sign(&role, &mut TestRng::fixed(2))?;
        assert_eq!(signature.as_legacy(), Some(&expected));
        signature.verify_for(&identity, &role)?;
        assert_eq!(signature.to_bytes_le()?, [&[0][..], expected.to_bytes_le()?.as_slice()].concat());
    }

    let binding = b"authenticated peer transcript";
    let peer = ValidatorSigningContext::PeerAuth { binding };
    let signature = signer.sign(&peer, &mut TestRng::fixed(3))?;
    assert_eq!(signature.as_legacy(), Some(&key.sign_bytes(binding, &mut TestRng::fixed(3))?));
    signature.verify_for(&identity, &peer)?;
    assert!(signature.verify(&ValidatorSigningContext::PeerAuth { binding: b"different transcript" }).is_err());
    Ok(())
}

#[test]
fn short_identity_signatures_bind_role_key_and_batch_id() -> Result<()> {
    use ValidatorSigningContext::{BatchAuthor, BatchEndorsement, PeerAuth};
    let batch_id = Field::<N>::from_u64(49);
    let author = BatchAuthor { batch_id };
    let endorsement = BatchEndorsement { batch_id };
    let bytes = batch_id.to_bytes_le()?;
    let binding = bytes.as_slice();
    let peer = PeerAuth { binding };
    let client = ValidatorSigningContext::P2pPeer { binding };
    let p521 = ValidatorSigningKey::<N>::P521(p521_key(1)?, ReceiveHash::ZERO_TAG);
    let ml_dsa = ValidatorSigningKey::MlDsa65(Box::new(MlDsa65SigningKey::from_seed(&[73; 32])), ReceiveHash::ZERO_TAG);
    let mismatched_p521 = ValidatorSigningKey::<N>::P521(p521_key(2)?, ReceiveHash::ZERO_TAG).identity()?;
    let mismatched_ml_dsa =
        ValidatorSigningKey::<N>::MlDsa65(Box::new(MlDsa65SigningKey::from_seed(&[74; 32])), ReceiveHash::ZERO_TAG)
            .identity()?;
    let rng = &mut TestRng::fixed(40);
    for (signer, wrong_key, tag, size) in [(p521, mismatched_p521, 2, 264), (ml_dsa, mismatched_ml_dsa, 1, 5326)] {
        let identity = signer.identity()?;
        let wire = identity.to_bytes_le()?;
        let encoded = bincode::serialize(&identity)?;
        assert_eq!(&encoded[8..], wire);
        assert_eq!(bincode::deserialize::<Identity<N>>(&encoded)?, identity);
        for tag in [2, 128, 255] {
            let mut invalid = wire.clone();
            invalid[0] = tag;
            assert!(Identity::<N>::from_bytes_le(&invalid).is_err());
        }
        let author_sig = signer.sign(&author, rng)?;
        if tag == 1 {
            let second = signer.sign(&author, rng)?;
            assert_ne!(author_sig, second);
            second.verify_for(&identity, &author)?;
        }
        let endorsement_sig = signer.sign(&endorsement, rng)?;
        let peer_sig = signer.sign(&peer, rng)?;
        let client_sig = signer.sign(&client, rng)?;
        let contexts = [&author, &endorsement, &peer, &client];
        for (index, signature) in [&author_sig, &endorsement_sig, &peer_sig, &client_sig].into_iter().enumerate() {
            let context = contexts[index];
            for (other, role) in contexts.iter().enumerate() {
                assert_eq!(signature.verify(role).is_ok(), other == index);
            }
            let AccountSignature::New(sig) = signature else { bail!("Expected an identity signature") };
            let domain = [b"Aleo_Sig_Propose", b"Aleo_Sig_Endorse", b"Aleo_Sig_BftPeer", b"Aleo_Sig_P2pPeer"][index];
            let input = [sig.identity().as_bytes().as_slice(), binding].concat();
            let digest = snarkvm_console_network::Blake2b512::hash(&input, domain);
            let encoded = sig.as_bytes();
            if tag == 1 {
                assert!(snarkvm_console_network::MLDSA65::verify(&encoded[2017..], &encoded[1..1953], &digest, &[]));
            } else {
                assert!(snarkvm_console_network::ECDSAP521Sha512::verify(&encoded[132..], &encoded[1..68], &digest));
            }
            assert!(!sig.verify_vote(sig.identity(), binding));
            assert!(sig.verify_builtin(sig.identity(), binding).is_err());
            signature.verify_for(&identity, context)?;
            assert!(signature.verify_for(&wrong_key, context).is_err());
            assert!(
                signature
                    .verify_for(&ValidatorSigningKey::<N>::Legacy(PrivateKey::new(rng)?).identity()?, context)
                    .is_err()
            );
            assert_eq!(signature.verify(context)?, identity);
            let bytes = signature.to_bytes_le()?;
            assert_eq!((bytes[0], bytes.len()), (tag, size));
            assert_eq!(&AccountSignature::<N>::from_bytes_le(&bytes)?, signature);
            assert!(AccountSignature::<N>::from_bytes_le(&bytes[..bytes.len() - 1]).is_err());
            assert!(AccountSignature::<N>::from_bytes_le_unchecked(&[bytes.as_slice(), &[0]].concat()).is_err());
        }
        assert!(author_sig.verify(&endorsement).is_err());
        assert!(endorsement_sig.verify(&author).is_err());
        assert!(peer_sig.verify(&author).is_err());
        assert!(author_sig.verify(&peer).is_err());
        let mut substituted = author_sig.to_bytes_le()?;
        // The first public-key byte is the SEC1 point parity or the first ML-DSA matrix seed byte.
        substituted[1] ^= 1;
        let substituted = AccountSignature::<N>::from_bytes_le(&substituted)?;
        assert_ne!(substituted.identity()?, identity);
        assert!(substituted.verify(&author).is_err());

        assert!(author_sig.verify(&BatchAuthor { batch_id: Field::from_u64(59) }).is_err());
        assert!(peer_sig.verify(&ValidatorSigningContext::P2pPeer { binding }).is_err());
        assert!(peer_sig.verify(&PeerAuth { binding: b"different transport transcript" }).is_err());
        let other_network_sig = AccountSignature::<MainnetV0>::from_bytes_le(&author_sig.to_bytes_le()?)?;
        other_network_sig.verify(&ValidatorSigningContext::BatchAuthor { batch_id: Field::from_u64(49) })?;
    }
    Ok(())
}

#[test]
fn validator_receiving_identity_survives_restart() -> Result<()> {
    let rng = &mut TestRng::fixed(4055);
    let signing = MlDsa65SigningKey::from_seed(&[82; 32]);
    let binding = ReceiveHash::from_receiving_keys(&[3; 1184], [5; 64]);
    let signer = |kem| ValidatorSigningKey::<N>::MlDsa65(Box::new(MlDsa65SigningKey::from_seed(&[82; 32])), kem);
    let expected = Identity::<N>::New(ShortIdentity::from_signer(IdentitySigningKey::MlDsa65(&signing), binding));
    let context = ValidatorSigningContext::PeerAuth { binding: b"session" };
    let signature = signer(binding).sign(&context, rng)?;
    assert_eq!(Identity::<N>::from_bytes_le(&expected.to_bytes_le()?)?, expected);
    for kind in [2, 128, 255] {
        let mut bytes = expected.to_bytes_le()?;
        bytes[0] = kind;
        assert!(Identity::<N>::from_bytes_le(&bytes).is_err());
    }
    let mut trailing = expected.to_bytes_le()?;
    trailing.push(0);
    assert!(Identity::<N>::from_bytes_le(&trailing).is_err());
    let restored = signer(ReceiveHash::from_bytes_le(&binding.to_bytes_le()?)?);
    assert_eq!(restored.identity()?, expected);
    signature.verify_for(&restored.identity()?, &context)?;
    assert!(signature.verify_for(&signer(ReceiveHash::ZERO_TAG).identity()?, &context).is_err());
    assert!(signature.verify_for(&signer(ReceiveHash::from_digest([8; 64])).identity()?, &context).is_err());
    Ok(())
}

#[test]
fn short_identity_validator_envelopes_reject_noncanonical_encodings() -> Result<()> {
    let peer: ValidatorSigningContext<'_, N> = ValidatorSigningContext::PeerAuth { binding: b"transcript" };
    let rng = &mut TestRng::fixed(41);
    let p521 = ValidatorSigningKey::P521(p521_key(1)?, ReceiveHash::ZERO_TAG).sign(&peer, rng)?;
    let mut bytes = p521.to_bytes_le()?;
    bytes[1] = 4;
    assert!(AccountSignature::<N>::from_bytes_le(&bytes).is_err());
    let mut bytes = p521.to_bytes_le()?;
    bytes[68..].fill(0);
    assert!(AccountSignature::<N>::from_bytes_le_unchecked(&bytes).is_err());
    let mut bytes = p521.to_bytes_le()?;
    let different_s = hex::decode(
        "016ed99f60c9ada88cf712d738a2f9a193c8ae290bdd460b919d5e9ec1a31e145488f8c3951c8b0f65488aa5d4662e8ce53feb7113a81c2a4afe9c0286d327d8de07",
    )?;
    let s_offset = bytes.len() - different_s.len();
    bytes[s_offset..].copy_from_slice(&different_s);
    let other = AccountSignature::<N>::from_bytes_le(&bytes)?;
    assert_eq!(other.to_bytes_le()?, bytes);
    assert!(other.verify(&peer).is_err());

    let ml_dsa = ValidatorSigningKey::MlDsa65(Box::new(MlDsa65SigningKey::from_seed(&[75; 32])), ReceiveHash::ZERO_TAG)
        .sign(&peer, rng)?;
    let mut bytes = ml_dsa.to_bytes_le()?;
    *bytes.last_mut().ok_or_else(|| anyhow!("Missing signature"))? = u8::MAX;
    assert!(AccountSignature::<N>::from_bytes_le(&bytes).is_err());
    assert!(AccountSignature::<N>::from_bytes_le(&[3]).is_err());
    // A valid Schnorr authorization cannot be decoded as a new identity signature.
    let legacy = PrivateKey::<N>::try_from(Field::from_u64(63))?.sign(&[Field::one()], rng)?;
    let mut bytes = legacy.to_bytes_le()?;
    assert_eq!(legacy, Signature::<N>::from_bytes_le(&bytes)?);
    bytes.insert(0, 2);
    assert!(AccountSignature::<N>::from_bytes_le(&bytes).is_err());
    Ok(())
}
