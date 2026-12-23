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

//! The wire contract of a built-in transaction, on a `protocol_vote`: a fixed vector, the tags and domains
//! that keep it apart from a proof-less execution, and the frames that a reader must refuse.

use snarkvm_console::{
    account::{PrivateKey, ProoflessDomain, Signature},
    network::{MainnetV0, prelude::*},
    program::{TRANSACTION_DEPTH, TransactionLeaf},
    types::{Address, Field},
};
use snarkvm_ledger_block::{
    BuiltinAction,
    BuiltinBody,
    ConfirmedTransaction,
    ProofSwitchVote,
    ProofSystem,
    ProtocolVote,
    SignedBuiltin,
    Transaction,
};
use snarkvm_synthesizer_program::FinalizeOperation;
use snarkvm_utilities::bytes::unchecked_deserialize;

use serde_json::{Value, json};

type CurrentNetwork = MainnetV0;
type CurrentField = Field<CurrentNetwork>;
type CurrentTransaction = Transaction<CurrentNetwork>;

/// The field element whose private key signs the vector.
const SIGNER_KEY_SEED: u64 = 3;
/// The field elements whose private keys sign the vote message. Each is also the RNG seed of its signature.
const VALIDATOR_KEY_SEEDS: [u64; 2] = [5, 6];
/// The RNG seed of the signature in the vector.
const SIGNATURE_RNG_SEED: u64 = 0x416c_656f;

/// The byte offsets of the fields in the wire encoding.
const OFFSET_VARIANT: usize = 1;
const OFFSET_BODY: usize = 34;
const OFFSET_ACTION_TAG: usize = 69;
const WIRE_SIZE: usize = 687;
/// The domain field that starts the message that the authorization of a built-in transaction signs: `2^252`
/// plus the little-endian integer of the bytes of `aleo/builtin/v1`.
const BUILTIN_DOMAIN_FIELD: &str = "7237005577332262213973186563042994240829630861230831166173197841851595713633field";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Returns the body of the vector and the key of its signer: a vote of two validators that disables Varuna.
fn vector_body() -> Result<(BuiltinBody<CurrentNetwork>, PrivateKey<CurrentNetwork>)> {
    let vote = ProofSwitchVote {
        network_id: CurrentNetwork::ID,
        system: ProofSystem::Varuna,
        action: ProofSwitchVote::ACTION_DISABLE,
        nonce: 0,
        expires: 1_000,
    };
    let fields = vote.to_fields::<CurrentNetwork>()?;
    let entries = VALIDATOR_KEY_SEEDS
        .into_iter()
        .map(|seed| {
            let key = PrivateKey::<CurrentNetwork>::try_from(CurrentField::from_u64(seed))?;
            Ok((Address::try_from(&key)?, key.sign(&fields, &mut TestRng::from_seed(seed))?))
        })
        .collect::<Result<Vec<_>>>()?;
    let key = PrivateKey::try_from(CurrentField::from_u64(SIGNER_KEY_SEED))?;
    let body = BuiltinBody::new(
        CurrentField::from_u64(1).into(),
        CurrentField::from_u64(2).into(),
        420,
        7,
        std::array::from_fn(|index| u8::try_from(index).expect("Salt has 32 bytes")),
        Address::try_from(&key)?,
        BuiltinAction::ProtocolVote(Box::new(ProtocolVote::new(vote, entries)?)),
    )?;
    Ok((body, key))
}

/// Returns the wire encoding of a transaction of `variant` whose leaf has `variant` too: the ID of the
/// intent of `unsigned` under `intent_domain`, then `unsigned` and an authorization by `signature`.
fn frame(
    variant: u8,
    intent_domain: &[u8],
    unsigned: &[u8],
    signer: &Address<CurrentNetwork>,
    signature: &Signature<CurrentNetwork>,
) -> Result<Vec<u8>> {
    let intent = CurrentNetwork::hash_bhp1024(&[intent_domain, unsigned].concat().to_bits_le())?;
    let leaf = TransactionLeaf::<CurrentNetwork>::from(variant, 0, intent);
    let root = *CurrentNetwork::merkle_tree_bhp::<TRANSACTION_DEPTH>(&[leaf.to_bits_le()])?.root();
    Ok([&[1, variant][..], &root.to_bytes_le()?, unsigned, &[0], &signer.to_bytes_le()?, &signature.to_bytes_le()?]
        .concat())
}

/// A key-value write with fixed fields.
fn write(value: u64) -> FinalizeOperation<CurrentNetwork> {
    FinalizeOperation::UpdateKeyValue(
        CurrentField::from_u64(value),
        CurrentField::from_u64(value + 1),
        CurrentField::from_u64(value + 2),
    )
}

/// The vector fixes the bytes, the JSON, the ID and the signature of a `protocol_vote`, and the bytes and the
/// JSON of its two confirmed forms. The library reproduces each value of the fixture file from the seeds.
#[test]
fn vector_protocol_vote() -> Result<()> {
    let (body, key) = vector_body()?;
    let signer = body.header.signer;
    let BuiltinAction::ProtocolVote(vote) = &body.action;
    let unsigned = body.to_bytes_le()?;

    // The signed message: the built-in domain field, the byte length of the body, and the body bits packed
    // 252 to a field.
    let domain = CurrentField::from_str(BUILTIN_DOMAIN_FIELD)?;
    let length = CurrentField::from_u64(u64::try_from(unsigned.len())?);
    let packed = unsigned.to_bits_le().chunks(252).map(CurrentField::from_bits_le).collect::<Result<Vec<_>>>()?;
    let message = [vec![domain, length], packed].concat();
    assert_eq!(Signature::proofless_message(ProoflessDomain::Builtin, &unsigned)?, message);
    let signature = Signature::sign_proofless(
        &key,
        ProoflessDomain::Builtin,
        &unsigned,
        &mut TestRng::from_seed(SIGNATURE_RNG_SEED),
    )?;
    assert!(signature.verify(&signer, &message));
    let signature_bytes = signature.to_bytes_le()?;

    // The intent, the leaf of variant 3 and the ID.
    let intent =
        CurrentNetwork::hash_bhp1024(&[b"aleo/builtin/intent/v1".as_slice(), &unsigned].concat().to_bits_le())?;
    let leaf_bytes = [&[3, 0, 0][..], &intent.to_bytes_le()?].concat();
    let leaf_bits = [[3u8, 0, 0].to_bits_le().as_slice(), intent.to_bits_le().as_slice()].concat();
    let root = *CurrentNetwork::merkle_tree_bhp::<TRANSACTION_DEPTH>(&[leaf_bits])?.root();
    let id: <CurrentNetwork as Network>::TransactionID = root.into();
    let wire = frame(3, b"aleo/builtin/intent/v1", &unsigned, &signer, &signature)?;
    assert_eq!(wire.len(), WIRE_SIZE);
    assert_eq!(wire[OFFSET_VARIANT], 3);
    assert_eq!(wire[OFFSET_ACTION_TAG], 12);

    // The library gives the same transaction.
    let signed = SignedBuiltin::sign_legacy(body.clone(), &key, &mut TestRng::from_seed(SIGNATURE_RNG_SEED))?;
    assert_eq!(signed.to_bytes_le()?, wire[OFFSET_BODY..]);
    assert_eq!(SignedBuiltin::from_bytes_le(&wire[OFFSET_BODY..])?, signed);
    assert_eq!(BuiltinBody::from_bytes_le(&unsigned)?, body);
    assert_eq!(body.intent_field()?, intent);
    assert_eq!(body.minimum_base_fee()?, body.header.base_fee);
    assert_eq!(body.function_name(), "protocol_vote");
    let transaction = CurrentTransaction::from_builtin(signed)?;
    assert!(transaction.is_builtin());
    assert_eq!(transaction.id(), id);
    assert_eq!(transaction.to_root()?, root);
    assert_eq!(transaction.to_bytes_le()?, wire);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
    assert_eq!(CurrentTransaction::from_bytes_le_unchecked(&wire)?, transaction);
    // A read from a stream leaves trailing bytes in the stream. A decode of a whole built-in transaction
    // refuses them, as a transaction or alone, and so does a length-delimited payload.
    let extra_byte = [&wire[..], &[0]].concat();
    for unchecked in [false, true] {
        let mut stream = extra_byte.as_slice();
        assert_eq!(CurrentTransaction::read_le_with_unchecked(&mut stream, unchecked)?, transaction);
        assert_eq!(stream, &[0]);
    }
    let trailing = "Trailing bytes in built-in transaction";
    assert!(CurrentTransaction::from_bytes_le(&extra_byte).unwrap_err().to_string().contains(trailing));
    assert!(CurrentTransaction::from_bytes_le_unchecked(&extra_byte).unwrap_err().to_string().contains(trailing));
    assert!(SignedBuiltin::<CurrentNetwork>::from_bytes_le(&extra_byte[OFFSET_BODY..]).is_err());
    let delimited = [&(extra_byte.len() as u64).to_le_bytes()[..], &extra_byte].concat();
    for result in [
        bincode::deserialize::<CurrentTransaction>(&delimited),
        unchecked_deserialize::<CurrentTransaction>(&delimited),
    ] {
        assert!(result.unwrap_err().to_string().contains(trailing));
    }
    assert_eq!(bincode::deserialize::<CurrentTransaction>(&bincode::serialize(&transaction)?)?, transaction);
    assert_eq!(CurrentTransaction::from_str(&transaction.to_string())?, transaction);
    assert_eq!(serde_json::from_value::<CurrentTransaction>(serde_json::to_value(&transaction)?)?, transaction);

    // The confirmed forms: tag 4 with the fee debit and the writes of the vote, and tag 5 with the fee debit.
    let accepted =
        ConfirmedTransaction::accepted_builtin(2, transaction.clone(), vec![write(10), write(20), write(30)])?;
    let rejected = ConfirmedTransaction::rejected_builtin(2, transaction.clone(), vec![write(10)])?;
    for (confirmed, tag) in [(&accepted, 4), (&rejected, 5)] {
        let bytes = confirmed.to_bytes_le()?;
        assert_eq!(bytes[0], tag);
        assert_eq!(ConfirmedTransaction::read_le(&bytes[..])?, *confirmed);
        assert_eq!(ConfirmedTransaction::read_le_unchecked(&bytes[..])?, *confirmed);
        assert_eq!(ConfirmedTransaction::from_str(&confirmed.to_string())?, *confirmed);
        assert_eq!(confirmed.to_unconfirmed_transaction()?, transaction);
        assert_eq!(confirmed.to_rejected_id()?, None);
    }

    let vector = json!({
        "network": "MainnetV0",
        "signer_key_seed": SIGNER_KEY_SEED,
        "validator_key_seeds": VALIDATOR_KEY_SEEDS,
        "signature_rng_seed": SIGNATURE_RNG_SEED,
        "signer": signer.to_string(),
        "vote": vote.vote.literal(),
        "vote_signatures": vote.entries.iter().map(|(address, signature)| json!({
            "address": address.to_string(),
            "signature": signature.to_string(),
        })).collect::<Vec<_>>(),
        "genesis": body.header.genesis.to_string(),
        "state_root": body.header.state_root.to_string(),
        "expires_at": body.header.expires_at,
        "base_fee_microcredits": body.header.base_fee,
        "priority_fee_microcredits": body.header.priority_fee,
        "salt_hex": hex(&body.header.salt),
        "unsigned_body_hex": hex(&unsigned),
        "signing_message": message.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "signature_hex": hex(&signature_bytes),
        "intent_field": intent.to_string(),
        "transaction_leaf_hex": hex(&leaf_bytes),
        "transaction_root": root.to_string(),
        "transaction_id": id.to_string(),
        "transaction_wire_hex": hex(&wire),
        "transaction_wire_size": wire.len(),
        "transaction_json": transaction.to_string(),
        "accepted_hex": hex(&accepted.to_bytes_le()?),
        "accepted_json": accepted.to_string(),
        "rejected_hex": hex(&rejected.to_bytes_le()?),
        "rejected_json": rejected.to_string(),
    });
    let expected_vector: Value = serde_json::from_str(include_str!("fixtures/builtin_protocol_vote_v1.json"))?;
    assert_eq!(vector, expected_vector, "{}", serde_json::to_string_pretty(&vector)?);
    Ok(())
}

/// `protocol_vote` is the only action. A body with another tag has no encoding, and neither has a JSON body
/// that names another function.
#[test]
fn other_tags_have_no_encoding() -> Result<()> {
    let (body, key) = vector_body()?;
    let unsigned = body.to_bytes_le()?;
    let tag_offset = OFFSET_ACTION_TAG - OFFSET_BODY;
    assert_eq!(unsigned[tag_offset], 12);
    assert_eq!(body.action.tag(), 12);
    for tag in (0..=u8::MAX).filter(|tag| *tag != 12) {
        let mut changed = unsigned.clone();
        changed[tag_offset] = tag;
        assert!(BuiltinBody::<CurrentNetwork>::from_bytes_le(&changed).is_err(), "tag {tag}");
        // A signature of the signer over the changed body does not give it an encoding.
        let signature = Signature::sign_proofless(
            &key,
            ProoflessDomain::Builtin,
            &changed,
            &mut TestRng::from_seed(SIGNATURE_RNG_SEED),
        )?;
        let wire = frame(3, b"aleo/builtin/intent/v1", &changed, &body.header.signer, &signature)?;
        assert!(CurrentTransaction::from_bytes_le(&wire).is_err(), "tag {tag}");
        assert!(CurrentTransaction::from_bytes_le_unchecked(&wire).is_err(), "tag {tag}");
    }

    let transaction = CurrentTransaction::from_builtin(SignedBuiltin::sign_legacy(
        body,
        &key,
        &mut TestRng::from_seed(SIGNATURE_RNG_SEED),
    )?)?;
    let json = serde_json::to_value(&transaction)?;
    assert_eq!(json["type"], "builtin");
    assert_eq!(json["builtin"]["body"]["function"], "protocol_vote");
    assert_eq!(serde_json::from_value::<CurrentTransaction>(json.clone())?, transaction);
    for function in ["transfer_public", "bond_public", "bond_validator", "submit_votes", "", "Protocol_vote"] {
        let mut json = json.clone();
        json["builtin"]["body"]["function"] = json!(function);
        assert!(serde_json::from_value::<CurrentTransaction>(json).is_err(), "function '{function}'");
    }
    Ok(())
}

/// A signature over the same body under the domain of a proof-less execution, or a signature of the body
/// bytes as a wallet signs a message, is not an authorization of a built-in transaction.
#[test]
fn other_domain_signatures_are_not_authorizations() -> Result<()> {
    let (body, key) = vector_body()?;
    let signer = body.header.signer;
    let unsigned = body.to_bytes_le()?;
    let rng = &mut TestRng::from_seed(SIGNATURE_RNG_SEED);
    let signatures = [
        Signature::sign_proofless(&key, ProoflessDomain::Execution, &unsigned, rng)?,
        key.sign_bytes(&unsigned, rng)?,
        key.sign_bytes(&[b"aleo/builtin/v1".as_slice(), &unsigned].concat(), rng)?,
    ];
    for signature in &signatures {
        let signed = [&unsigned[..], &[0], &signer.to_bytes_le()?, &signature.to_bytes_le()?].concat();
        let error = SignedBuiltin::<CurrentNetwork>::from_bytes_le(&signed).unwrap_err();
        assert!(error.to_string().contains("Invalid legacy proof-less transaction signature"), "{error}");
        let wire = frame(3, b"aleo/builtin/intent/v1", &unsigned, &signer, signature)?;
        assert!(CurrentTransaction::from_bytes_le(&wire).is_err());
    }
    // The same key and body under the domain of a built-in transaction give an authorization.
    let signature = Signature::sign_proofless(&key, ProoflessDomain::Builtin, &unsigned, rng)?;
    let wire = frame(3, b"aleo/builtin/intent/v1", &unsigned, &signer, &signature)?;
    assert!(CurrentTransaction::from_bytes_le(&wire)?.is_builtin());
    Ok(())
}

/// The body of a built-in transaction is not the body of a proof-less execution: under variant 4, with the
/// intent domain and the signature domain of a proof-less execution, it has no encoding. Under variant 3, the
/// intent domain of a proof-less execution gives another ID, which the reader refuses.
#[test]
fn a_vote_is_not_a_proofless_execution() -> Result<()> {
    let (body, key) = vector_body()?;
    let signer = body.header.signer;
    let unsigned = body.to_bytes_le()?;
    let rng = &mut TestRng::from_seed(SIGNATURE_RNG_SEED);

    let signature = Signature::sign_proofless(&key, ProoflessDomain::Execution, &unsigned, rng)?;
    let wire = frame(4, b"aleo/proofless/intent/v1", &unsigned, &signer, &signature)?;
    assert!(CurrentTransaction::from_bytes_le(&wire).is_err());
    assert!(CurrentTransaction::from_bytes_le_unchecked(&wire).is_err());

    let signature = Signature::sign_proofless(&key, ProoflessDomain::Builtin, &unsigned, rng)?;
    let wire = frame(3, b"aleo/proofless/intent/v1", &unsigned, &signer, &signature)?;
    assert!(CurrentTransaction::from_bytes_le(&wire).is_err());
    let wire = frame(3, b"aleo/builtin/intent/v1", &unsigned, &signer, &signature)?;
    assert!(CurrentTransaction::from_bytes_le(&wire)?.is_builtin());
    Ok(())
}
