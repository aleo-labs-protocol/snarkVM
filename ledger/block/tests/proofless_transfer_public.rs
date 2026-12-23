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

//! The wire contract of the proof-less execution of `transfer_public`: a fixed vector, the byte offsets
//! of every field, and the frames and intents that a reader must refuse.

use snarkvm_console::{
    account::{PrivateKey, ProoflessDomain, Signature},
    network::{MainnetV0, prelude::*},
    program::{TRANSACTION_DEPTH, TransactionLeaf},
    types::{Address, Field},
};
use snarkvm_ledger_block::{
    ConfirmedTransaction,
    ProoflessBody,
    ProoflessCall,
    ProoflessExecution,
    Transaction,
    Transactions,
};
use snarkvm_synthesizer_program::FinalizeOperation;

use serde_json::{Value, json};

type CurrentNetwork = MainnetV0;
type CurrentField = Field<CurrentNetwork>;
type CurrentTransaction = Transaction<CurrentNetwork>;

/// The field element whose private key signs the vector.
const SIGNER_KEY_SEED: u64 = 3;
/// The field element whose address receives the vector's transfer.
const RECIPIENT_KEY_SEED: u64 = 4;
/// The RNG seed of the signature in the vector.
const SIGNATURE_RNG_SEED: u64 = 0x416c_656f;

/// The byte offsets of the fields in the wire encoding.
const OFFSET_VARIANT: usize = 1;
const OFFSET_ID: usize = 2;
const OFFSET_CALL_VERSION: usize = 34;
const OFFSET_NETWORK: usize = 35;
const OFFSET_FUNCTION_TAG: usize = 69;
const OFFSET_RECIPIENT_KIND: usize = 70;
const OFFSET_SIGNER_KIND: usize = 195;
const OFFSET_AUTHORIZATION_TAG: usize = 228;
const OFFSET_AUTHORIZATION_ADDRESS: usize = 229;
const OFFSET_SIGNATURE: usize = 261;
const WIRE_SIZE: usize = 389;
/// The domain field that starts the message that the authorization of a proof-less execution signs: `2^252` plus
/// the little-endian integer of the bytes of `aleo/proofless/v1`.
const PROOFLESS_EXECUTION_DOMAIN_FIELD: &str =
    "7237005577332262213973186563042994257660305303803223314872617189495452036193field";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn vector_body() -> Result<(ProoflessBody<CurrentNetwork>, PrivateKey<CurrentNetwork>)> {
    let key = PrivateKey::try_from(CurrentField::from_u64(SIGNER_KEY_SEED))?;
    let recipient =
        Address::try_from(PrivateKey::<CurrentNetwork>::try_from(CurrentField::from_u64(RECIPIENT_KEY_SEED))?)?;
    let body = ProoflessBody {
        network: CurrentNetwork::ID,
        genesis: CurrentField::from_u64(1).into(),
        state_root: CurrentField::from_u64(2).into(),
        expires_at: 420,
        base_fee: 2_694,
        priority_fee: 7,
        salt: std::array::from_fn(|index| u8::try_from(index).expect("Salt has 32 bytes")),
        signer: Address::try_from(&key)?,
        action: ProoflessCall::TransferPublic { recipient, amount: 100_000_000 },
    };
    Ok((body, key))
}

fn sign(
    body: ProoflessBody<CurrentNetwork>,
    key: &PrivateKey<CurrentNetwork>,
    seed: u64,
) -> Result<ProoflessExecution<CurrentNetwork>> {
    ProoflessExecution::sign_legacy(body, key, &mut TestRng::from_seed(seed))
}

#[test]
fn vector_transfer_public() -> Result<()> {
    let (body, key) = vector_body()?;
    let signer = body.signer;
    let ProoflessCall::TransferPublic { recipient, amount } = body.action else { panic!("The vector is a transfer") };
    let signer_bytes = signer.to_bytes_le()?;
    let genesis = CurrentField::from_u64(1).to_bytes_le()?;
    let state_root = CurrentField::from_u64(2).to_bytes_le()?;

    // The canonical unsigned body.
    let unsigned = [
        &[1][..],
        &CurrentNetwork::ID.to_le_bytes(),
        &genesis,
        &[11],
        &[0],
        &recipient.to_bytes_le()?,
        &100_000_000u64.to_le_bytes(),
        &body.salt,
        &state_root,
        &420u32.to_le_bytes(),
        &2_694u64.to_le_bytes(),
        &7u64.to_le_bytes(),
        &[0],
        &signer_bytes,
    ]
    .concat();
    // The signed message: the domain field of a proof-less execution, the byte length of the body, and the body
    // bits packed 252 to a field.
    let domain_field = CurrentField::from_str(PROOFLESS_EXECUTION_DOMAIN_FIELD)?;
    let length = CurrentField::from_u64(u64::try_from(unsigned.len())?);
    let packed = unsigned.to_bits_le().chunks(252).map(CurrentField::from_bits_le).collect::<Result<Vec<_>>>()?;
    let message = [vec![domain_field, length], packed].concat();
    let domain = ProoflessDomain::Execution;
    assert_eq!(Signature::proofless_message(domain, &unsigned)?, message);
    let signature = Signature::sign_proofless(&key, domain, &unsigned, &mut TestRng::from_seed(SIGNATURE_RNG_SEED))?;
    assert!(signature.verify(&signer, &message));
    let signature_bytes = signature.to_bytes_le()?;
    let intent =
        CurrentNetwork::hash_bhp1024(&[b"aleo/proofless/intent/v1".as_slice(), &unsigned].concat().to_bits_le())?;
    let intent_bytes = intent.to_bytes_le()?;
    let leaf_bytes = [&[4, 0, 0][..], &intent_bytes].concat();
    let leaf_bits = [[4u8, 0, 0].to_bits_le().as_slice(), intent.to_bits_le().as_slice()].concat();
    let root = *CurrentNetwork::merkle_tree_bhp::<TRANSACTION_DEPTH>(&[leaf_bits])?.root();
    let id: <CurrentNetwork as Network>::TransactionID = root.into();
    let id_bytes = root.to_bytes_le()?;
    let authorization = [&[0][..], &signer_bytes, &signature_bytes].concat();
    let wire = [&[1, 4][..], &id_bytes, &unsigned, &authorization].concat();
    assert_eq!(wire.len(), WIRE_SIZE);

    let vector = json!({
        "network": "MainnetV0",
        "signer_key_seed": SIGNER_KEY_SEED,
        "recipient_key_seed": RECIPIENT_KEY_SEED,
        "signature_rng_seed": SIGNATURE_RNG_SEED,
        "signer": signer.to_string(),
        "recipient": recipient.to_string(),
        "genesis": body.genesis.to_string(),
        "state_root": body.state_root.to_string(),
        "expires_at": body.expires_at,
        "amount_microcredits": amount,
        "base_fee_microcredits": body.base_fee,
        "priority_fee_microcredits": body.priority_fee,
        "salt_hex": hex(&body.salt),
        "unsigned_body_hex": hex(&unsigned),
        "signing_message": message.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "signature_hex": hex(&signature_bytes),
        "intent_field": intent.to_string(),
        "intent_field_hex": hex(&intent_bytes),
        "transaction_leaf_hex": hex(&leaf_bytes),
        "transaction_root": root.to_string(),
        "transaction_id_hex": hex(&id_bytes),
        "transaction_id": id.to_string(),
        "transaction_wire_hex": hex(&wire),
        "transaction_wire_size": wire.len(),
    });
    let expected_vector: Value = serde_json::from_str(include_str!("fixtures/proofless_transfer_public_v1.json"))?;
    assert_eq!(vector, expected_vector, "{}", serde_json::to_string_pretty(&vector)?);

    // The library reproduces every stage of the vector.
    assert_eq!(body.to_bytes_le()?, unsigned);
    assert_eq!(ProoflessBody::from_bytes_le(&unsigned)?, body);
    assert_eq!(body.intent_field()?, intent);
    assert_eq!(body.minimum_base_fee()?, 2_694);
    assert_eq!(body.total_fee()?, 2_701);
    assert_eq!(body.function_name(), "transfer_public");
    let signed = sign(body.clone(), &key, SIGNATURE_RNG_SEED)?;
    let signed_wire = [unsigned, authorization.clone()].concat();
    assert_eq!(signed.to_bytes_le()?, signed_wire);
    assert_eq!(ProoflessExecution::from_bytes_le(&signed_wire)?, signed);
    let transaction = CurrentTransaction::from_proofless_execution(signed)?;
    assert!(transaction.is_proofless_execution());
    assert_eq!(transaction.id(), id);
    assert_eq!(transaction.to_root()?, root);
    assert_eq!(transaction.to_bytes_le()?, wire);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
    assert_eq!(CurrentTransaction::from_bytes_le_unchecked(&wire)?, transaction);
    assert_eq!(bincode::deserialize::<CurrentTransaction>(&bincode::serialize(&transaction)?)?, transaction);

    // The JSON encoding.
    let expected_json = json!({
        "type": "proofless_execution",
        "id": id,
        "proofless_execution": {
            "body": {
                "function": "transfer_public",
                "network": CurrentNetwork::ID,
                "genesis": body.genesis,
                "state_root": body.state_root,
                "expires_at": 420,
                "base_fee": 2_694,
                "priority_fee": 7,
                "salt": body.salt,
                "signer": signer,
                "recipient": recipient,
                "amount": 100_000_000,
            },
            "authorization": authorization,
        },
    });
    assert_eq!(transaction.to_string(), expected_json.to_string());
    assert_eq!(serde_json::from_value::<CurrentTransaction>(expected_json)?, transaction);
    assert_eq!(CurrentTransaction::from_str(&transaction.to_string())?, transaction);

    // The leaf, the path and the transaction accessors.
    let leaf = transaction.to_leaf(&intent)?;
    assert_eq!(leaf, TransactionLeaf::new_proofless_execution(intent));
    assert_eq!(leaf.to_bytes_le()?, leaf_bytes);
    assert!(CurrentNetwork::verify_merkle_path_bhp(&transaction.to_path(&leaf)?, &root, &leaf.to_bits_le()));
    assert!(transaction.to_leaf(&CurrentField::zero()).is_err());
    assert_eq!(transaction.transitions().next_back(), None);
    assert_eq!(transaction.transition_ids().count(), 0);
    assert_eq!(transaction.clone().into_transitions().next(), None);
    assert_eq!(transaction.fee_transition(), None);
    assert_eq!(*transaction.fee_amount()?, 2_701);
    assert_eq!(*transaction.base_fee_amount()?, 2_694);
    assert_eq!(*transaction.priority_fee_amount()?, 7);
    assert_eq!(transaction.proofless_execution().map(|signed| &signed.body), Some(&body));
    assert!(transaction.execution().is_none());
    assert!(transaction.deployment().is_none());

    // The transaction sits in a block's transactions tree under its own ID.
    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    let confirmed = ConfirmedTransaction::accepted_proofless_execution(0, transaction.clone(), vec![write; 3])?;
    let transactions = Transactions::from(&[confirmed]);
    assert!(CurrentNetwork::verify_merkle_path_bhp(
        &transactions.to_path(id)?,
        &transactions.to_transactions_root()?,
        &id.to_bits_le()
    ));

    // Signing the same intent again keeps the ID and changes the bytes.
    let resigned = CurrentTransaction::from_proofless_execution(sign(body, &key, SIGNATURE_RNG_SEED + 1)?)?;
    assert_eq!(resigned.id(), id);
    assert_ne!(resigned.to_bytes_le()?, wire);
    Ok(())
}

/// A signature of the body bytes, with or without the domain string before them, as a wallet signs a
/// message, is not an authorization: the reader refuses the call.
#[test]
fn byte_signatures_are_not_authorizations() -> Result<()> {
    let (body, key) = vector_body()?;
    let unsigned = body.to_bytes_le()?;
    for message in [[b"aleo/proofless/v1".as_slice(), &unsigned].concat(), unsigned.clone()] {
        let signature = key.sign_bytes(&message, &mut TestRng::from_seed(SIGNATURE_RNG_SEED))?;
        let signed = [&unsigned[..], &[0], &body.signer.to_bytes_le()?, &signature.to_bytes_le()?].concat();
        let error = ProoflessExecution::<CurrentNetwork>::from_bytes_le(&signed).unwrap_err();
        assert!(error.to_string().contains("Invalid legacy proof-less execution signature"), "{error}");
    }
    // The signature of `sign_legacy` is an authorization.
    sign(body, &key, SIGNATURE_RNG_SEED)?.verify()
}

/// A signature over the same body under the domain of a built-in is not an authorization of a proof-less
/// execution: the reader refuses the call.
#[test]
fn builtin_domain_signatures_are_not_authorizations() -> Result<()> {
    let (body, key) = vector_body()?;
    let unsigned = body.to_bytes_le()?;
    let signed = |domain: ProoflessDomain| -> Result<Vec<u8>> {
        let signature =
            Signature::sign_proofless(&key, domain, &unsigned, &mut TestRng::from_seed(SIGNATURE_RNG_SEED))?;
        Ok([&unsigned[..], &[0], &body.signer.to_bytes_le()?, &signature.to_bytes_le()?].concat())
    };
    let error = ProoflessExecution::<CurrentNetwork>::from_bytes_le(&signed(ProoflessDomain::Builtin)?).unwrap_err();
    assert!(error.to_string().contains("Invalid legacy proof-less execution signature"), "{error}");
    // The same key and body under the domain of a proof-less execution give an authorization.
    ProoflessExecution::<CurrentNetwork>::from_bytes_le(&signed(ProoflessDomain::Execution)?)?.verify()
}

#[test]
fn confirmed_proofless_execution_round_trips() -> Result<()> {
    let (body, key) = vector_body()?;
    let transaction = CurrentTransaction::from_proofless_execution(sign(body, &key, SIGNATURE_RNG_SEED)?)?;
    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());

    // An accepted transfer holds the fee debit, the debit of the signer and the credit of the recipient.
    let accepted = ConfirmedTransaction::accepted_proofless_execution(2, transaction.clone(), vec![write; 3])?;
    let bytes = accepted.to_bytes_le()?;
    assert_eq!(bytes[0], 6);
    assert_eq!(ConfirmedTransaction::read_le(&bytes[..])?, accepted);
    assert_eq!(ConfirmedTransaction::read_le_unchecked(&bytes[..])?, accepted);
    let json = serde_json::to_value(&accepted)?;
    assert_eq!(json["status"], "accepted");
    assert_eq!(json["type"], "proofless_execution");
    assert_eq!(serde_json::from_value::<ConfirmedTransaction<CurrentNetwork>>(json)?, accepted);
    assert_eq!(ConfirmedTransaction::from_str(&accepted.to_string())?, accepted);
    assert_eq!(accepted.to_unconfirmed_transaction_id()?, transaction.id());
    assert_eq!(accepted.to_unconfirmed_transaction()?, transaction);
    for count in [0, 1] {
        assert!(
            ConfirmedTransaction::accepted_proofless_execution(2, transaction.clone(), vec![write; count]).is_err(),
            "{count}"
        );
    }

    let rejected = ConfirmedTransaction::rejected_proofless_execution(2, transaction.clone(), vec![write])?;
    let bytes = rejected.to_bytes_le()?;
    assert_eq!(bytes[0], 7);
    assert_eq!(ConfirmedTransaction::read_le(&bytes[..])?, rejected);
    assert_eq!(ConfirmedTransaction::read_le_unchecked(&bytes[..])?, rejected);
    let json = serde_json::to_value(&rejected)?;
    assert_eq!(json["status"], "rejected");
    assert_eq!(json["type"], "proofless_execution");
    assert!(json.get("rejected").is_none());
    assert_eq!(serde_json::from_value::<ConfirmedTransaction<CurrentNetwork>>(json)?, rejected);
    assert_eq!(rejected.to_unconfirmed_transaction_id()?, transaction.id());
    assert_eq!(rejected.to_unconfirmed_transaction()?, transaction);
    assert_eq!(rejected.to_rejected_id()?, None);
    assert!(ConfirmedTransaction::rejected_proofless_execution(2, transaction, vec![write; 2]).is_err());

    // A rejected proof-less execution with two operations is refused on the wire as well.
    let mut two_operations = bytes;
    two_operations[WIRE_SIZE + 5] = 2;
    assert!(ConfirmedTransaction::<CurrentNetwork>::read_le(&two_operations[..]).is_err());
    Ok(())
}

#[test]
fn bad_frames_are_rejected() -> Result<()> {
    let (body, key) = vector_body()?;
    let transaction = CurrentTransaction::from_proofless_execution(sign(body, &key, SIGNATURE_RNG_SEED)?)?;
    let wire = transaction.to_bytes_le()?;
    let mut rng = TestRng::from_seed(SIGNATURE_RNG_SEED);

    let mutate = |offset: usize, byte: u8| {
        let mut bad = wire.clone();
        bad[offset] = byte;
        bad
    };
    let reject = |bad: &[u8], what: &str| {
        assert!(CurrentTransaction::from_bytes_le(bad).is_err(), "Accepted {what}");
        assert!(CurrentTransaction::from_bytes_le_unchecked(bad).is_err(), "Accepted {what} unchecked");
    };

    // The frame.
    reject(&mutate(OFFSET_VARIANT, 3), "variant 3");
    reject(&mutate(OFFSET_VARIANT, 5), "variant 5");
    reject(&mutate(OFFSET_CALL_VERSION, 2), "call version 2");
    reject(&wire[..wire.len() - 1], "a truncated frame");
    // A changed ID. An unchecked read trusts the ID.
    let mut bad_id = wire.clone();
    bad_id[OFFSET_ID] ^= 1;
    assert!(CurrentTransaction::from_bytes_le(&bad_id).is_err(), "Accepted a changed ID");
    assert_ne!(CurrentTransaction::from_bytes_le_unchecked(&bad_id)?.id(), transaction.id());
    // The network.
    reject(&mutate(OFFSET_NETWORK, CurrentNetwork::ID as u8 + 1), "another network");
    // The reserved function tags, and the tags of the staking functions. The arguments of `unbond_public`
    // (tag 5) have the layout of a transfer, so an unchecked read, which trusts the ID and the signature, reads
    // that frame as an unbond. The arguments of the other functions have other layouts.
    for tag in (0..=10).chain([12, 13, 255]) {
        let bad = mutate(OFFSET_FUNCTION_TAG, tag);
        match tag {
            5 => {
                assert!(CurrentTransaction::from_bytes_le(&bad).is_err(), "Accepted function tag {tag}");
                let unchecked = CurrentTransaction::from_bytes_le_unchecked(&bad)?;
                assert!(unchecked.proofless_execution().unwrap().verify().is_err());
            }
            _ => reject(&bad, &format!("function tag {tag}")),
        }
    }
    // The reserved address kinds, signer kinds and authorization tags.
    for kind in [1, 2, 255] {
        reject(&mutate(OFFSET_RECIPIENT_KIND, kind), &format!("recipient kind {kind}"));
        reject(&mutate(OFFSET_SIGNER_KIND, kind), &format!("signer kind {kind}"));
        reject(&mutate(OFFSET_AUTHORIZATION_TAG, kind), &format!("authorization tag {kind}"));
    }
    // A signature from another key, or over another body.
    // An unchecked read trusts the signature, if it decodes.
    let mut bad_signature = wire.clone();
    bad_signature[OFFSET_SIGNATURE] ^= 1;
    assert!(CurrentTransaction::from_bytes_le(&bad_signature).is_err(), "Accepted a changed signature");
    if let Ok(unchecked) = CurrentTransaction::from_bytes_le_unchecked(&bad_signature) {
        assert_eq!(unchecked.id(), transaction.id());
        assert_ne!(unchecked, transaction);
        assert!(unchecked.proofless_execution().unwrap().verify().is_err());
    }
    let other_key = PrivateKey::<CurrentNetwork>::new(&mut rng)?;
    let mut other_address = wire.clone();
    other_address[OFFSET_AUTHORIZATION_ADDRESS..OFFSET_SIGNATURE]
        .copy_from_slice(&Address::try_from(&other_key)?.to_bytes_le()?);
    reject(&other_address, "another claimed address");
    // Trailing bytes stay in the stream, and the signed call refuses them.
    let mut extra_byte = wire.clone();
    extra_byte.push(0);
    let mut stream = extra_byte.as_slice();
    assert_eq!(CurrentTransaction::read_le(&mut stream)?, transaction);
    assert_eq!(stream, &[0]);
    assert!(ProoflessExecution::<CurrentNetwork>::from_bytes_le(&extra_byte[OFFSET_CALL_VERSION..]).is_err());
    Ok(())
}

#[test]
fn bad_intents_are_rejected() -> Result<()> {
    let (body, key) = vector_body()?;
    let mut rng = TestRng::from_seed(SIGNATURE_RNG_SEED);
    let other_key = PrivateKey::<CurrentNetwork>::new(&mut rng)?;

    // The signer must hold the key.
    assert!(ProoflessExecution::sign_legacy(body.clone(), &other_key, &mut rng).is_err());
    // A mutated body fails verification and the transaction constructor.
    let mut tampered = sign(body.clone(), &key, SIGNATURE_RNG_SEED)?;
    tampered.body.priority_fee += 1;
    assert!(tampered.verify().is_err());
    assert!(CurrentTransaction::from_proofless_execution(tampered).is_err());
    // The network, the expiry and the fee are checked before signing.
    let mut wrong_network = body.clone();
    wrong_network.network = CurrentNetwork::ID + 1;
    assert!(ProoflessExecution::sign_legacy(wrong_network, &key, &mut rng).is_err());
    let mut zero_expiry = body.clone();
    zero_expiry.expires_at = 0;
    assert!(ProoflessExecution::sign_legacy(zero_expiry, &key, &mut rng).is_err());
    let mut fee_overflow = body.clone();
    fee_overflow.priority_fee = u64::MAX;
    assert!(ProoflessExecution::sign_legacy(fee_overflow, &key, &mut rng).is_err());
    let mut fee_too_large = body.clone();
    fee_too_large.base_fee = CurrentNetwork::MAX_FEE;
    assert!(ProoflessExecution::sign_legacy(fee_too_large, &key, &mut rng).is_err());
    // A body below the minimum base fee signs: the minimum is a ledger rule, checked at inclusion.
    let mut low_fee = body.clone();
    low_fee.base_fee = 1;
    assert!(ProoflessExecution::sign_legacy(low_fee, &key, &mut rng).is_ok());

    // The JSON reader refuses unknown and changed fields.
    let transaction = CurrentTransaction::from_proofless_execution(sign(body, &key, SIGNATURE_RNG_SEED)?)?;
    let json = serde_json::to_value(&transaction)?;
    for (path, value) in [
        (&["proofless_execution", "body", "function"][..], json!("transfer")),
        (&["proofless_execution", "body", "amount"], json!(1)),
        (&["proofless_execution", "body", "expires_at"], json!(421)),
        (&["proofless_execution", "body", "signer"], json!(Address::try_from(&other_key)?)),
        (&["proofless_execution", "body", "extra"], Value::Null),
        (&["proofless_execution", "extra"], Value::Null),
        (&["extra"], Value::Null),
        (&["type"], json!("fee")),
    ] {
        let mut bad = json.clone();
        let mut target = &mut bad;
        for key in &path[..path.len() - 1] {
            target = &mut target[*key];
        }
        target[path[path.len() - 1]] = value;
        assert!(serde_json::from_value::<CurrentTransaction>(bad).is_err(), "Accepted a change at {path:?}");
    }
    // An address in a noncanonical spelling is refused.
    let mut uppercase = json;
    let signer =
        uppercase["proofless_execution"]["body"]["signer"].as_str().expect("Signer is a string").to_uppercase();
    uppercase["proofless_execution"]["body"]["signer"] = json!(signer);
    assert!(serde_json::from_value::<CurrentTransaction>(uppercase).is_err());
    Ok(())
}
