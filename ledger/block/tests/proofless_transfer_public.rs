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

//! The wire contract of a proof-less execution, on a call of `credits.aleo/transfer_public`: a fixed
//! vector, the byte offsets of every field, and the frames and intents that a reader must refuse.

use snarkvm_console::{
    account::{PrivateKey, ProoflessDomain, Signature},
    network::{MainnetV0, prelude::*},
    program::{Identifier, Literal, Plaintext, ProgramID, TRANSACTION_DEPTH, TransactionLeaf},
    types::{Address, Field, U32, U64},
};
use snarkvm_ledger_block::{
    ConfirmedTransaction,
    IntentHeader,
    ProoflessBody,
    ProoflessCall,
    ProoflessExecution,
    ProoflessFunction,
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
/// The amount of the vector's transfer, in microcredits.
const AMOUNT: u64 = 100_000_000;

/// The byte offsets of the fields in the wire encoding.
const OFFSET_VARIANT: usize = 1;
const OFFSET_ID: usize = 2;
const OFFSET_BODY_VERSION: usize = 34;
const OFFSET_NETWORK: usize = 35;
const OFFSET_PROGRAM: usize = 69;
const OFFSET_EDITION: usize = 82;
const OFFSET_FUNCTION: usize = 84;
const OFFSET_INPUT_COUNT: usize = 100;
const OFFSET_INPUTS: usize = 101;
const OFFSET_SALT: usize = 147;
const OFFSET_SIGNER_KIND: usize = 231;
const OFFSET_AUTHORIZATION_TAG: usize = 264;
const OFFSET_AUTHORIZATION_ADDRESS: usize = 265;
const OFFSET_SIGNATURE: usize = 297;
const WIRE_SIZE: usize = 425;
/// The minimum base fee of the vector: 1,000 microcredits, the wire size and the compute charge of
/// `transfer_public`.
const BASE_FEE: u64 = 1_000 + WIRE_SIZE as u64 + 1_305;
/// The domain field that starts the message that the authorization of a proof-less execution signs: `2^252` plus
/// the little-endian integer of the bytes of `aleo/proofless/v1`.
const PROOFLESS_EXECUTION_DOMAIN_FIELD: &str =
    "7237005577332262213973186563042994257660305303803223314872617189495452036193field";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Returns a call of `program/function` at `edition` with the given inputs.
fn call(
    program: &str,
    edition: u16,
    function: &str,
    inputs: Vec<Literal<CurrentNetwork>>,
) -> ProoflessCall<CurrentNetwork> {
    let inputs = inputs.into_iter().map(Plaintext::from).collect();
    ProoflessCall::new(ProgramID::from_str(program).unwrap(), edition, Identifier::from_str(function).unwrap(), inputs)
        .unwrap()
}

fn vector_body() -> Result<(ProoflessBody<CurrentNetwork>, PrivateKey<CurrentNetwork>)> {
    let key = PrivateKey::try_from(CurrentField::from_u64(SIGNER_KEY_SEED))?;
    let recipient =
        Address::try_from(PrivateKey::<CurrentNetwork>::try_from(CurrentField::from_u64(RECIPIENT_KEY_SEED))?)?;
    let inputs = vec![Literal::Address(recipient), Literal::U64(U64::new(AMOUNT))];
    let header = IntentHeader {
        network: CurrentNetwork::ID,
        genesis: CurrentField::from_u64(1).into(),
        state_root: CurrentField::from_u64(2).into(),
        expires_at: 420,
        base_fee: BASE_FEE,
        priority_fee: 7,
        salt: std::array::from_fn(|index| u8::try_from(index).expect("Salt has 32 bytes")),
        signer: Address::try_from(&key)?.into(),
    };
    let body = ProoflessBody { header, call: call("credits.aleo", 0, "transfer_public", inputs) };
    Ok((body, key))
}

fn sign(
    body: ProoflessBody<CurrentNetwork>,
    key: &PrivateKey<CurrentNetwork>,
    seed: u64,
) -> Result<ProoflessExecution<CurrentNetwork>> {
    ProoflessExecution::sign_legacy(body, key, &mut TestRng::from_seed(seed))
}

/// Returns the bytes of a proof-less execution for `body`, signed by `key` under `domain`, without the checks of
/// `ProoflessExecution::sign_legacy`.
fn sign_unchecked(
    body: &ProoflessBody<CurrentNetwork>,
    key: &PrivateKey<CurrentNetwork>,
    domain: ProoflessDomain,
) -> Result<Vec<u8>> {
    let unsigned = body.to_bytes_le()?;
    let signature = Signature::sign_proofless(key, domain, &unsigned, &mut TestRng::from_seed(SIGNATURE_RNG_SEED))?;
    Ok([&unsigned[..], &[0], &body.header.signer.legacy()?.to_bytes_le()?, &signature.to_bytes_le()?].concat())
}

/// Returns the bytes of a transaction for the proof-less execution `signed`, whose body bytes are `unsigned`.
fn frame(unsigned: &[u8], signed: &[u8]) -> Result<Vec<u8>> {
    let intent =
        CurrentNetwork::hash_bhp1024(&[b"aleo/proofless/intent/v1".as_slice(), unsigned].concat().to_bits_le())?;
    let leaf_bits = [[4u8, 0, 0].to_bits_le().as_slice(), intent.to_bits_le().as_slice()].concat();
    let root = *CurrentNetwork::merkle_tree_bhp::<TRANSACTION_DEPTH>(&[leaf_bits])?.root();
    Ok([&[1, 4][..], &root.to_bytes_le()?, signed].concat())
}

#[test]
fn vector_transfer_public() -> Result<()> {
    let (body, key) = vector_body()?;
    let signer = body.header.signer.legacy()?;
    let recipient =
        Address::try_from(PrivateKey::<CurrentNetwork>::try_from(CurrentField::from_u64(RECIPIENT_KEY_SEED))?)?;
    let signer_bytes = signer.to_bytes_le()?;
    let genesis = CurrentField::from_u64(1).to_bytes_le()?;
    let state_root = CurrentField::from_u64(2).to_bytes_le()?;

    // The canonical unsigned body. A program ID and a function name are each a length byte and the ASCII bytes of
    // each name. An input is a plaintext: the byte `0` of a literal, the two bytes of the literal type (`0` an
    // address, `12` a `u64`), and the value.
    let unsigned = [
        &[1][..],
        &CurrentNetwork::ID.to_le_bytes(),
        &genesis,
        &[7],
        b"credits",
        &[4],
        b"aleo",
        &0u16.to_le_bytes(),
        &[15],
        b"transfer_public",
        &[2],
        &[0, 0, 0],
        &recipient.to_bytes_le()?,
        &[0, 12, 0],
        &AMOUNT.to_le_bytes(),
        &body.header.salt,
        &state_root,
        &420u32.to_le_bytes(),
        &BASE_FEE.to_le_bytes(),
        &7u64.to_le_bytes(),
        &[0],
        &signer_bytes,
    ]
    .concat();
    assert_eq!(&unsigned[OFFSET_PROGRAM - 34..OFFSET_EDITION - 34], &[&[7][..], b"credits", &[4], b"aleo"].concat());
    assert_eq!(&unsigned[OFFSET_FUNCTION - 34..OFFSET_INPUT_COUNT - 34], &[&[15][..], b"transfer_public"].concat());
    assert_eq!(unsigned[OFFSET_INPUT_COUNT - 34], 2);
    assert_eq!(&unsigned[OFFSET_INPUTS - 34..OFFSET_INPUTS - 31], &[0, 0, 0]);
    assert_eq!(&unsigned[OFFSET_SALT - 34..OFFSET_SALT - 2], &body.header.salt);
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
    let inputs = vec![recipient.to_string(), format!("{AMOUNT}u64")];

    let vector = json!({
        "network": "MainnetV0",
        "signer_key_seed": SIGNER_KEY_SEED,
        "recipient_key_seed": RECIPIENT_KEY_SEED,
        "signature_rng_seed": SIGNATURE_RNG_SEED,
        "signer": signer.to_string(),
        "program": "credits.aleo",
        "edition": 0,
        "function": "transfer_public",
        "inputs": inputs,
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
    // The ARC-53 vector fixes the old quote. ARC-54 prices address slots at 65 bytes.
    assert_eq!(body.minimum_base_fee()?, 3_021);
    assert_eq!(BASE_FEE, 2_730);
    assert_eq!(body.total_fee()?, 2_737);
    assert_eq!(body.call.function()?, ProoflessFunction::TransferPublic);
    let signed = sign(body.clone(), &key, SIGNATURE_RNG_SEED)?;
    let signed_wire = [unsigned.clone(), authorization.clone()].concat();
    assert_eq!(signed.to_bytes_le()?, signed_wire);
    assert_eq!(ProoflessExecution::from_bytes_le(&signed_wire)?, signed);
    assert_eq!(frame(&unsigned, &signed_wire)?, wire);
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
                "program": "credits.aleo",
                "edition": 0,
                "function": "transfer_public",
                "inputs": inputs,
                "network": CurrentNetwork::ID,
                "genesis": body.header.genesis,
                "state_root": body.header.state_root,
                "expires_at": 420,
                "base_fee": BASE_FEE,
                "priority_fee": 7,
                "salt": body.header.salt,
                "signer": signer,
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
    assert_eq!(*transaction.fee_amount()?, 2_737);
    assert_eq!(*transaction.base_fee_amount()?, BASE_FEE);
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
        let signed =
            [&unsigned[..], &[0], &body.header.signer.legacy()?.to_bytes_le()?, &signature.to_bytes_le()?].concat();
        let error = ProoflessExecution::<CurrentNetwork>::from_bytes_le(&signed).unwrap_err();
        assert!(error.to_string().contains("Invalid legacy proof-less transaction signature"), "{error}");
    }
    // The signature of `sign_legacy` is an authorization.
    sign(body, &key, SIGNATURE_RNG_SEED)?.verify()
}

/// A signature over the same body under the domain of a built-in is not an authorization of a proof-less
/// execution: the reader refuses the call.
#[test]
fn builtin_domain_signatures_are_not_authorizations() -> Result<()> {
    let (body, key) = vector_body()?;
    let signed = sign_unchecked(&body, &key, ProoflessDomain::Builtin)?;
    let error = ProoflessExecution::<CurrentNetwork>::from_bytes_le(&signed).unwrap_err();
    assert!(error.to_string().contains("Invalid legacy proof-less transaction signature"), "{error}");
    assert!(CurrentTransaction::from_bytes_le(&frame(&body.to_bytes_le()?, &signed)?).is_err());
    // The same key and body under the domain of a proof-less execution give an authorization.
    let signed = sign_unchecked(&body, &key, ProoflessDomain::Execution)?;
    ProoflessExecution::<CurrentNetwork>::from_bytes_le(&signed)?.verify()
}

/// The encoding names any program function. A call that a proof-less execution may not make has an
/// encoding, in bytes and in JSON, and a reader returns it. The stateless checks, a signer and the minimum
/// base fee refuse it.
#[test]
fn calls_outside_the_allowed_set_have_an_encoding() -> Result<()> {
    let (vector, key) = vector_body()?;
    let (recipient, amount) = (Literal::Address(vector.header.signer.legacy()?), Literal::U64(U64::new(1)));
    for (program, edition, function) in [
        // Another function of `credits.aleo`, another program, and a program with a longer name.
        ("credits.aleo", 0, "transfer_public_as_signer"),
        ("credits.aleo", 0, "fee_public"),
        ("token.aleo", 7, "transfer_public"),
        ("aleo_protocol_controls.aleo", 0, "submit_votes"),
    ] {
        let call = call(program, edition, function, vec![recipient.clone(), amount.clone()]);
        assert!(ProoflessFunction::find(&call.program_id, &call.function_name).is_none());
        let error = call.function().unwrap_err().to_string();
        assert!(error.contains(&format!("may not call '{program}/{function}'")), "{error}");
        let body = ProoflessBody { call, ..vector.clone() };

        // The stateless checks refuse the call, and so does a signer. No minimum base fee is defined for it.
        body.header.validate()?;
        assert!(body.validate().unwrap_err().to_string().contains("may not call"));
        assert!(body.minimum_base_fee().unwrap_err().to_string().contains("may not call"));
        assert!(sign(body.clone(), &key, SIGNATURE_RNG_SEED).unwrap_err().to_string().contains("may not call"));

        // The bytes of the body, of the proof-less execution and of the transaction all read back.
        let unsigned = body.to_bytes_le()?;
        assert_eq!(ProoflessBody::from_bytes_le(&unsigned)?, body);
        let signed_bytes = sign_unchecked(&body, &key, ProoflessDomain::Execution)?;
        let signed = ProoflessExecution::<CurrentNetwork>::from_bytes_le(&signed_bytes)?;
        assert_eq!(signed.body, body);
        signed.verify_authorization()?;
        assert!(signed.verify().unwrap_err().to_string().contains("may not call"));
        let wire = frame(&unsigned, &signed_bytes)?;
        let transaction = CurrentTransaction::from_bytes_le(&wire)?;
        assert_eq!(CurrentTransaction::from_bytes_le_unchecked(&wire)?, transaction);
        assert_eq!(transaction.to_bytes_le()?, wire);
        assert_eq!(transaction.proofless_execution(), Some(&signed));
        assert_eq!(*transaction.fee_amount()?, body.total_fee()?);
        // The JSON form reads back too.
        let json = serde_json::to_value(&transaction)?;
        assert_eq!(json["proofless_execution"]["body"]["program"], program);
        assert_eq!(json["proofless_execution"]["body"]["edition"], edition);
        assert_eq!(json["proofless_execution"]["body"]["function"], function);
        assert_eq!(serde_json::from_value::<CurrentTransaction>(json)?, transaction);
        assert_eq!(CurrentTransaction::from_str(&transaction.to_string())?, transaction);
    }
    Ok(())
}

/// The encoding holds any public inputs. A call of an allowed function whose inputs differ from the
/// inputs of the function in number, order or type has an encoding, and a reader returns it. The
/// stateless checks accept it: the program defines the inputs of the function, and the VM refuses the call
/// when it evaluates the body of the function.
#[test]
fn wrong_inputs_have_an_encoding() -> Result<()> {
    let (vector, key) = vector_body()?;
    let (recipient, amount) = (Literal::Address(vector.header.signer.legacy()?), Literal::U64(U64::new(1)));
    let struct_input = Plaintext::<CurrentNetwork>::from_str("{ amount: 1u64 }")?;
    let array_input = Plaintext::<CurrentNetwork>::from_str("[1u64, 2u64]")?;
    for inputs in [
        // A missing input, an input too many, the inputs in another order, and an input of another type.
        vec![Plaintext::from(recipient.clone())],
        vec![Plaintext::from(recipient.clone()), Plaintext::from(amount.clone()), Plaintext::from(amount.clone())],
        vec![Plaintext::from(amount.clone()), Plaintext::from(recipient.clone())],
        vec![Plaintext::from(recipient.clone()), Plaintext::from(Literal::U32(U32::new(1)))],
        vec![Plaintext::from(recipient.clone()), struct_input],
        vec![Plaintext::from(recipient.clone()), array_input],
        vec![],
    ] {
        let call = ProoflessCall { inputs, ..vector.call.clone() };
        let body = ProoflessBody { call, ..vector.clone() };
        assert_eq!(body.call.function()?, ProoflessFunction::TransferPublic);
        body.validate()?;
        sign(body.clone(), &key, SIGNATURE_RNG_SEED)?.verify()?;

        let unsigned = body.to_bytes_le()?;
        assert_eq!(ProoflessBody::from_bytes_le(&unsigned)?, body);
        let signed_bytes = sign_unchecked(&body, &key, ProoflessDomain::Execution)?;
        let wire = frame(&unsigned, &signed_bytes)?;
        let transaction = CurrentTransaction::from_bytes_le(&wire)?;
        assert_eq!(transaction.proofless_execution().map(|signed| &signed.body), Some(&body));
        assert_eq!(CurrentTransaction::from_str(&transaction.to_string())?, transaction);
    }
    Ok(())
}

/// A call holds at most `MAX_INPUTS` inputs. A longer list has no encoding.
#[test]
fn more_than_the_maximum_number_of_inputs_has_no_encoding() -> Result<()> {
    let (vector, key) = vector_body()?;
    let max = CurrentNetwork::MAX_INPUTS;
    assert_eq!(max, 16);
    let input = Plaintext::<CurrentNetwork>::from(Literal::U64(U64::new(1)));
    let (program_id, function_name) = (vector.call.program_id, vector.call.function_name);

    // The greatest number of inputs has an encoding.
    let call = ProoflessCall::new(program_id, 0, function_name, vec![input.clone(); max])?;
    let body = ProoflessBody { call, ..vector.clone() };
    let unsigned = body.to_bytes_le()?;
    assert_eq!(unsigned[OFFSET_INPUT_COUNT - 34], 16);
    assert_eq!(ProoflessBody::from_bytes_le(&unsigned)?, body);

    // One more input: no constructor, no writer and no reader accepts it.
    assert!(ProoflessCall::new(program_id, 0, function_name, vec![input.clone(); max + 1]).is_err());
    let mut too_many = body.clone();
    too_many.call.inputs.push(input.clone());
    assert!(too_many.to_bytes_le().is_err());
    assert!(too_many.intent_field().is_err());
    // The bytes of the greatest body, with the count raised by one and one more input after the inputs.
    let input_bytes = input.to_bytes_le()?;
    let end = OFFSET_INPUTS - 34 + max * input_bytes.len();
    let mut bytes = [&unsigned[..end], &input_bytes, &unsigned[end..]].concat();
    bytes[OFFSET_INPUT_COUNT - 34] = 17;
    let error = ProoflessBody::<CurrentNetwork>::from_bytes_le(&bytes).unwrap_err().to_string();
    assert!(error.contains("at most 16 inputs"), "{error}");
    // The JSON reader refuses the list too.
    let transaction = CurrentTransaction::from_proofless_execution(sign(vector, &key, SIGNATURE_RNG_SEED)?)?;
    let mut json = serde_json::to_value(&transaction)?;
    json["proofless_execution"]["body"]["inputs"] = json!(vec!["1u64"; max + 1]);
    let error = serde_json::from_value::<CurrentTransaction>(json).unwrap_err().to_string();
    assert!(error.contains("at most 16 inputs"), "{error}");
    Ok(())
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
    for count in [0, 1, 2, 4] {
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

    // A read refuses `bad` with an error that holds `text`, checked or not.
    let refuse = |bad: &[u8], text: &str| {
        for unchecked in [false, true] {
            let error = ConfirmedTransaction::<CurrentNetwork>::read_le_with_unchecked(bad, unchecked).unwrap_err();
            assert!(error.to_string().contains(text), "Expected '{text}' (unchecked: {unchecked}), found '{error}'");
        }
    };
    // The layout of a confirmed proof-less execution: the tag, the index, the transaction, the count of
    // operations as two bytes, then the operations.
    const OFFSET_OPERATION_COUNT: usize = 1 + 4 + WIRE_SIZE;
    let operation = write.to_bytes_le()?;
    assert_eq!(bytes.len(), OFFSET_OPERATION_COUNT + 2 + operation.len());
    assert_eq!(bytes[OFFSET_OPERATION_COUNT..OFFSET_OPERATION_COUNT + 2], [1, 0]);
    assert_eq!(bytes[OFFSET_OPERATION_COUNT + 2..], operation);

    // A rejected proof-less execution with two operations is refused on the wire as well, by the bound on the
    // count. The frame holds both operations, so it is whole.
    let mut two_operations = bytes.clone();
    two_operations[OFFSET_OPERATION_COUNT] = 2;
    two_operations.extend_from_slice(&operation);
    refuse(&two_operations, "has too many finalize operations (2 > 1)");
    // So is a rejected frame that holds the three operations of an accepted one.
    let mut rejected_with_three = accepted.to_bytes_le()?;
    rejected_with_three[0] = 7;
    refuse(&rejected_with_three, "has too many finalize operations (3 > 1)");
    // So is one with no operation: the frame ends after the count.
    let mut no_operation = bytes[..OFFSET_OPERATION_COUNT + 2].to_vec();
    no_operation[OFFSET_OPERATION_COUNT] = 0;
    refuse(&no_operation, "must contain one fee debit");
    // An accepted frame that holds the one operation of a rejected one is refused.
    let mut accepted_with_one = bytes.clone();
    accepted_with_one[0] = 6;
    refuse(&accepted_with_one, "Invalid number of built-in finalize operations");
    // A built-in receipt must carry a built-in transaction, even with a valid operation count.
    for (tag, mut frame) in [(4, accepted.to_bytes_le()?), (5, bytes.clone())] {
        frame[0] = tag;
        refuse(&frame, "is not a built-in transaction");
    }
    for tag in [8, 255] {
        let mut bad = bytes.clone();
        bad[0] = tag;
        refuse(&bad, &format!("Failed to decode confirmed transaction variant {tag}"));
    }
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

    // The frame. Variant `3` is the variant of a built-in.
    reject(&mutate(OFFSET_VARIANT, 3), "variant 3");
    reject(&mutate(OFFSET_VARIANT, 5), "variant 5");
    reject(&mutate(OFFSET_BODY_VERSION, 2), "body version 2");
    reject(&wire[..wire.len() - 1], "a truncated frame");
    // A changed ID. An unchecked read trusts the ID.
    let mut bad_id = wire.clone();
    bad_id[OFFSET_ID] ^= 1;
    assert!(CurrentTransaction::from_bytes_le(&bad_id).is_err(), "Accepted a changed ID");
    assert_ne!(CurrentTransaction::from_bytes_le_unchecked(&bad_id)?.id(), transaction.id());
    // The network.
    reject(&mutate(OFFSET_NETWORK, CurrentNetwork::ID as u8 + 1), "another network");
    // A changed program, edition, function or input. A read that checks the ID and the signature refuses each.
    // An unchecked read trusts both, and returns a call that the authorization does not cover.
    for (offset, what) in [
        (OFFSET_PROGRAM + 1, "program"),
        (OFFSET_EDITION, "edition"),
        (OFFSET_FUNCTION + 1, "function"),
        (OFFSET_INPUTS + 3, "recipient"),
        (OFFSET_SALT - 8, "amount"),
    ] {
        let bad = mutate(offset, wire[offset] ^ 1);
        assert!(CurrentTransaction::from_bytes_le(&bad).is_err(), "Accepted a changed {what}");
        if let Ok(unchecked) = CurrentTransaction::from_bytes_le_unchecked(&bad) {
            assert_ne!(unchecked, transaction);
            assert!(unchecked.proofless_execution().unwrap().verify_authorization().is_err(), "{what}");
        }
    }
    // A count of inputs that differs from the inputs that follow.
    reject(&mutate(OFFSET_INPUT_COUNT, 1), "a count of one input");
    reject(&mutate(OFFSET_INPUT_COUNT, 3), "a count of three inputs");
    reject(&mutate(OFFSET_INPUT_COUNT, 17), "a count of seventeen inputs");
    // An input that is no plaintext: the variants of a plaintext are `0`, `1` and `2`.
    reject(&mutate(OFFSET_INPUTS, 3), "plaintext variant 3");
    // A short identity cannot use a legacy frame. Higher kinds are reserved.
    for kind in [1, 2, 255] {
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
    // A read from a stream leaves trailing bytes in the stream. A decode of a whole proof-less execution
    // refuses them, as a transaction or alone.
    let mut extra_byte = wire.clone();
    extra_byte.push(0);
    for unchecked in [false, true] {
        let mut stream = extra_byte.as_slice();
        assert_eq!(CurrentTransaction::read_le_with_unchecked(&mut stream, unchecked)?, transaction);
        assert_eq!(stream, &[0]);
    }
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
    assert_eq!(CurrentTransaction::from_bytes_le_unchecked(&wire)?, transaction);
    let trailing = "Trailing bytes in proof-less execution transaction";
    assert!(CurrentTransaction::from_bytes_le(&extra_byte).unwrap_err().to_string().contains(trailing));
    assert!(CurrentTransaction::from_bytes_le_unchecked(&extra_byte).unwrap_err().to_string().contains(trailing));
    assert!(ProoflessExecution::<CurrentNetwork>::from_bytes_le(&extra_byte[OFFSET_BODY_VERSION..]).is_err());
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
    tampered.body.header.priority_fee += 1;
    assert!(tampered.verify().is_err());
    assert!(tampered.verify_authorization().is_err());
    assert!(CurrentTransaction::from_proofless_execution(tampered).is_err());
    let mut tampered = sign(body.clone(), &key, SIGNATURE_RNG_SEED)?;
    tampered.body.call.edition += 1;
    assert!(tampered.verify_authorization().is_err());
    assert!(CurrentTransaction::from_proofless_execution(tampered).is_err());
    // The network, the expiry and the fee are checked before signing.
    let mut wrong_network = body.clone();
    wrong_network.header.network = CurrentNetwork::ID + 1;
    assert!(ProoflessExecution::sign_legacy(wrong_network, &key, &mut rng).is_err());
    let mut zero_expiry = body.clone();
    zero_expiry.header.expires_at = 0;
    assert!(ProoflessExecution::sign_legacy(zero_expiry, &key, &mut rng).is_err());
    let mut fee_overflow = body.clone();
    fee_overflow.header.priority_fee = u64::MAX;
    assert!(ProoflessExecution::sign_legacy(fee_overflow, &key, &mut rng).is_err());
    let mut fee_too_large = body.clone();
    fee_too_large.header.base_fee = CurrentNetwork::MAX_FEE;
    assert!(ProoflessExecution::sign_legacy(fee_too_large, &key, &mut rng).is_err());
    // A body below the minimum base fee signs: the minimum is a ledger rule, checked at inclusion.
    let mut low_fee = body.clone();
    low_fee.header.base_fee = 1;
    assert!(ProoflessExecution::sign_legacy(low_fee, &key, &mut rng).is_ok());

    // The JSON reader refuses unknown and changed fields.
    let transaction = CurrentTransaction::from_proofless_execution(sign(body, &key, SIGNATURE_RNG_SEED)?)?;
    let json = serde_json::to_value(&transaction)?;
    let inputs = json["proofless_execution"]["body"]["inputs"].clone();
    for (path, value) in [
        (&["proofless_execution", "body", "program"][..], json!("token.aleo")),
        (&["proofless_execution", "body", "edition"], json!(1)),
        (&["proofless_execution", "body", "function"], json!("transfer")),
        (&["proofless_execution", "body", "inputs"], json!([inputs[0], "1u64"])),
        (&["proofless_execution", "body", "inputs"], json!([inputs[0]])),
        (&["proofless_execution", "body", "inputs"], json!("1u64")),
        (&["proofless_execution", "body", "expires_at"], json!(421)),
        (&["proofless_execution", "body", "signer"], json!(Address::try_from(&other_key)?)),
        (&["proofless_execution", "body", "extra"], Value::Null),
        (&["proofless_execution", "body", "amount"], json!(1)),
        (&["proofless_execution", "extra"], Value::Null),
        (&["extra"], Value::Null),
        (&["type"], json!("fee")),
        (&["type"], json!("builtin")),
    ] {
        let mut bad = json.clone();
        let mut target = &mut bad;
        for key in &path[..path.len() - 1] {
            target = &mut target[*key];
        }
        target[path[path.len() - 1]] = value;
        assert!(serde_json::from_value::<CurrentTransaction>(bad).is_err(), "Accepted a change at {path:?}");
    }
    // An address in upper case is refused.
    let mut uppercase = json.clone();
    let signer = uppercase["proofless_execution"]["body"]["signer"].as_str().expect("Signer is a string");
    uppercase["proofless_execution"]["body"]["signer"] = json!(signer.to_uppercase());
    assert!(serde_json::from_value::<CurrentTransaction>(uppercase).is_err());
    // An input in a noncanonical spelling is refused: an integer with separators reads as the same value.
    assert_eq!(Plaintext::<CurrentNetwork>::from_str("100_000_000u64")?.to_string(), "100000000u64");
    let mut separators = json;
    separators["proofless_execution"]["body"]["inputs"] = json!([inputs[0], "100_000_000u64"]);
    let error = serde_json::from_value::<CurrentTransaction>(separators).unwrap_err().to_string();
    assert!(error.contains("Noncanonical proof-less transaction value in 'inputs'"), "{error}");
    Ok(())
}
