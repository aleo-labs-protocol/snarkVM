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

//! The wire contract of the proof-less executions of the six allowed `credits.aleo` functions, and
//! their tie to `credits.aleo`: the encoding of every call, the frames a reader must refuse, and the
//! assertions of the function bodies that `ProoflessFunction::check_inputs` checks.

use snarkvm_console::{
    account::{PrivateKey, ProoflessDomain, Signature},
    network::{MainnetV0, prelude::*},
    program::{FinalizeType, Identifier, Literal, Plaintext, ProgramID, TRANSACTION_DEPTH, ValueType},
    types::{Address, Boolean, Field, U8, U64},
};
use snarkvm_ledger_block::{
    ConfirmedTransaction,
    ProoflessBody,
    ProoflessCall,
    ProoflessExecution,
    ProoflessFunction,
    Transaction,
};
use snarkvm_synthesizer_program::{Command, FinalizeOperation, Instruction, Program};

use serde_json::{Value, json};

type CurrentNetwork = MainnetV0;
type CurrentField = Field<CurrentNetwork>;
type CurrentAddress = Address<CurrentNetwork>;
type CurrentLiteral = Literal<CurrentNetwork>;
type CurrentCall = ProoflessCall<CurrentNetwork>;
type CurrentBody = ProoflessBody<CurrentNetwork>;
type CurrentTransaction = Transaction<CurrentNetwork>;

/// The field element whose private key signs every proof-less execution in these tests.
const SIGNER_KEY_SEED: u64 = 3;
/// The byte offset of the call in a body: the program ID, the edition, the function name, the number of inputs
/// and the inputs.
const OFFSET_CALL: usize = 35;
/// The byte size of a body without its call.
const BODY_SIZE_WITHOUT_CALL: usize = 152;
/// The byte size of the program ID `credits.aleo` and the edition.
const PROGRAM_AND_EDITION_SIZE: usize = 13 + 2;
/// The byte size of the transaction header and the authorization.
const ENVELOPE_SIZE: usize = 34 + 161;

fn key(seed: u64) -> PrivateKey<CurrentNetwork> {
    PrivateKey::try_from(CurrentField::from_u64(seed)).expect("A field element is a private key seed")
}

fn address(seed: u64) -> CurrentAddress {
    Address::try_from(key(seed)).expect("A private key has an address")
}

fn signer() -> CurrentAddress {
    address(SIGNER_KEY_SEED)
}

fn amount(amount: u64) -> CurrentLiteral {
    Literal::U64(U64::new(amount))
}

/// Returns a call of `credits.aleo/{function}` at edition `0` with the given inputs.
fn call(function: &str, inputs: Vec<CurrentLiteral>) -> CurrentCall {
    let inputs = inputs.into_iter().map(Plaintext::from).collect();
    ProoflessCall::new(ProgramID::credits(), 0, Identifier::from_str(function).unwrap(), inputs).unwrap()
}

/// A call, with the encodings a reader and a writer must agree on.
struct Case {
    function: ProoflessFunction,
    name: &'static str,
    inputs: Vec<CurrentLiteral>,
    /// The bytes of the inputs, which follow the number of inputs.
    input_bytes: Vec<u8>,
    /// The byte size of the complete transaction.
    size: usize,
    /// The compute charge: the compute spend of the call.
    compute: u64,
}

impl Case {
    fn call(&self) -> CurrentCall {
        call(self.name, self.inputs.clone())
    }
}

/// Returns one case for each function that a proof-less execution may call.
fn cases() -> Result<Vec<Case>> {
    let (withdrawal, validator, staker, recipient) = (address(4), address(5), address(6), address(7));
    // An input is a plaintext: the byte `0` of a literal, the two bytes of the literal type, and the value.
    let address_bytes = |address: &CurrentAddress| Ok::<_, Error>([&[0, 0, 0][..], &address.to_bytes_le()?].concat());
    let microcredits = 20_000_000_000u64;
    let amount_bytes = [&[0, 12, 0][..], &microcredits.to_le_bytes()].concat();
    Ok(vec![
        Case {
            function: ProoflessFunction::BondValidator,
            name: "bond_validator",
            inputs: vec![Literal::Address(withdrawal), amount(microcredits), Literal::U8(U8::new(15))],
            input_bytes: [address_bytes(&withdrawal)?, amount_bytes.clone(), vec![0, 9, 0, 15]].concat(),
            size: 428,
            compute: 4_702,
        },
        Case {
            function: ProoflessFunction::BondPublic,
            name: "bond_public",
            inputs: vec![Literal::Address(validator), Literal::Address(withdrawal), amount(microcredits)],
            input_bytes: [address_bytes(&validator)?, address_bytes(&withdrawal)?, amount_bytes.clone()].concat(),
            size: 456,
            compute: 4_102,
        },
        Case {
            function: ProoflessFunction::UnbondPublic,
            name: "unbond_public",
            inputs: vec![Literal::Address(staker), amount(microcredits)],
            input_bytes: [address_bytes(&staker)?, amount_bytes.clone()].concat(),
            size: 423,
            compute: 9_397,
        },
        Case {
            function: ProoflessFunction::ClaimUnbondPublic,
            name: "claim_unbond_public",
            inputs: vec![Literal::Address(staker)],
            input_bytes: address_bytes(&staker)?,
            size: 418,
            compute: 1_735,
        },
        Case {
            function: ProoflessFunction::SetValidatorState,
            name: "set_validator_state",
            inputs: vec![Literal::Boolean(Boolean::new(true))],
            input_bytes: vec![0, 1, 0, 1],
            size: 387,
            compute: 714,
        },
        Case {
            function: ProoflessFunction::TransferPublic,
            name: "transfer_public",
            inputs: vec![Literal::Address(recipient), amount(microcredits)],
            input_bytes: [address_bytes(&recipient)?, amount_bytes].concat(),
            size: 425,
            compute: 1_305,
        },
    ])
}

/// Returns a body of `call` from the test signer, at the minimum base fee.
fn body(call: CurrentCall) -> Result<CurrentBody> {
    ProoflessBody::new(
        CurrentField::from_u64(1).into(),
        CurrentField::from_u64(2).into(),
        420,
        7,
        [9; 32],
        signer(),
        call,
    )
}

/// Returns a transaction of `call`, signed by the test signer.
fn transaction(call: CurrentCall) -> Result<CurrentTransaction> {
    let signed = ProoflessExecution::sign_legacy(body(call)?, &key(SIGNER_KEY_SEED), &mut TestRng::from_seed(1))?;
    CurrentTransaction::from_proofless_execution(signed)
}

/// Returns the bytes of a proof-less execution for `body`, without the checks of `ProoflessExecution::sign_legacy`.
fn sign_unchecked(body: &CurrentBody) -> Result<Vec<u8>> {
    let unsigned = body.to_bytes_le()?;
    let (key, domain) = (key(SIGNER_KEY_SEED), ProoflessDomain::Execution);
    let signature = Signature::sign_proofless(&key, domain, &unsigned, &mut TestRng::from_seed(1))?;
    Ok([&unsigned[..], &[0], &body.signer.to_bytes_le()?, &signature.to_bytes_le()?].concat())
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
fn calls_round_trip() -> Result<()> {
    let cases = cases()?;
    assert_eq!(cases.iter().map(|case| case.function).collect::<Vec<_>>(), ProoflessFunction::ALL);
    for case in cases {
        let body = body(case.call())?;
        assert_eq!(case.function.name(), case.name);
        assert_eq!(body.call.function()?, case.function);
        assert_eq!(ProoflessFunction::find(&body.call.program_id, &body.call.function_name), Some(case.function));
        assert_eq!(case.function.compute_charge(), case.compute);

        // The body bytes: the call names the program, the edition and the function, then holds its inputs.
        let name_length = u8::try_from(case.name.len())?;
        let num_inputs = u8::try_from(case.inputs.len())?;
        let unsigned = [
            &[1][..],
            &CurrentNetwork::ID.to_le_bytes(),
            &body.genesis.to_bytes_le()?,
            &[7],
            b"credits",
            &[4],
            b"aleo",
            &[0, 0],
            &[name_length],
            case.name.as_bytes(),
            &[num_inputs],
            &case.input_bytes,
            &body.salt,
            &body.state_root.to_bytes_le()?,
            &420u32.to_le_bytes(),
            &body.base_fee.to_le_bytes(),
            &7u64.to_le_bytes(),
            &[0],
            &body.signer.to_bytes_le()?,
        ]
        .concat();
        let call_size = PROGRAM_AND_EDITION_SIZE + 1 + case.name.len() + 1 + case.input_bytes.len();
        assert_eq!(unsigned.len(), BODY_SIZE_WITHOUT_CALL + call_size);
        assert_eq!(&unsigned[OFFSET_CALL..OFFSET_CALL + 8], &[&[7][..], b"credits"].concat());
        assert_eq!(body.to_bytes_le()?, unsigned, "{}", case.name);
        assert_eq!(body.call.to_bytes_le()?, unsigned[OFFSET_CALL..OFFSET_CALL + call_size]);
        assert_eq!(CurrentCall::from_bytes_le(&unsigned[OFFSET_CALL..OFFSET_CALL + call_size])?, body.call);
        assert_eq!(ProoflessBody::from_bytes_le(&unsigned)?, body);

        // The size and the minimum base fee: the operation cost, the storage charge and the compute charge.
        assert_eq!(ENVELOPE_SIZE + unsigned.len(), case.size, "{}", case.name);
        assert_eq!(body.minimum_base_fee()?, 1_000 + case.size as u64 + case.compute, "{}", case.name);
        assert_eq!(body.base_fee, 1_000 + case.size as u64 + case.compute);

        // The proof-less execution and the transaction.
        let signed = ProoflessExecution::sign_legacy(body.clone(), &key(SIGNER_KEY_SEED), &mut TestRng::from_seed(1))?;
        let signed_bytes = signed.to_bytes_le()?;
        assert_eq!(signed_bytes, sign_unchecked(&body)?);
        assert_eq!(ProoflessExecution::from_bytes_le(&signed_bytes)?, signed);
        let transaction = CurrentTransaction::from_proofless_execution(signed)?;
        let wire = transaction.to_bytes_le()?;
        assert_eq!(wire.len(), case.size);
        assert_eq!(wire, frame(&unsigned, &signed_bytes)?);
        assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
        assert_eq!(CurrentTransaction::from_bytes_le_unchecked(&wire)?, transaction);
        assert_eq!(bincode::deserialize::<CurrentTransaction>(&bincode::serialize(&transaction)?)?, transaction);
        assert_eq!(transaction.proofless_execution().map(|signed| &signed.body), Some(&body));
        assert_eq!(*transaction.fee_amount()?, body.base_fee + 7);

        // The JSON body: the call, with each input as the string of its plaintext, then the other fields.
        let expected = json!({
            "program": "credits.aleo",
            "edition": 0,
            "function": case.name,
            "inputs": case.inputs.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "network": CurrentNetwork::ID,
            "genesis": body.genesis,
            "state_root": body.state_root,
            "expires_at": 420,
            "base_fee": body.base_fee,
            "priority_fee": 7,
            "salt": body.salt,
            "signer": body.signer,
        });
        let json = serde_json::to_value(&transaction)?;
        assert_eq!(json["type"], "proofless_execution");
        assert_eq!(json["proofless_execution"]["body"].to_string(), expected.to_string(), "{}", case.name);
        assert_eq!(serde_json::from_value::<CurrentTransaction>(json.clone())?, transaction);
        assert_eq!(CurrentTransaction::from_str(&transaction.to_string())?, transaction);

        // The JSON reader refuses a missing field of the call, and an unknown field.
        let refuse = |bad: Value, what: &str| {
            assert!(serde_json::from_value::<CurrentTransaction>(bad).is_err(), "Accepted {what} in {}", case.name);
        };
        for name in ["program", "edition", "function", "inputs"] {
            let mut bad = json.clone();
            bad["proofless_execution"]["body"].as_object_mut().expect("The body is an object").remove(name);
            refuse(bad, &format!("a body without '{name}'"));
        }
        for name in ["extra", "recipient", "staker", "is_open", "commission", "amount"] {
            let mut bad = json.clone();
            bad["proofless_execution"]["body"][name] = json!(1);
            refuse(bad, &format!("the field '{name}'"));
        }
    }
    Ok(())
}

#[test]
fn unknown_signer_kinds_are_refused() -> Result<()> {
    for case in cases()? {
        let unsigned = body(case.call())?.to_bytes_le()?;
        let offset = unsigned.len() - 33;
        assert_eq!(unsigned[offset], 0, "No kind byte at {offset} in {}", case.name);
        for kind in [1, 2, 255] {
            let mut bad = unsigned.clone();
            bad[offset] = kind;
            let error = ProoflessBody::<CurrentNetwork>::from_bytes_le(&bad).unwrap_err().to_string();
            assert!(error.contains("Invalid proof-less execution signer kind"), "{}: kind {kind}: {error}", case.name);
        }
    }
    Ok(())
}

#[test]
fn bad_frames_are_refused() -> Result<()> {
    for case in cases()? {
        let body = body(case.call())?;
        let unsigned = body.to_bytes_le()?;
        let read =
            |bytes: &[u8]| ProoflessBody::<CurrentNetwork>::from_bytes_le(bytes).map_err(|error| error.to_string());

        // A trailing byte, and a missing byte.
        let error = read(&[&unsigned[..], &[0]].concat()).unwrap_err();
        assert!(error.contains("Trailing bytes"), "{}: {error}", case.name);
        assert!(read(&unsigned[..unsigned.len() - 1]).is_err());

        // The proof-less execution refuses both, and the transaction refuses a missing byte.
        let signed = sign_unchecked(&body)?;
        assert!(ProoflessExecution::<CurrentNetwork>::from_bytes_le(&signed).is_ok());
        assert!(ProoflessExecution::<CurrentNetwork>::from_bytes_le(&[&signed[..], &[0]].concat()).is_err());
        assert!(ProoflessExecution::<CurrentNetwork>::from_bytes_le(&signed[..signed.len() - 1]).is_err());
        let wire = frame(&unsigned, &signed)?;
        assert!(CurrentTransaction::from_bytes_le(&wire).is_ok());
        assert!(CurrentTransaction::from_bytes_le(&wire[..wire.len() - 1]).is_err());
    }

    // A flag other than 0 or 1.
    let mut bad = body(call("set_validator_state", vec![Literal::Boolean(Boolean::new(false))]))?.to_bytes_le()?;
    let offset = OFFSET_CALL + PROGRAM_AND_EDITION_SIZE + 1 + "set_validator_state".len() + 1 + 3;
    assert_eq!(bad[offset - 3..=offset], [0, 1, 0, 0]);
    bad[offset] = 2;
    assert!(ProoflessBody::<CurrentNetwork>::from_bytes_le(&bad).is_err());
    Ok(())
}

#[test]
fn stateless_assertions_are_checked() -> Result<()> {
    let signer = signer();
    let (withdrawal, validator) = (address(4), address(5));
    let key = key(SIGNER_KEY_SEED);
    let read = |body: &CurrentBody| -> Result<CurrentTransaction> {
        let signed = sign_unchecked(body)?;
        ProoflessExecution::<CurrentNetwork>::from_bytes_le(&signed)?;
        CurrentTransaction::from_bytes_le_unchecked(&frame(&body.to_bytes_le()?, &signed)?)?;
        CurrentTransaction::from_bytes_le(&frame(&body.to_bytes_le()?, &signed)?)
    };
    let bond_validator = |withdrawal, microcredits, commission| {
        call("bond_validator", vec![
            Literal::Address(withdrawal),
            amount(microcredits),
            Literal::U8(U8::new(commission)),
        ])
    };
    let bond_public = |validator, withdrawal, microcredits| {
        call("bond_public", vec![Literal::Address(validator), Literal::Address(withdrawal), amount(microcredits)])
    };

    // The least amount, the greatest commission, and a delegator who is its own withdrawal address.
    let accepted = [
        bond_validator(withdrawal, 1_000_000, 100),
        bond_public(validator, signer, 1_000_000),
        bond_public(validator, validator, u64::MAX),
        // The bodies of these functions assert nothing.
        call("unbond_public", vec![Literal::Address(signer), amount(0)]),
        call("claim_unbond_public", vec![Literal::Address(signer)]),
        call("set_validator_state", vec![Literal::Boolean(Boolean::new(false))]),
        call("transfer_public", vec![Literal::Address(signer), amount(0)]),
    ];
    for call in accepted {
        let body = body(call)?;
        body.call.validate(&signer)?;
        body.validate()?;
        ProoflessExecution::sign_legacy(body.clone(), &key, &mut TestRng::from_seed(1))?.verify()?;
        read(&body)?;
    }

    // One refused call for each assertion in the bodies of `bond_validator` and `bond_public`.
    let refused = [
        (bond_validator(signer, 1_000_000, 0), "withdrawal address of a validator"),
        (bond_validator(withdrawal, 999_999, 0), "bond amount is below"),
        (bond_validator(withdrawal, 1_000_000, 101), "commission exceeds"),
        (bond_public(validator, withdrawal, 999_999), "bond amount is below"),
        (bond_public(signer, withdrawal, 1_000_000), "bond to itself"),
    ];
    for (call, expected) in refused {
        let body = body(call)?;
        let check = |result: Result<()>, what: &str| {
            let error = result.unwrap_err().to_string();
            assert!(error.contains(expected), "{what} of {:?}: {error}", body.call);
        };
        check(body.call.validate(&signer), "validate");
        check(body.validate(), "body validate");
        check(ProoflessExecution::sign_legacy(body.clone(), &key, &mut TestRng::from_seed(1)).map(|_| ()), "sign");
        // A reader returns the call, whose signature is valid, and the full verification refuses it.
        let transaction = read(&body)?;
        let signed = transaction.proofless_execution().expect("The transaction is a proof-less execution");
        signed.verify_authorization()?;
        check(signed.verify(), "verify");
    }
    Ok(())
}

/// The bodies of the staking functions, which run in a proof for an execution, and never for a
/// proof-less execution. `ProoflessFunction::check_inputs` checks their inputs and their assertions, and
/// the VM passes the operands of their `async` instruction to the finalize scope. If a body changes, both
/// must follow it.
#[test]
fn function_bodies_are_the_ones_that_check_inputs_mirrors() -> Result<()> {
    type Body = (&'static str, &'static [&'static str], &'static [&'static str]);
    let expected: [Body; 6] = [
        ("bond_validator", &["address.public", "u64.public", "u8.public"], &[
            "assert.neq self.signer r0;",
            "gte r1 1_000_000u64 into r3;",
            "assert.eq r3 true;",
            "gt r2 100u8 into r4;",
            "assert.neq r4 true;",
            "async bond_validator self.signer r0 r1 r2 into r5;",
        ]),
        ("bond_public", &["address.public", "address.public", "u64.public"], &[
            "gte r2 1_000_000u64 into r3;",
            "assert.eq r3 true;",
            "assert.neq self.caller r0;",
            "async bond_public self.caller r0 r1 r2 into r4;",
        ]),
        ("unbond_public", &["address.public", "u64.public"], &["async unbond_public self.caller r0 r1 into r2;"]),
        ("claim_unbond_public", &["address.public"], &["async claim_unbond_public r0 into r1;"]),
        ("set_validator_state", &["boolean.public"], &["async set_validator_state self.caller r0 into r1;"]),
        ("transfer_public", &["address.public", "u64.public"], &["async transfer_public self.caller r0 r1 into r2;"]),
    ];
    assert_eq!(expected.map(|(name, ..)| name), ProoflessFunction::ALL.map(|function| function.name()));

    let program = Program::<CurrentNetwork>::credits()?;
    for (name, inputs, instructions) in expected {
        let function = program.get_function(&Identifier::from_str(name)?)?;
        let inputs = inputs.iter().map(|input| ValueType::from_str(input)).collect::<Result<Vec<_>>>()?;
        assert_eq!(function.input_types(), inputs, "The inputs of '{name}' changed");
        let instructions =
            instructions.iter().map(|instruction| Instruction::from_str(instruction)).collect::<Result<Vec<_>>>()?;
        assert_eq!(function.instructions(), instructions, "The body of '{name}' changed");
        let future = ValueType::from_str(&format!("credits.aleo/{name}.future"))?;
        assert_eq!(function.output_types(), vec![future], "The outputs of '{name}' changed");

        // The finalize scope takes the operands of the `async` instruction, as public plaintexts, and
        // awaits no future.
        let finalize = function.finalize_logic().expect("The function has a finalize scope");
        let Some(Instruction::Async(call)) = instructions.last() else { panic!("'{name}' does not end in 'async'") };
        assert_eq!(finalize.inputs().len(), call.operands().len());
        assert!(finalize.input_types().iter().all(|input| matches!(input, FinalizeType::Plaintext(_))));
        assert!(!finalize.commands().iter().any(|command| matches!(command, Command::Await(_))));
    }
    Ok(())
}

/// A rejected proof-less execution holds the fee debit alone, and has the ID of the accepted one. No accepted
/// proof-less execution holds the fee debit alone.
#[test]
fn accepted_proofless_executions_hold_more_than_the_fee_debit() -> Result<()> {
    let fee_debit = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    for case in cases()? {
        let transaction = transaction(case.call())?;
        ConfirmedTransaction::rejected_proofless_execution(0, transaction.clone(), vec![fee_debit])?;
        // An accepted proof-less execution holds the fee debit and at least one write, up to the limit of commands.
        let max = CurrentNetwork::MAX_COMMANDS;
        for (count, is_valid) in [(0, false), (1, false), (2, true), (3, true), (max, true), (max + 1, false)] {
            let accepted =
                ConfirmedTransaction::accepted_proofless_execution(0, transaction.clone(), vec![fee_debit; count]);
            assert_eq!(accepted.is_ok(), is_valid, "{}: {count} operations", case.name);
            // The byte encoding of an accepted proof-less execution has the same bounds.
            if let Ok(accepted) = accepted {
                assert_eq!(ConfirmedTransaction::read_le(&accepted.to_bytes_le()?[..])?, accepted);
            }
        }
    }
    Ok(())
}

/// The bytes of a rejected unbond, relabelled as an accepted one, do not read.
#[test]
fn a_rejected_unbond_does_not_read_as_accepted() -> Result<()> {
    let transaction = transaction(call("unbond_public", vec![Literal::Address(address(6)), amount(1)]))?;
    let fee_debit =
        vec![FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one())];
    assert!(ConfirmedTransaction::accepted_proofless_execution(0, transaction.clone(), fee_debit.clone()).is_err());

    let rejected = ConfirmedTransaction::rejected_proofless_execution(0, transaction, fee_debit)?;
    let mut bytes = rejected.to_bytes_le()?;
    assert_eq!(ConfirmedTransaction::read_le(&bytes[..])?, rejected);
    // The first byte is the variant: 6 for an accepted proof-less execution, 7 for a rejected one.
    assert_eq!(bytes[0], 7);
    bytes[0] = 6;
    assert!(ConfirmedTransaction::<CurrentNetwork>::read_le(&bytes[..]).is_err());
    Ok(())
}
