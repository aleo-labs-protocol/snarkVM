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

//! The wire contract of the staking built-in transactions, and their tie to `credits.aleo`: the
//! encodings of every action, the frames a reader must refuse, the assertions of the function
//! bodies that `BuiltinAction::validate` checks, and the number of writes of each finalize scope.

use std::collections::{BTreeSet, HashMap, HashSet};

use snarkvm_console::{
    account::{PrivateKey, Signature},
    network::{MainnetV0, prelude::*},
    program::{FinalizeType, Identifier, TRANSACTION_DEPTH, ValueType},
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
use snarkvm_synthesizer_program::{Command, FinalizeCore, FinalizeOperation, Instruction, Operand, Program};

use serde_json::{Value, json};

type CurrentNetwork = MainnetV0;
type CurrentField = Field<CurrentNetwork>;
type CurrentAddress = Address<CurrentNetwork>;
type CurrentAction = BuiltinAction<CurrentNetwork>;
type CurrentBody = BuiltinBody<CurrentNetwork>;
type CurrentTransaction = Transaction<CurrentNetwork>;

/// The field element whose private key signs every built-in in these tests.
const SIGNER_KEY_SEED: u64 = 3;
/// The byte offset of the function tag in a body.
const OFFSET_FUNCTION_TAG: usize = 35;
/// The byte offset of the arguments in a body.
const OFFSET_ARGUMENTS: usize = 36;
/// The byte size of a body without its arguments.
const BODY_SIZE_WITHOUT_ARGUMENTS: usize = 153;
/// The byte size of the transaction header and the authorization.
const ENVELOPE_SIZE: usize = 34 + 161;

/// The function tags.
const BOND_VALIDATOR: u8 = 3;
const BOND_PUBLIC: u8 = 4;
const UNBOND_PUBLIC: u8 = 5;
const CLAIM_UNBOND_PUBLIC: u8 = 6;
const SET_VALIDATOR_STATE: u8 = 7;
const TRANSFER_PUBLIC: u8 = 11;
const PROTOCOL_VOTE: u8 = 12;
/// The function tags that have a function.
const ASSIGNED_TAGS: [u8; 7] = [
    BOND_VALIDATOR,
    BOND_PUBLIC,
    UNBOND_PUBLIC,
    CLAIM_UNBOND_PUBLIC,
    SET_VALIDATOR_STATE,
    TRANSFER_PUBLIC,
    PROTOCOL_VOTE,
];

/// The staking functions of `credits.aleo` that a built-in mirrors.
const STAKING_FUNCTIONS: [&str; 5] =
    ["bond_validator", "bond_public", "unbond_public", "claim_unbond_public", "set_validator_state"];

fn key(seed: u64) -> PrivateKey<CurrentNetwork> {
    PrivateKey::try_from(CurrentField::from_u64(seed)).expect("A field element is a private key seed")
}

fn address(seed: u64) -> CurrentAddress {
    Address::try_from(key(seed)).expect("A private key has an address")
}

fn signer() -> CurrentAddress {
    address(SIGNER_KEY_SEED)
}

/// An action, with the encodings a reader and a writer must agree on.
struct Case {
    action: CurrentAction,
    tag: u8,
    function: &'static str,
    /// The argument bytes that follow the function tag.
    arguments: Vec<u8>,
    /// The argument fields of the JSON body, in order.
    json: Vec<(&'static str, Value)>,
    /// The offsets of the address kind bytes in the argument bytes.
    kinds: Vec<usize>,
    /// The byte size of the complete transaction.
    size: usize,
    /// The compute charge: the compute spend of the action.
    compute: u64,
}

/// Returns one case for each built-in action whose arguments this crate encodes.
fn cases() -> Result<Vec<Case>> {
    let (withdrawal, validator, staker, recipient) = (address(4), address(5), address(6), address(7));
    let bytes = |address: &CurrentAddress| address.to_bytes_le();
    let amount = 20_000_000_000u64;
    Ok(vec![
        Case {
            action: BuiltinAction::BondValidator { withdrawal, amount, commission: 15 },
            tag: BOND_VALIDATOR,
            function: "bond_validator",
            arguments: [&[0][..], &bytes(&withdrawal)?, &amount.to_le_bytes(), &[15]].concat(),
            json: vec![("withdrawal", json!(withdrawal)), ("amount", json!(amount)), ("commission", json!(15))],
            kinds: vec![0],
            size: 390,
            compute: 4_702,
        },
        Case {
            action: BuiltinAction::BondPublic { validator, withdrawal, amount },
            tag: BOND_PUBLIC,
            function: "bond_public",
            arguments: [&[0][..], &bytes(&validator)?, &[0], &bytes(&withdrawal)?, &amount.to_le_bytes()].concat(),
            json: vec![("validator", json!(validator)), ("withdrawal", json!(withdrawal)), ("amount", json!(amount))],
            kinds: vec![0, 33],
            size: 422,
            compute: 4_102,
        },
        Case {
            action: BuiltinAction::UnbondPublic { staker, amount },
            tag: UNBOND_PUBLIC,
            function: "unbond_public",
            arguments: [&[0][..], &bytes(&staker)?, &amount.to_le_bytes()].concat(),
            json: vec![("staker", json!(staker)), ("amount", json!(amount))],
            kinds: vec![0],
            size: 389,
            compute: 9_397,
        },
        Case {
            action: BuiltinAction::ClaimUnbondPublic { staker },
            tag: CLAIM_UNBOND_PUBLIC,
            function: "claim_unbond_public",
            arguments: [&[0][..], &bytes(&staker)?].concat(),
            json: vec![("staker", json!(staker))],
            kinds: vec![0],
            size: 381,
            compute: 1_735,
        },
        Case {
            action: BuiltinAction::SetValidatorState { is_open: true },
            tag: SET_VALIDATOR_STATE,
            function: "set_validator_state",
            arguments: vec![1],
            json: vec![("is_open", json!(true))],
            kinds: vec![],
            size: 349,
            compute: 714,
        },
        Case {
            action: BuiltinAction::TransferPublic { recipient, amount },
            tag: TRANSFER_PUBLIC,
            function: "transfer_public",
            arguments: [&[0][..], &bytes(&recipient)?, &amount.to_le_bytes()].concat(),
            json: vec![("recipient", json!(recipient)), ("amount", json!(amount))],
            kinds: vec![0],
            size: 389,
            compute: 1_305,
        },
    ])
}

/// Returns a body of `action` from the test signer, at the minimum base fee.
fn body(action: &CurrentAction) -> Result<CurrentBody> {
    BuiltinBody::new(
        CurrentField::from_u64(1).into(),
        CurrentField::from_u64(2).into(),
        420,
        7,
        [9; 32],
        signer(),
        action.clone(),
    )
}

/// Returns a transaction of `action`, signed by the test signer.
fn transaction(action: &CurrentAction) -> Result<CurrentTransaction> {
    let signed = SignedBuiltin::sign_legacy(body(action)?, &key(SIGNER_KEY_SEED), &mut TestRng::from_seed(1))?;
    CurrentTransaction::from_builtin(signed)
}

/// Returns the bytes of a signed call for `body`, without the checks of `SignedBuiltin::sign_legacy`.
fn sign_unchecked(body: &CurrentBody) -> Result<Vec<u8>> {
    let unsigned = body.to_bytes_le()?;
    let signature = Signature::sign_builtin(&key(SIGNER_KEY_SEED), &unsigned, &mut TestRng::from_seed(1))?;
    Ok([&unsigned[..], &[0], &body.signer.to_bytes_le()?, &signature.to_bytes_le()?].concat())
}

/// Returns the bytes of a transaction for the signed call `signed`, whose body bytes are `unsigned`.
fn frame(unsigned: &[u8], signed: &[u8]) -> Result<Vec<u8>> {
    let intent = CurrentNetwork::hash_bhp1024(&[b"aleo/builtin/intent/v1".as_slice(), unsigned].concat().to_bits_le())?;
    let leaf_bits = [[3u8, 0, 0].to_bits_le().as_slice(), intent.to_bits_le().as_slice()].concat();
    let root = *CurrentNetwork::merkle_tree_bhp::<TRANSACTION_DEPTH>(&[leaf_bits])?.root();
    Ok([&[1, 3][..], &root.to_bytes_le()?, signed].concat())
}

#[test]
fn actions_round_trip() -> Result<()> {
    for case in cases()? {
        let body = body(&case.action)?;
        assert_eq!(case.action.tag(), case.tag);
        assert_eq!(case.action.function_name(), case.function);
        assert_eq!(body.function_name(), case.function);

        // The body bytes: the arguments follow the function tag, and every address carries a kind byte.
        let unsigned = [
            &[1][..],
            &CurrentNetwork::ID.to_le_bytes(),
            &body.genesis.to_bytes_le()?,
            &[case.tag],
            &case.arguments,
            &body.salt,
            &body.state_root.to_bytes_le()?,
            &420u32.to_le_bytes(),
            &body.base_fee.to_le_bytes(),
            &7u64.to_le_bytes(),
            &[0],
            &body.signer.to_bytes_le()?,
        ]
        .concat();
        assert_eq!(unsigned.len(), BODY_SIZE_WITHOUT_ARGUMENTS + case.arguments.len());
        assert_eq!(unsigned[OFFSET_FUNCTION_TAG], case.tag);
        assert_eq!(body.to_bytes_le()?, unsigned, "{}", case.function);
        assert_eq!(BuiltinBody::from_bytes_le(&unsigned)?, body);

        // The size and the minimum base fee: the operation cost, the storage charge and the compute charge.
        assert_eq!(ENVELOPE_SIZE + unsigned.len(), case.size, "{}", case.function);
        assert_eq!(body.minimum_base_fee()?, 1_000 + case.size as u64 + case.compute, "{}", case.function);
        assert_eq!(body.base_fee, 1_000 + case.size as u64 + case.compute);

        // The signed call and the transaction.
        let signed = SignedBuiltin::sign_legacy(body.clone(), &key(SIGNER_KEY_SEED), &mut TestRng::from_seed(1))?;
        let signed_bytes = signed.to_bytes_le()?;
        assert_eq!(signed_bytes, sign_unchecked(&body)?);
        assert_eq!(SignedBuiltin::from_bytes_le(&signed_bytes)?, signed);
        let transaction = CurrentTransaction::from_builtin(signed)?;
        let wire = transaction.to_bytes_le()?;
        assert_eq!(wire.len(), case.size);
        assert_eq!(wire, frame(&unsigned, &signed_bytes)?);
        assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
        assert_eq!(CurrentTransaction::from_bytes_le_unchecked(&wire)?, transaction);
        assert_eq!(bincode::deserialize::<CurrentTransaction>(&bincode::serialize(&transaction)?)?, transaction);
        assert_eq!(transaction.builtin().map(|signed| &signed.body), Some(&body));
        assert_eq!(*transaction.fee_amount()?, body.base_fee + 7);

        // The JSON body: the fields of every built-in, then the arguments by name.
        let mut expected = json!({
            "function": case.function,
            "network": CurrentNetwork::ID,
            "genesis": body.genesis,
            "state_root": body.state_root,
            "expires_at": 420,
            "base_fee": body.base_fee,
            "priority_fee": 7,
            "salt": body.salt,
            "signer": body.signer,
        });
        for (name, value) in &case.json {
            expected[*name] = value.clone();
        }
        let json = serde_json::to_value(&transaction)?;
        assert_eq!(json["type"], "builtin");
        assert_eq!(json["builtin"]["body"].to_string(), expected.to_string(), "{}", case.function);
        assert_eq!(serde_json::from_value::<CurrentTransaction>(json.clone())?, transaction);
        assert_eq!(CurrentTransaction::from_str(&transaction.to_string())?, transaction);

        // The JSON reader refuses a missing argument, an unknown field, and the argument of another action.
        let refuse = |bad: Value, what: &str| {
            assert!(serde_json::from_value::<CurrentTransaction>(bad).is_err(), "Accepted {what} in {}", case.function);
        };
        for (name, _) in &case.json {
            let mut bad = json.clone();
            bad["builtin"]["body"].as_object_mut().expect("The body is an object").remove(*name);
            refuse(bad, &format!("a body without '{name}'"));
        }
        for name in ["extra", "recipient", "staker", "is_open", "commission"] {
            if case.json.iter().all(|(argument, _)| *argument != name) {
                let mut bad = json.clone();
                bad["builtin"]["body"][name] = json!(1);
                refuse(bad, &format!("the field '{name}'"));
            }
        }
    }
    Ok(())
}

#[test]
fn unknown_address_kinds_are_refused() -> Result<()> {
    for case in cases()? {
        let unsigned = body(&case.action)?.to_bytes_le()?;
        let refuse = |offset: usize, kind: u8, expected: &str| {
            let mut bad = unsigned.clone();
            assert_eq!(bad[offset], 0, "No kind byte at {offset} in {}", case.function);
            bad[offset] = kind;
            let error = BuiltinBody::<CurrentNetwork>::from_bytes_le(&bad).unwrap_err().to_string();
            assert!(error.contains(expected), "{}: kind {kind} at {offset}: {error}", case.function);
        };
        for kind in [1, 2, 255] {
            // Every address argument.
            for offset in &case.kinds {
                refuse(OFFSET_ARGUMENTS + offset, kind, "Invalid built-in address kind");
            }
            // The signer.
            refuse(unsigned.len() - 33, kind, "Invalid built-in signer kind");
        }
    }
    Ok(())
}

#[test]
fn reserved_tags_and_bad_frames_are_refused() -> Result<()> {
    for case in cases()? {
        let body = body(&case.action)?;
        let unsigned = body.to_bytes_le()?;
        let read =
            |bytes: &[u8]| BuiltinBody::<CurrentNetwork>::from_bytes_le(bytes).map_err(|error| error.to_string());

        // Every function tag that has no function.
        for tag in (0..=u8::MAX).filter(|tag| !ASSIGNED_TAGS.contains(tag)) {
            let mut bad = unsigned.clone();
            bad[OFFSET_FUNCTION_TAG] = tag;
            let error = read(&bad).unwrap_err();
            assert!(error.contains("Invalid built-in function tag"), "{}: tag {tag}: {error}", case.function);
        }
        // A trailing byte, and a missing byte.
        let error = read(&[&unsigned[..], &[0]].concat()).unwrap_err();
        assert!(error.contains("Trailing bytes"), "{}: {error}", case.function);
        assert!(read(&unsigned[..unsigned.len() - 1]).is_err());

        // The signed call refuses both, and the transaction refuses a missing byte.
        let signed = sign_unchecked(&body)?;
        assert!(SignedBuiltin::<CurrentNetwork>::from_bytes_le(&signed).is_ok());
        assert!(SignedBuiltin::<CurrentNetwork>::from_bytes_le(&[&signed[..], &[0]].concat()).is_err());
        assert!(SignedBuiltin::<CurrentNetwork>::from_bytes_le(&signed[..signed.len() - 1]).is_err());
        let wire = frame(&unsigned, &signed)?;
        assert!(CurrentTransaction::from_bytes_le(&wire).is_ok());
        assert!(CurrentTransaction::from_bytes_le(&wire[..wire.len() - 1]).is_err());
    }

    // A flag other than 0 or 1.
    let mut bad = body(&BuiltinAction::SetValidatorState { is_open: false })?.to_bytes_le()?;
    assert_eq!(bad[OFFSET_ARGUMENTS], 0);
    bad[OFFSET_ARGUMENTS] = 2;
    assert!(BuiltinBody::<CurrentNetwork>::from_bytes_le(&bad).is_err());
    Ok(())
}

#[test]
fn stateless_assertions_are_checked() -> Result<()> {
    let signer = signer();
    let (withdrawal, validator) = (address(4), address(5));
    let key = key(SIGNER_KEY_SEED);
    let read = |body: &CurrentBody| -> Result<CurrentTransaction> {
        let signed = sign_unchecked(body)?;
        SignedBuiltin::<CurrentNetwork>::from_bytes_le(&signed)?;
        CurrentTransaction::from_bytes_le_unchecked(&frame(&body.to_bytes_le()?, &signed)?)?;
        CurrentTransaction::from_bytes_le(&frame(&body.to_bytes_le()?, &signed)?)
    };

    // The least amount, the greatest commission, and a delegator who is its own withdrawal address.
    let accepted = [
        BuiltinAction::BondValidator { withdrawal, amount: 1_000_000, commission: 100 },
        BuiltinAction::BondPublic { validator, withdrawal: signer, amount: 1_000_000 },
        BuiltinAction::BondPublic { validator, withdrawal: validator, amount: u64::MAX },
        // The bodies of these functions assert nothing.
        BuiltinAction::UnbondPublic { staker: signer, amount: 0 },
        BuiltinAction::ClaimUnbondPublic { staker: signer },
        BuiltinAction::SetValidatorState { is_open: false },
        BuiltinAction::TransferPublic { recipient: signer, amount: 0 },
    ];
    for action in accepted {
        let body = body(&action)?;
        action.validate(&signer)?;
        body.validate()?;
        SignedBuiltin::sign_legacy(body.clone(), &key, &mut TestRng::from_seed(1))?;
        read(&body)?;
    }

    // One refused action for each assertion in the bodies of `bond_validator` and `bond_public`.
    let refused = [
        (
            BuiltinAction::BondValidator { withdrawal: signer, amount: 1_000_000, commission: 0 },
            "withdrawal address of a validator",
        ),
        (BuiltinAction::BondValidator { withdrawal, amount: 999_999, commission: 0 }, "bond amount is below"),
        (BuiltinAction::BondValidator { withdrawal, amount: 1_000_000, commission: 101 }, "commission exceeds"),
        (BuiltinAction::BondPublic { validator, withdrawal, amount: 999_999 }, "bond amount is below"),
        (BuiltinAction::BondPublic { validator: signer, withdrawal, amount: 1_000_000 }, "bond to itself"),
    ];
    for (action, expected) in refused {
        let body = body(&action)?;
        let check = |result: Result<()>, what: &str| {
            let error = result.unwrap_err().to_string();
            assert!(error.contains(expected), "{what} of {action:?}: {error}");
        };
        check(action.validate(&signer), "validate");
        check(body.validate(), "body validate");
        check(SignedBuiltin::sign_legacy(body.clone(), &key, &mut TestRng::from_seed(1)).map(|_| ()), "sign");
        // A reader refuses the call, although its signature is valid.
        check(read(&body).map(|_| ()), "read");
    }
    Ok(())
}

/// The bodies of the staking functions, which run in a proof for an execution, and never for a
/// built-in. `BuiltinAction::validate` checks their assertions, and the VM passes the operands of
/// their `async` instruction to the finalize scope. If a body changes, both must follow it.
#[test]
fn function_bodies_are_the_ones_that_validate_mirrors() -> Result<()> {
    type Body = (&'static [&'static str], &'static [&'static str]);
    let expected: [Body; 5] = [
        (&["address.public", "u64.public", "u8.public"], &[
            "assert.neq self.signer r0;",
            "gte r1 1_000_000u64 into r3;",
            "assert.eq r3 true;",
            "gt r2 100u8 into r4;",
            "assert.neq r4 true;",
            "async bond_validator self.signer r0 r1 r2 into r5;",
        ]),
        (&["address.public", "address.public", "u64.public"], &[
            "gte r2 1_000_000u64 into r3;",
            "assert.eq r3 true;",
            "assert.neq self.caller r0;",
            "async bond_public self.caller r0 r1 r2 into r4;",
        ]),
        (&["address.public", "u64.public"], &["async unbond_public self.caller r0 r1 into r2;"]),
        (&["address.public"], &["async claim_unbond_public r0 into r1;"]),
        (&["boolean.public"], &["async set_validator_state self.caller r0 into r1;"]),
    ];

    let program = Program::<CurrentNetwork>::credits()?;
    for (name, (inputs, instructions)) in STAKING_FUNCTIONS.iter().zip_eq(expected) {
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
        let finalize = function.finalize_logic().expect("A staking function has a finalize scope");
        let Some(Instruction::Async(call)) = instructions.last() else { panic!("'{name}' does not end in 'async'") };
        assert_eq!(finalize.inputs().len(), call.operands().len());
        assert!(finalize.input_types().iter().all(|input| matches!(input, FinalizeType::Plaintext(_))));
        assert!(!finalize.commands().iter().any(|command| matches!(command, Command::Await(_))));
    }
    Ok(())
}

/// What a path through a finalize scope has fixed so far.
#[derive(Clone, Default)]
struct PathFacts {
    /// The registers whose boolean value the path fixes, by name.
    booleans: HashMap<String, bool>,
    /// The mapping and key of each entry that a `get` has read since the last `remove` from the
    /// mapping. The entry is present, as a `get` of an absent key fails the scope.
    read: HashSet<(String, String)>,
}

impl PathFacts {
    /// Returns the boolean value of `operand`, if the path fixes it.
    fn boolean(&self, operand: &Operand<CurrentNetwork>) -> Option<bool> {
        match operand.to_string().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            register => self.booleans.get(register).copied(),
        }
    }

    /// Returns the facts of the path on which the operands are equal, or unequal if `equal` is
    /// `false`. Returns `None` if the path fixes the opposite.
    fn assume(&self, first: &Operand<CurrentNetwork>, second: &Operand<CurrentNetwork>, equal: bool) -> Option<Self> {
        let known = match (first == second, self.boolean(first), self.boolean(second)) {
            (true, ..) => Some(true),
            (false, Some(first), Some(second)) => Some(first == second),
            _ => None,
        };
        if let Some(known) = known {
            return (known == equal).then(|| self.clone());
        }
        // A register of unknown value, compared with a boolean, takes the value that the comparison needs.
        let mut facts = self.clone();
        for (register, other) in [(first, second), (second, first)] {
            if let (None, Some(value)) = (self.boolean(register), self.boolean(other)) {
                facts.booleans.insert(register.to_string(), value == equal);
            }
        }
        Some(facts)
    }

    /// Records the result of a boolean `and`, `or`, `nand`, `nor` or `not`, if the path fixes it.
    fn evaluate(&mut self, instruction: &Instruction<CurrentNetwork>) {
        let values: Vec<_> = instruction.operands().iter().map(|operand| self.boolean(operand)).collect();
        // The result of `and` if one operand is `false` or all are `true`, and of `or` in the converse.
        let fixed = |absorbing: bool| {
            if values.contains(&Some(absorbing)) {
                Some(absorbing)
            } else if values.iter().all(|value| *value == Some(!absorbing)) {
                Some(!absorbing)
            } else {
                None
            }
        };
        let (and, or) = (fixed(false), fixed(true));
        let result = match *instruction.opcode() {
            "and" => and,
            "or" => or,
            "nand" => and.map(|value| !value),
            "nor" | "not" => or.map(|value| !value),
            _ => None,
        };
        if let (Some(value), [destination]) = (result, instruction.destinations().as_slice()) {
            self.booleans.insert(destination.to_string(), value);
        }
    }
}

/// Adds to `counts` the number of key-value operations of each path through `finalize` from the
/// command at `index`, which follows `writes` operations. A `set` writes once. A `remove` writes once
/// if the path has read its key, and once or not at all otherwise. A branch that contradicts the
/// facts of the path is not taken. The facts hold booleans only, so a path that only arithmetic rules
/// out is counted.
fn count_writes(
    finalize: &FinalizeCore<CurrentNetwork>,
    mut index: usize,
    mut facts: PathFacts,
    mut writes: usize,
    counts: &mut BTreeSet<usize>,
) {
    while let Some(command) = finalize.commands().get(index) {
        index += 1;
        let branch = match command {
            Command::Get(get) => {
                facts.read.insert((get.mapping().to_string(), get.key().to_string()));
                None
            }
            Command::Set(_) => {
                writes += 1;
                None
            }
            Command::Remove(remove) => {
                let mapping = remove.mapping_name().to_string();
                let is_read = facts.read.contains(&(mapping.clone(), remove.key().to_string()));
                facts.read.retain(|(name, _)| *name != mapping);
                // The path on which the key is absent, and the `remove` writes nothing.
                if !is_read {
                    count_writes(finalize, index, facts.clone(), writes, counts);
                }
                writes += 1;
                None
            }
            Command::Instruction(instruction) => {
                facts.evaluate(instruction);
                None
            }
            Command::BranchEq(branch) => Some((branch.first(), branch.second(), branch.position(), true)),
            Command::BranchNeq(branch) => Some((branch.first(), branch.second(), branch.position(), false)),
            _ => None,
        };
        if let Some((first, second, position, equal)) = branch {
            let target = finalize.positions()[position];
            assert!(target >= index, "A branch of 'finalize {}' goes backwards", finalize.name());
            if let Some(taken) = facts.assume(first, second, equal) {
                count_writes(finalize, target, taken, writes, counts);
            }
            match facts.assume(first, second, !equal) {
                Some(next) => facts = next,
                None => return,
            }
        }
    }
    counts.insert(writes);
}

/// Returns the least and the greatest number of key-value operations of a path through the finalize
/// scope of the `credits.aleo` function `name`, as `count_writes` counts them.
fn write_bounds(program: &Program<CurrentNetwork>, name: &str) -> Result<(usize, usize)> {
    let function = program.get_function(&Identifier::from_str(name)?)?;
    let finalize = function.finalize_logic().expect("A staking function has a finalize scope");
    let mut counts = BTreeSet::new();
    count_writes(finalize, 0, PathFacts::default(), 0, &mut counts);
    match (counts.first(), counts.last()) {
        (Some(least), Some(greatest)) => Ok((*least, *greatest)),
        _ => bail!("'finalize {name}' has no path"),
    }
}

#[test]
fn accepted_staking_builtins_hold_the_writes_of_their_finalize_scope() -> Result<()> {
    let program = Program::<CurrentNetwork>::credits()?;
    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    // The least and the greatest number of writes of each finalize scope, without the fee debit.
    // `unbond_public` writes at least three times. After `branch.eq r13 true to unbond_validator`, the
    // branch to `end` on `r28 = nor r13 r27` is never taken, and every path from there writes.
    let expected = [(4, 6), (3, 5), (3, 9), (2, 3), (1, 1)];

    for ((case, name), expected) in cases()?.iter().zip(STAKING_FUNCTIONS).zip_eq(expected) {
        assert_eq!(case.function, name);
        let (least, greatest) = write_bounds(&program, name)?;
        assert_eq!((least, greatest), expected, "The writes of 'finalize {name}' changed");

        // An accepted built-in holds the fee debit and the writes of one path.
        let transaction = transaction(&case.action)?;
        for count in 0..=greatest + 3 {
            let accepted = ConfirmedTransaction::accepted_builtin(0, transaction.clone(), vec![write; count]);
            assert_eq!(accepted.is_ok(), (least + 1..=greatest + 1).contains(&count), "{name}: {count} operations");
            // The byte encoding of an accepted built-in has the same bounds.
            if let Ok(accepted) = accepted {
                assert_eq!(ConfirmedTransaction::read_le(&accepted.to_bytes_le()?[..])?, accepted);
            }
        }
    }
    Ok(())
}

/// A rejected built-in holds the fee debit alone, and has the ID of the accepted one. No accepted
/// built-in holds the fee debit alone.
#[test]
fn accepted_builtins_hold_more_than_the_fee_debit() -> Result<()> {
    let mut actions: Vec<_> = cases()?.into_iter().map(|case| case.action).collect();
    // The range of a vote does not depend on its entries.
    let vote = ProofSwitchVote {
        network_id: CurrentNetwork::ID,
        system: ProofSystem::Varuna,
        action: ProofSwitchVote::ACTION_DISABLE,
        nonce: 0,
        expires: 420,
    };
    actions.push(BuiltinAction::ProtocolVote(Box::new(ProtocolVote::new(vote, vec![])?)));
    assert_eq!(actions.iter().map(BuiltinAction::tag).collect::<Vec<_>>(), ASSIGNED_TAGS, "An action for each tag");
    let fee_debit = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    for action in &actions {
        let transaction = transaction(action)?;
        ConfirmedTransaction::rejected_builtin(0, transaction.clone(), vec![fee_debit])?;
        for count in 0..=1 {
            let accepted = ConfirmedTransaction::accepted_builtin(0, transaction.clone(), vec![fee_debit; count]);
            assert!(accepted.is_err(), "{}: {count} operations", action.function_name());
        }
    }
    Ok(())
}

/// The bytes of a rejected unbond, relabelled as an accepted one, do not read.
#[test]
fn a_rejected_unbond_does_not_read_as_accepted() -> Result<()> {
    let transaction = transaction(&BuiltinAction::UnbondPublic { staker: address(6), amount: 1 })?;
    let fee_debit =
        vec![FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one())];
    assert!(ConfirmedTransaction::accepted_builtin(0, transaction.clone(), fee_debit.clone()).is_err());

    let rejected = ConfirmedTransaction::rejected_builtin(0, transaction, fee_debit)?;
    let mut bytes = rejected.to_bytes_le()?;
    assert_eq!(ConfirmedTransaction::read_le(&bytes[..])?, rejected);
    // The first byte is the variant: 4 for an accepted built-in, 5 for a rejected one.
    assert_eq!(bytes[0], 5);
    bytes[0] = 4;
    assert!(ConfirmedTransaction::<CurrentNetwork>::read_le(&bytes[..]).is_err());
    Ok(())
}
