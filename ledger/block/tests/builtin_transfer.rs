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

use snarkvm_console::{
    account::{IntentDomain, MlDsa65SigningKey, P521SigningKey, PrivateKey, ShortIdentity, p521_builtin_public_key},
    network::{TestnetV0, prelude::*},
    program::{TRANSACTION_DEPTH, TransactionLeaf},
    types::{Address, Field},
};
use snarkvm_ledger_block::{
    BuiltinScheme,
    ConfirmedTransaction,
    Identity,
    IntentAction,
    IntentBody,
    SignedIntent,
    Transaction,
    Transactions,
};
use snarkvm_synthesizer_program::FinalizeOperation;

use serde_json::{Value, json};

type CurrentNetwork = TestnetV0;
type CurrentField = Field<CurrentNetwork>;
type CurrentTransaction = Transaction<CurrentNetwork>;

const LEGACY_TEST_KEY_SEED: u64 = 3;
const LEGACY_SIGNATURE_RNG_SEED: u64 = 0x416c_656f;
const GOLDEN_RECIPIENT: &str = "aleo1q9vzc85az4wu2uc3jlfjq4aaleyfzhw7kphk9uapxd6y5ek55x8aw4zy3ur6j40ydvts55fq92hqlfwqjg0kww5wf24r9s0zxm8nhjuqvakz88";

fn hex(bytes: &[u8]) -> String {
    let digits = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| [digits[usize::from(byte >> 4)], digits[usize::from(byte & 0xf)]])
        .map(char::from)
        .collect()
}

fn expected_base_fee(function: &str, wire_len: usize) -> Result<u64> {
    let finalize_cost = match function {
        "transfer_public" => 1_596,
        "bond_validator" => 5_943,
        "bond_public" => 5_211,
        "unbond_public" => 11_245,
        "claim_unbond_public" => 1_920,
        "set_validator_state" => 859,
        _ => bail!("Unknown built-in function '{function}'"),
    };
    let size = u64::try_from(wire_len)?;
    Ok(1000 + finalize_cost + if size > 5000 { size * size / 5000 } else { size })
}

fn golden_body() -> Result<(IntentBody<CurrentNetwork>, PrivateKey<CurrentNetwork>)> {
    let key = PrivateKey::try_from(CurrentField::from_u64(LEGACY_TEST_KEY_SEED))?;
    let body = IntentBody {
        network: 1,
        genesis: CurrentField::from_u64(1).into(),
        state_root: CurrentField::from_u64(2).into(),
        expires_at: 420,
        base_fee: 1_421,
        priority_fee: 7,
        salt: std::array::from_fn(|index| u8::try_from(index).expect("Salt has 32 bytes")),
        signer: Identity::Old(Address::try_from(&key)?),
        action: IntentAction::transfer_public(Identity::New(GOLDEN_RECIPIENT.parse()?), 100_000_000),
    };
    Ok((body, key))
}

#[test]
fn golden_legacy_transfer_in() -> Result<()> {
    let (body, key) = golden_body()?;
    let Identity::Old(signer) = body.signer else { bail!("Expected a legacy signer") };
    let recipient: ShortIdentity = GOLDEN_RECIPIENT.parse()?;
    let amount = 100_000_000u64;
    let signer_bytes = signer.to_bytes_le()?;
    let genesis = CurrentField::from_u64(1).to_bytes_le()?;
    let state_root = CurrentField::from_u64(2).to_bytes_le()?;

    let unsigned = [
        &[1, 1, 0][..],
        &genesis,
        b"\x07credits\x04aleo\x00\x00\x0ftransfer_public\x02",
        &[0, 18, 0],
        recipient.as_bytes(),
        &[0, 12, 0],
        &amount.to_le_bytes(),
        &body.salt,
        &state_root,
        &420u32.to_le_bytes(),
        &1_421u64.to_le_bytes(),
        &7u64.to_le_bytes(),
        &[0],
        &signer_bytes,
    ]
    .concat();
    let input =
        snarkvm_console::account::Signature::<CurrentNetwork>::intent_message(IntentDomain::Execution, &unsigned)?;
    let signature = snarkvm_console::account::Signature::sign_intent(
        &key,
        IntentDomain::Execution,
        &unsigned,
        &mut TestRng::from_seed(LEGACY_SIGNATURE_RNG_SEED),
    )?;
    let signature_bytes = signature.to_bytes_le()?;
    let intent = CurrentNetwork::hash_bhp1024(
        &[b"aleo/signed_execution/intent/v1".as_slice(), &unsigned].concat().to_bits_le(),
    )?;
    let intent_bytes = intent.to_bytes_le()?;
    let leaf_bytes = [&[4, 0, 0][..], &intent_bytes].concat();
    let leaf_bits = [[4u8, 0, 0].to_bits_le().as_slice(), intent.to_bits_le().as_slice()].concat();
    let root = *CurrentNetwork::merkle_tree_bhp::<TRANSACTION_DEPTH>(&[leaf_bits])?.root();
    let id: <CurrentNetwork as Network>::TransactionID = root.into();
    let id_bytes = root.to_bytes_le()?;
    let authorization = [&[0][..], &signer_bytes, &signature_bytes].concat();
    let wire = [&[1, 4][..], &id_bytes, &unsigned, &authorization].concat();

    let vector = json!({
        "network": "TestnetV0",
        "legacy_test_key_seed": LEGACY_TEST_KEY_SEED,
        "legacy_signature_rng_seed": LEGACY_SIGNATURE_RNG_SEED,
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
        "legacy_signing_message": input,
        "legacy_signature_hex": hex(&signature_bytes),
        "intent_field": intent.to_string(),
        "intent_field_hex": hex(&intent_bytes),
        "transaction_leaf_hex": hex(&leaf_bytes),
        "transaction_root": root.to_string(),
        "transaction_id_hex": hex(&id_bytes),
        "transaction_id": id.to_string(),
        "transaction_wire_hex": hex(&wire),
        "transaction_wire_size": wire.len(),
    });
    let expected_vector: Value = serde_json::from_str(include_str!("fixtures/builtin_transfer_in_v1.json"))?;
    assert_eq!(vector, expected_vector, "{}", serde_json::to_string_pretty(&vector)?);

    assert_eq!(body.to_bytes_le()?, unsigned);
    assert_eq!(body.intent_field()?, intent);
    assert_eq!(
        (body.storage_cost(BuiltinScheme::Legacy)?, body.finalize_cost()?, body.minimum_base_fee()?),
        (458, 1_596, 3_054)
    );
    let signed = SignedIntent::sign_legacy(body.clone(), &key, &mut TestRng::from_seed(LEGACY_SIGNATURE_RNG_SEED))?;
    let signed_wire = [unsigned.clone(), authorization.clone()].concat();
    assert_eq!(signed.to_bytes_le()?, signed_wire);
    assert_eq!(IntentBody::from_body_bytes(IntentDomain::Execution, &unsigned)?, body);
    let transaction = CurrentTransaction::from_intent(signed)?;
    assert_eq!(transaction.id(), id);
    assert_eq!(transaction.to_root()?, root);
    assert_eq!(transaction.to_bytes_le()?, wire);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
    assert_eq!(CurrentTransaction::from_bytes_le_unchecked(&wire)?, transaction);
    assert_eq!(bincode::deserialize::<CurrentTransaction>(&bincode::serialize(&transaction)?)?, transaction);
    let expected_json = json!({
        "type": "signed_execution",
        "id": id,
        "signed_execution": {
            "body": {
                "program": "credits.aleo",
                "edition": 0,
                "function": "transfer_public",
                "inputs": [recipient.to_string(), "100000000u64"],
                "network": 1,
                "genesis": body.genesis,
                "state_root": body.state_root,
                "expires_at": 420,
                "base_fee": 1_421,
                "priority_fee": 7,
                "salt": body.salt,
                "signer": signer.to_string(),
            },
            "authorization": authorization,
        },
    });
    assert_eq!(transaction.to_string(), expected_json.to_string());
    assert_eq!(serde_json::from_value::<CurrentTransaction>(expected_json)?, transaction);

    let leaf = transaction.to_leaf(&intent)?;
    assert_eq!(leaf, TransactionLeaf::new_signed_execution(intent));
    assert_eq!(leaf.to_bytes_le()?, leaf_bytes);
    assert!(CurrentNetwork::verify_merkle_path_bhp(&transaction.to_path(&leaf)?, &root, &leaf.to_bits_le()));
    assert!(
        transaction
            .to_leaf(&CurrentField::zero())
            .expect_err("Built-ins have no transitions")
            .to_string()
            .contains("has no transition")
    );
    assert_eq!(transaction.transitions().next_back(), None);
    assert_eq!(transaction.fee_transition(), None);
    assert_eq!(*transaction.fee_amount()?, 1_428);
    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    let included = ConfirmedTransaction::accepted_signed_execution(0, transaction.clone(), vec![write; 3])?;
    let receipt_wire = [&[6, 0, 0, 0, 0][..], &wire, &[3, 0], &write.to_bytes_le()?.repeat(3)].concat();
    assert_eq!(included.to_bytes_le()?, receipt_wire);
    assert_eq!(ConfirmedTransaction::read_le(&receipt_wire[..])?, included);
    let receipt_json = json!({
        "status": "accepted",
        "type": "signed_execution",
        "index": 0,
        "transaction": transaction,
        "finalize": [write, write, write],
    });
    assert_eq!(included.to_string(), receipt_json.to_string());
    assert_eq!(serde_json::from_value::<ConfirmedTransaction<CurrentNetwork>>(receipt_json)?, included);
    let transactions = Transactions::from(&[included]);
    assert!(CurrentNetwork::verify_merkle_path_bhp(
        &transactions.to_path(id)?,
        &transactions.to_transactions_root()?,
        &id.to_bits_le()
    ));
    assert_eq!(transaction.clone().into_transitions().next(), None);

    let resigned = CurrentTransaction::from_intent(SignedIntent::sign_legacy(
        body,
        &key,
        &mut TestRng::from_seed(LEGACY_SIGNATURE_RNG_SEED + 1),
    )?)?;
    assert_eq!(resigned.id(), id);
    assert_ne!(resigned.to_bytes_le()?, wire);
    Ok(())
}

#[test]
fn confirmed_builtin_receipts_round_trip_at_each_action_limit() -> Result<()> {
    let (mut body, _) = golden_body()?;
    let key = MlDsa65SigningKey::from_seed(&[7; 32]);
    let signer = ShortIdentity::from_ml_dsa_65_public_key(&key.public_key())?;
    let withdrawal = ShortIdentity::from_ml_dsa_65_public_key(&MlDsa65SigningKey::from_seed(&[8; 32]).public_key())?;
    body.signer = Identity::New(signer);
    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    for (action, minimum, maximum) in [
        (IntentAction::transfer_public(Identity::New(withdrawal), 1), 3, 3),
        (IntentAction::bond_validator(Identity::New(withdrawal), 100_000_000, 0), 5, 7),
        (IntentAction::bond_public(Identity::New(withdrawal), Identity::New(signer), 10_000_000_000), 4, 6),
        (IntentAction::unbond_public(Identity::New(signer), 10_000_000_000), 4, 10),
        (IntentAction::claim_unbond_public(Identity::New(signer)), 3, 4),
        (IntentAction::set_validator_state(true), 2, 2),
    ] {
        body.action = action;
        body.base_fee = body.minimum_base_fee()?;
        let tx = CurrentTransaction::from_intent(SignedIntent::sign_ml_dsa_65(body.clone(), &key)?)?;
        if matches!(body.function_name()?, "bond_public" | "bond_validator") {
            let count = minimum + 1;
            assert!(ConfirmedTransaction::accepted_signed_execution(7, tx.clone(), vec![write; count]).is_err());
            let invalid = ConfirmedTransaction::AcceptedSignedExecution(7, tx.clone(), vec![write; count]);
            let bytes = invalid.to_bytes_le()?;
            let prefix = &bytes[..7 + tx.to_bytes_le()?.len()];
            for error in [
                ConfirmedTransaction::<CurrentNetwork>::read_le(prefix).expect_err("Invalid count"),
                ConfirmedTransaction::<CurrentNetwork>::read_le_unchecked(prefix).expect_err("Invalid count"),
            ] {
                assert!(error.to_string().contains("Invalid number of built-in finalize operations"));
            }
        }
        assert!(
            ConfirmedTransaction::rejected_signed_execution(7, tx.clone(), vec![FinalizeOperation::RemoveKeyValue(
                CurrentField::one(),
                CurrentField::one()
            )])
            .is_err()
        );
        for count in [minimum, maximum] {
            let receipt = ConfirmedTransaction::accepted_signed_execution(0, tx.clone(), vec![write; count])?;
            let bytes = receipt.to_bytes_le()?;
            assert_eq!(ConfirmedTransaction::read_le(&bytes[..])?, receipt);
            assert_eq!(ConfirmedTransaction::read_le_unchecked(&bytes[..])?, receipt);
        }
        assert!(ConfirmedTransaction::accepted_signed_execution(0, tx.clone(), vec![write; maximum + 1]).is_err());
        assert!(ConfirmedTransaction::accepted_signed_execution(0, tx.clone(), vec![write; minimum - 1]).is_err());
        let rejected = ConfirmedTransaction::rejected_signed_execution(0, tx.clone(), vec![write])?;
        assert_eq!(ConfirmedTransaction::read_le(&rejected.to_bytes_le()?[..])?, rejected);
        assert!(ConfirmedTransaction::rejected_signed_execution(0, tx, vec![write; 2]).is_err());
    }
    Ok(())
}

#[test]
fn scheme_helpers_sign_nondefault_receiving_bindings() -> Result<()> {
    use snarkvm_console::account::{IdentitySigningKey, ReceiveHash};
    let (mut body, _) = golden_body()?;
    let ml = MlDsa65SigningKey::from_seed(&[7; 32]);
    let p521 = P521SigningKey::from_slice(&[1; 66])?;
    for kem in [ReceiveHash::public_only([9; 64]), ReceiveHash::from_digest([42; 64])] {
        for signer in [IdentitySigningKey::MlDsa65(&ml), IdentitySigningKey::P521(&p521)] {
            body.signer = Identity::New(ShortIdentity::from_signer(signer, kem));
            let signed = match signer {
                IdentitySigningKey::MlDsa65(key) => {
                    assert!(SignedIntent::sign_ml_dsa_65(body.clone(), key).is_err());
                    SignedIntent::sign_ml_dsa_65_with_binding(body.clone(), key, kem)?
                }
                IdentitySigningKey::P521(key) => {
                    assert!(SignedIntent::sign_p521(body.clone(), key).is_err());
                    SignedIntent::sign_p521_with_binding(body.clone(), key, kem)?
                }
            };
            signed.verify()?;
            assert_eq!(signed.to_bytes_le()?, SignedIntent::sign_identity(body.clone(), signer, kem)?.to_bytes_le()?);
        }
    }
    Ok(())
}

#[test]
fn short_identity_transfers_use_signer_scheme_and_full_wire_fee() -> Result<()> {
    let (mut body, _) = golden_body()?;
    let legacy = body.signer;
    let mut p521_key_bytes = [0; 66];
    p521_key_bytes[65] = 1;
    let p521 = P521SigningKey::from_slice(&p521_key_bytes)?;
    let p521_address = ShortIdentity::from_p521_public_key(&p521_builtin_public_key(&p521))?;
    let ml_dsa = MlDsa65SigningKey::from_seed(&[7; 32]);
    let ml_dsa_address = ShortIdentity::from_ml_dsa_65_public_key(&ml_dsa.public_key())?;

    body.signer = Identity::New(p521_address);
    body.action = IntentAction::transfer_public(Identity::New(ml_dsa_address), 100_000_000);
    body.base_fee = body.minimum_base_fee_for(BuiltinScheme::P521)?;
    assert!(SignedIntent::sign_ml_dsa_65(body.clone(), &ml_dsa).is_err());
    let transfer = SignedIntent::sign_p521(body.clone(), &p521)?;
    let transaction = CurrentTransaction::from_intent(transfer)?;
    let wire = transaction.to_bytes_le()?;
    assert_eq!(&wire[84..100], b"\x0ftransfer_public");
    assert_eq!(wire.len(), 660);
    assert_eq!((body.storage_cost(BuiltinScheme::P521)?, body.finalize_cost()?, body.base_fee), (660, 1_596, 3_256));
    assert_eq!(wire[330], 1);
    assert_eq!(&wire[331..396], p521_address.as_bytes());
    assert_eq!(wire[396], 2);
    let mut mismatched = wire.clone();
    mismatched[333] ^= 1;
    assert!(CurrentTransaction::from_bytes_le_unchecked(&mismatched).is_err());
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);

    // Both P-521 authorization encodings name the same transaction.
    let high_s = [
        1, 212, 31, 68, 192, 208, 117, 33, 125, 227, 60, 35, 200, 82, 14, 138, 143, 141, 206, 185, 206, 141, 54, 150,
        157, 115, 64, 204, 114, 246, 224, 196, 213, 214, 88, 83, 14, 27, 78, 114, 37, 152, 189, 118, 129, 88, 30, 129,
        246, 44, 141, 16, 4, 232, 147, 154, 227, 212, 118, 17, 77, 244, 191, 176, 47, 128,
    ];
    let mut alternate = wire.clone();
    alternate[wire.len() - high_s.len()..].copy_from_slice(&high_s);
    assert_ne!(alternate, wire);
    let decoded = CurrentTransaction::from_bytes_le(&alternate)?;
    let Transaction::SignedExecution(id, signed) = &decoded else { bail!("Expected a built-in transfer") };
    signed.verify()?;
    assert_eq!(*id, transaction.id());
    assert_eq!(decoded.to_bytes_le()?, alternate);

    body.action = IntentAction::transfer_public(legacy, 100_000_000);
    body.base_fee = body.minimum_base_fee_for(BuiltinScheme::P521)?;
    let payment = CurrentTransaction::from_intent(SignedIntent::sign_p521(body.clone(), &p521)?)?;
    assert_eq!((payment.to_bytes_le()?.len(), body.base_fee), (627, 3_223));

    body.signer = Identity::New(ml_dsa_address);
    body.action = IntentAction::transfer_public(Identity::New(p521_address), 100_000_000);
    body.base_fee = body.minimum_base_fee_for(BuiltinScheme::MlDsa65)?;
    let transfer = CurrentTransaction::from_intent(SignedIntent::sign_ml_dsa_65(body.clone(), &ml_dsa)?)?;
    assert_eq!((transfer.to_bytes_le()?.len(), body.base_fee), (5_722, 9144));
    assert_eq!(CurrentTransaction::from_bytes_le(&transfer.to_bytes_le()?)?, transfer);

    body.action = IntentAction::transfer_public(legacy, 100_000_000);
    body.base_fee = body.minimum_base_fee_for(BuiltinScheme::MlDsa65)?;
    assert!(SignedIntent::sign_p521(body.clone(), &p521).is_err());
    let transfer_out = SignedIntent::sign_ml_dsa_65(body.clone(), &ml_dsa)?;
    let transaction = CurrentTransaction::from_intent(transfer_out)?;
    let wire = transaction.to_bytes_le()?;
    assert_eq!(&wire[84..100], b"\x0ftransfer_public");
    assert_eq!(wire.len(), 5_689);
    assert_eq!((body.storage_cost(BuiltinScheme::MlDsa65)?, body.finalize_cost()?, body.base_fee), (6472, 1_596, 9068));
    assert_eq!(wire[297], 1);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, transaction);
    let json = serde_json::to_value(&transaction)?;
    assert_eq!(json["signed_execution"]["body"]["function"], "transfer_public");
    assert_eq!(serde_json::from_value::<CurrentTransaction>(json)?, transaction);
    let mut mutated = wire;
    mutated[297] = 2;
    assert!(CurrentTransaction::from_bytes_le(&mutated).is_err());
    Ok(())
}

#[test]
fn private_settlement_is_not_a_builtin_function() -> Result<()> {
    let (body, key) = golden_body()?;
    let mut header = body.to_bytes_le()?;
    header.truncate(1 + 2 + body.genesis.to_bytes_le()?.len());
    header.push(240);
    let error = IntentBody::<CurrentNetwork>::from_body_bytes(IntentDomain::Builtin, &header)
        .expect_err("Unexpected private transfer tag");
    assert_eq!(error.to_string(), "Invalid built-in action tag");

    let tx = CurrentTransaction::from_intent(SignedIntent::sign_legacy(body, &key, &mut TestRng::fixed(4055))?)?;
    let mut json = serde_json::to_value(tx)?;
    json["signed_execution"]["body"]["function"] = json!("z_transfer");
    let error = serde_json::from_value::<CurrentTransaction>(json).expect_err("Unexpected private transfer function");
    assert!(error.to_string().contains("Invalid legacy signed transaction signature"), "{error}");
    let (mut body, _) = golden_body()?;
    let IntentAction::Call(ref mut call) = body.action else { bail!("Expected a call") };
    call.function_name = "z_transfer".parse()?;
    assert!(call.function().is_err());
    assert!(SignedIntent::sign_legacy(body, &key, &mut TestRng::fixed(4055)).is_err());
    Ok(())
}

#[test]
fn transfer_json_rejects_duplicate_and_unknown_fields() -> Result<()> {
    let (body, key) = golden_body()?;
    let tx = CurrentTransaction::from_intent(SignedIntent::sign_legacy(body, &key, &mut TestRng::fixed(4055))?)?;
    let json = tx.to_string();
    assert_eq!(json.parse::<CurrentTransaction>()?, tx);

    // Keep the signed value last so a last-wins parser would still verify the transaction.
    for (field, prefix) in [
        (r#""inputs":"#, r#""inputs":[],"#),
        (r#""program":"#, r#""program":"other.aleo","#),
        (r#""function":"#, r#""function":"bond_public","#),
        (r#""authorization":"#, r#""authorization":[],"#),
        (r#""type":"#, r#""type":"execute","#),
        (r#""id":"#, r#""unexpected":true,"#),
        (r#""body":"#, r#""unexpected":true,"#),
        (r#""signer":"#, r#""unexpected":true,"#),
    ] {
        let invalid = json.replacen(field, &format!("{prefix}{field}"), 1);
        assert_ne!(invalid, json);
        assert!(invalid.parse::<CurrentTransaction>().is_err(), "Accepted {prefix} before {field}");
    }

    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    for receipt in [
        ConfirmedTransaction::accepted_signed_execution(0, tx.clone(), vec![write; 3])?,
        ConfirmedTransaction::rejected_signed_execution(0, tx, vec![write])?,
    ] {
        let json = receipt.to_string();
        assert_eq!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&json)?, receipt);
        let invalid = json.replacen(r#""inputs":"#, r#""inputs":[],"inputs":"#, 1);
        assert_ne!(invalid, json);
        assert!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&invalid).is_err());
    }
    Ok(())
}

#[test]
fn bad_builtin_frames_and_tampered_intents_are_rejected() -> Result<()> {
    let (body, key) = golden_body()?;
    let mut rng = TestRng::from_seed(LEGACY_SIGNATURE_RNG_SEED);
    let signed = SignedIntent::sign_legacy(body.clone(), &key, &mut rng)?;
    let transaction = CurrentTransaction::from_intent(signed.clone())?;
    let wire = transaction.to_bytes_le()?;

    let mut bad_id = wire.clone();
    bad_id[2] ^= 1;
    assert!(CurrentTransaction::from_bytes_le(&bad_id).is_err());
    assert_ne!(CurrentTransaction::from_bytes_le_unchecked(&bad_id)?.id(), transaction.id());

    let mut bad_signature = wire.clone();
    bad_signature[330] ^= 1;
    assert!(CurrentTransaction::from_bytes_le(&bad_signature).is_err());
    let decoded = CurrentTransaction::from_bytes_le_unchecked(&bad_signature)?;
    let Transaction::SignedExecution(_, signed_call) = decoded else { bail!("Expected a signed execution") };
    assert!(signed_call.verify().is_err());

    assert!(CurrentTransaction::from_bytes_le(&wire[..wire.len() - 1]).is_err());
    for (offset, byte) in [
        (1, 3),
        (34, 2),
        (35, 0),
        (69, 0),
        (69, 1),
        (69, 2),
        (70, 2),
        (264, 2),
        (297, 1),
        (297, 255),
        (70, 128),
        (264, 255),
    ] {
        let mut bad_wire = wire.clone();
        bad_wire[offset] = byte;
        assert!(CurrentTransaction::from_bytes_le(&bad_wire).is_err(), "Accepted byte {byte} at {offset}");
    }
    let mut bad_claimed_address = wire.clone();
    let other_key = PrivateKey::<CurrentNetwork>::new(&mut rng)?;
    bad_claimed_address[298..330].copy_from_slice(&Address::try_from(&other_key)?.to_bytes_le()?);
    assert!(CurrentTransaction::from_bytes_le(&bad_claimed_address).is_err());
    let mut extra_byte = wire.clone();
    extra_byte.push(0);
    assert!(CurrentTransaction::from_bytes_le(&extra_byte).is_err());
    assert!(CurrentTransaction::from_bytes_le_unchecked(&extra_byte).is_err());
    assert!(bincode::deserialize::<CurrentTransaction>(&bincode::serialize(&extra_byte)?).is_err());
    let mut stream = extra_byte.as_slice();
    assert_eq!(CurrentTransaction::read_le(&mut stream)?, transaction);
    assert_eq!(stream, &[0]);

    let mut tampered = signed;
    tampered.body.priority_fee += 1;
    assert!(tampered.verify().is_err());
    assert!(CurrentTransaction::from_intent(tampered).is_err());
    let mut invalid_body = body.clone();
    invalid_body.expires_at = 0;
    assert!(SignedIntent::sign_legacy(invalid_body, &key, &mut rng).is_err());
    let mut invalid_body = body.clone();
    invalid_body.priority_fee = u64::MAX;
    assert!(SignedIntent::sign_legacy(invalid_body, &key, &mut rng).is_err());
    let mut invalid_body = body;
    invalid_body.base_fee = CurrentNetwork::MAX_FEE;
    assert!(SignedIntent::sign_legacy(invalid_body, &key, &mut rng).is_err());

    let mut json = serde_json::to_value(&transaction)?;
    json["signed_execution"]["body"]["function"] = json!("transfer");
    assert!(serde_json::from_value::<CurrentTransaction>(json).is_err());
    let mut json = serde_json::to_value(&transaction)?;
    json["signed_execution"]["body"]["amount"] = json!(1);
    assert!(serde_json::from_value::<CurrentTransaction>(json).is_err());
    Ok(())
}

#[test]
fn staking_arguments_and_authorization_are_canonical() -> Result<()> {
    let (mut body, legacy) = golden_body()?;
    let old = body.signer;
    let ml = MlDsa65SigningKey::from_seed(&[7; 32]);
    let p = P521SigningKey::from_slice(&[1; 66])?;
    let validator = ShortIdentity::from_ml_dsa_65_public_key(&ml.public_key())?;
    let withdrawal = ShortIdentity::from_p521_public_key(&p521_builtin_public_key(&p))?;
    let v = Identity::New(validator);
    let w = Identity::New(withdrawal);
    let Identity::Old(owner) = old else { bail!("Legacy payer") };
    let amount = 10_000_000_000;
    let value = format!("{amount}u64");
    for (name, action, expected) in [
        ("bond_validator", IntentAction::bond_validator(w, amount, 7), vec![
            withdrawal.to_string(),
            value.clone(),
            "7u8".into(),
        ]),
        ("bond_public", IntentAction::bond_public(v, w, amount), vec![
            validator.to_string(),
            withdrawal.to_string(),
            value.clone(),
        ]),
        ("bond_public", IntentAction::bond_public(v, old, amount), vec![
            validator.to_string(),
            owner.to_string(),
            value.clone(),
        ]),
        ("unbond_public", IntentAction::unbond_public(old, amount), vec![owner.to_string(), value.clone()]),
        ("unbond_public", IntentAction::unbond_public(v, amount), vec![validator.to_string(), value]),
        ("claim_unbond_public", IntentAction::claim_unbond_public(old), vec![owner.to_string()]),
        ("claim_unbond_public", IntentAction::claim_unbond_public(v), vec![validator.to_string()]),
        ("set_validator_state", IntentAction::set_validator_state(false), vec!["false".into()]),
        ("set_validator_state", IntentAction::set_validator_state(true), vec!["true".into()]),
    ] {
        body.action = action;
        let mut args = b"\x07credits\x04aleo\x00\x00".to_vec();
        args.push(u8::try_from(name.len())?);
        args.extend(name.as_bytes());
        args.push(u8::try_from(expected.len())?);
        for arg in &expected {
            args.extend(arg.parse::<snarkvm_console::program::Plaintext<CurrentNetwork>>()?.to_bytes_le()?);
        }
        for (signer, scheme, auth) in
            [(old, BuiltinScheme::Legacy, 161), (v, BuiltinScheme::MlDsa65, 5392), (w, BuiltinScheme::P521, 330)]
        {
            body.signer = signer;
            body.base_fee = body.minimum_base_fee_for(scheme)?;
            let signed = match scheme {
                BuiltinScheme::Legacy => SignedIntent::sign_legacy(body.clone(), &legacy, &mut TestRng::fixed(53))?,
                BuiltinScheme::MlDsa65 => SignedIntent::sign_ml_dsa_65(body.clone(), &ml)?,
                BuiltinScheme::P521 => SignedIntent::sign_p521(body.clone(), &p)?,
            };
            let tx = CurrentTransaction::from_intent(signed)?;
            let wire = tx.to_bytes_le()?;
            assert_eq!(&wire[69..69 + args.len()], args);
            assert_eq!(
                wire.len(),
                34 + 35 + args.len() + 84 + if scheme == BuiltinScheme::Legacy { 33 } else { 66 } + auth
            );
            assert_eq!(body.base_fee, expected_base_fee(name, wire.len())?);
            assert_eq!(IntentBody::from_body_bytes(IntentDomain::Execution, &wire[34..wire.len() - auth])?, body);
            assert!(
                IntentBody::<CurrentNetwork>::from_body_bytes(
                    IntentDomain::Execution,
                    &wire[34..wire.len() - auth + 1]
                )
                .is_err()
            );
            assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, tx);
            assert_eq!(CurrentTransaction::from_bytes_le_unchecked(&wire)?, tx);
            assert_eq!(bincode::deserialize::<CurrentTransaction>(&bincode::serialize(&tx)?)?, tx);
            assert!(CurrentTransaction::from_bytes_le(&wire[..wire.len() - 1]).is_err());
            let mut json = serde_json::to_value(&tx)?;
            let call = &json["signed_execution"]["body"];
            assert_eq!(call["inputs"], json!(expected));
            assert_eq!(call["function"], name);
            assert_eq!(serde_json::from_value::<CurrentTransaction>(json.clone())?, tx);
            json["signed_execution"]["body"]["recipient"] = Value::Null;
            assert!(serde_json::from_value::<CurrentTransaction>(json).is_err());
        }
    }
    Ok(())
}

#[test]
fn staking_rejects_duplicate_arguments_and_noncanonical_booleans() -> Result<()> {
    let (mut body, _) = golden_body()?;
    let key = MlDsa65SigningKey::from_seed(&[7; 32]);
    body.signer = Identity::New(ShortIdentity::from_ml_dsa_65_public_key(&key.public_key())?);
    body.action = IntentAction::set_validator_state(true);
    body.base_fee = body.minimum_base_fee()?;
    let mut invalid = body.to_bytes_le()?;
    invalid[50 + 1 + "set_validator_state".len() + 1 + 3] = 2;
    assert!(IntentBody::<CurrentNetwork>::from_body_bytes(IntentDomain::Execution, &invalid).is_err());

    let transaction = CurrentTransaction::from_intent(SignedIntent::sign_ml_dsa_65(body, &key)?)?;
    let json = transaction.to_string();
    for replacement in [
        r#""inputs":["false"],"inputs":["true"]"#,
        r#""inputs":[1]"#,
        r#""inputs":["true"],"amount":0"#,
        r#""unexpected":true"#,
    ] {
        let invalid = json.replacen(r#""inputs":["true"]"#, replacement, 1);
        assert_ne!(invalid, json);
        assert!(serde_json::from_str::<CurrentTransaction>(&invalid).is_err());
    }
    let mut invalid = serde_json::to_value(&transaction)?;
    invalid["signed_execution"]["ignored"] = Value::Null;
    assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());
    let mut invalid = serde_json::to_value(&transaction)?;
    invalid["ignored"] = Value::Null;
    assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());
    Ok(())
}

#[test]
fn legacy_delegation_destination_is_typed_and_bound_to_the_intent() -> Result<()> {
    let (mut body, key) = golden_body()?;
    let Identity::Old(signer) = body.signer else { bail!("Expected a legacy signer") };
    let validator: ShortIdentity = GOLDEN_RECIPIENT.parse()?;
    let withdrawal_identity = Identity::New(validator);
    let legacy = Identity::Old(signer);
    body.action = IntentAction::bond_public(Identity::New(validator), legacy, 123);
    let sign = |body| SignedIntent::sign_legacy(body, &key, &mut TestRng::from_seed(1));
    let mut signed = sign(body.clone())?;
    let original = CurrentTransaction::from_intent(signed.clone())?;
    let original_body = body.to_bytes_le()?;
    assert_eq!(original_body[132], 0);
    for tag in 8..=10 {
        let mut retired = original_body.clone();
        retired[35] = tag;
        assert!(IntentBody::<CurrentNetwork>::from_body_bytes(IntentDomain::Execution, &retired).is_err());
    }
    let mut invalid_kind = original_body;
    invalid_kind[131] = 3;
    assert!(IntentBody::<CurrentNetwork>::from_body_bytes(IntentDomain::Execution, &invalid_kind).is_err());

    signed.body.action = IntentAction::bond_public(Identity::New(validator), withdrawal_identity, 123);
    assert_eq!(signed.body.to_bytes_le()?[132], 18);
    assert_ne!(signed.body.intent_field()?, body.intent_field()?);
    assert!(signed.verify().is_err());
    let other = CurrentTransaction::from_intent(sign(signed.body.clone())?)?;
    assert_ne!(other.id(), original.id());

    let mut invalid = serde_json::to_value(&original)?;
    invalid["signed_execution"]["body"]["inputs"][1] = json!(validator);
    assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());
    let mut invalid = serde_json::to_value(&other)?;
    invalid["signed_execution"]["body"]["inputs"][1] = json!(validator.to_string().to_uppercase());
    assert!(serde_json::from_value::<CurrentTransaction>(invalid).is_err());

    let unbond = IntentAction::unbond_public(Identity::Old(signer), 123);
    let claim = IntentAction::claim_unbond_public(Identity::Old(signer));
    body.action = unbond;
    let mut signed = sign(body.clone())?;
    signed.body.action = claim.clone();
    assert!(signed.verify().is_err());
    signed.body.action = IntentAction::unbond_public(Identity::Old(signer), 124);
    assert!(signed.verify().is_err());
    let other_staker = Address::try_from(&PrivateKey::try_from(CurrentField::from_u64(4))?)?;
    signed.body.action = IntentAction::unbond_public(Identity::Old(other_staker), 123);
    assert!(signed.verify().is_err());
    body.action = claim;
    let mut signed = sign(body)?;
    signed.body.action = IntentAction::claim_unbond_public(Identity::Old(other_staker));
    assert!(signed.verify().is_err());
    Ok(())
}

#[test]
fn legacy_delegation_receipts_enforce_action_limits() -> Result<()> {
    let (mut body, key) = golden_body()?;
    let Identity::Old(staker) = body.signer else { bail!("Expected a legacy signer") };
    let validator = GOLDEN_RECIPIENT.parse()?;
    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    for (action, minimum, maximum) in [
        (IntentAction::bond_public(Identity::New(validator), body.signer, 1), 4, 6),
        (IntentAction::unbond_public(Identity::Old(staker), 1), 4, 10),
        (IntentAction::claim_unbond_public(Identity::Old(staker)), 3, 4),
    ] {
        body.action = action;
        let signed = SignedIntent::sign_legacy(body.clone(), &key, &mut TestRng::from_seed(1))?;
        let tx = CurrentTransaction::from_intent(signed)?;
        let tx_bytes = tx.to_bytes_le()?;
        if matches!(body.function_name()?, "bond_public" | "bond_validator") {
            let count = minimum + 1;
            assert!(ConfirmedTransaction::accepted_signed_execution(7, tx.clone(), vec![write; count]).is_err());
            let invalid = ConfirmedTransaction::AcceptedSignedExecution(7, tx.clone(), vec![write; count]);
            let bytes = invalid.to_bytes_le()?;
            let prefix = &bytes[..7 + tx.to_bytes_le()?.len()];
            for error in [
                ConfirmedTransaction::<CurrentNetwork>::read_le(prefix).expect_err("Invalid count"),
                ConfirmedTransaction::<CurrentNetwork>::read_le_unchecked(prefix).expect_err("Invalid count"),
            ] {
                assert!(error.to_string().contains("Invalid number of built-in finalize operations"));
            }
        }
        assert!(
            ConfirmedTransaction::rejected_signed_execution(7, tx.clone(), vec![FinalizeOperation::RemoveKeyValue(
                CurrentField::one(),
                CurrentField::one()
            )])
            .is_err()
        );
        for count in [minimum, maximum] {
            let receipt = ConfirmedTransaction::accepted_signed_execution(7, tx.clone(), vec![write; count])?;
            let bytes = receipt.to_bytes_le()?;
            let count_bytes = u16::try_from(count)?.to_le_bytes();
            assert_eq!(&bytes[..5], &[6, 7, 0, 0, 0]);
            assert_eq!(&bytes[5..5 + tx_bytes.len()], tx_bytes);
            assert_eq!(&bytes[5 + tx_bytes.len()..7 + tx_bytes.len()], &count_bytes);
            assert_eq!(ConfirmedTransaction::read_le(bytes.as_slice())?, receipt);
            assert_eq!(ConfirmedTransaction::read_le_unchecked(bytes.as_slice())?, receipt);
            assert_eq!(
                bincode::deserialize::<ConfirmedTransaction<CurrentNetwork>>(&bincode::serialize(&receipt)?)?,
                receipt
            );
            let extra_byte = [bytes.as_slice(), &[0]].concat();
            assert!(ConfirmedTransaction::<CurrentNetwork>::from_bytes_le(&extra_byte).is_err());
            assert!(ConfirmedTransaction::<CurrentNetwork>::from_bytes_le_unchecked(&extra_byte).is_err());
            assert!(
                bincode::deserialize::<ConfirmedTransaction<CurrentNetwork>>(&bincode::serialize(&extra_byte)?)
                    .is_err()
            );
            let mut stream = extra_byte.as_slice();
            assert_eq!(ConfirmedTransaction::read_le(&mut stream)?, receipt);
            assert_eq!(stream, &[0]);
            let json = receipt.to_string();
            assert_eq!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&json)?, receipt);
            let duplicate = json.replacen(r#""network":1"#, r#""network":1,"network":1"#, 1);
            assert_ne!(duplicate, json);
            assert!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&duplicate).is_err());
            let mut invalid = serde_json::to_value(&receipt)?;
            invalid["rejected"] = Value::Null;
            assert!(serde_json::from_value::<ConfirmedTransaction<CurrentNetwork>>(invalid).is_err());
        }
        for count in [minimum - 1, maximum + 1] {
            assert!(ConfirmedTransaction::accepted_signed_execution(7, tx.clone(), vec![write; count]).is_err());
            let invalid = ConfirmedTransaction::AcceptedSignedExecution(7, tx.clone(), vec![write; count]);
            let bytes = invalid.to_bytes_le()?;
            assert!(ConfirmedTransaction::<CurrentNetwork>::read_le(bytes.as_slice()).is_err());
            assert!(ConfirmedTransaction::<CurrentNetwork>::read_le_unchecked(bytes.as_slice()).is_err());
            let error = ConfirmedTransaction::<CurrentNetwork>::read_le(&bytes[..7 + tx_bytes.len()])
                .expect_err("The count must be rejected before reading any finalize operations");
            assert!(error.to_string().contains("Invalid number of built-in finalize operations"));
            assert!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&invalid.to_string()).is_err());
        }
        let rejected = ConfirmedTransaction::rejected_signed_execution(7, tx.clone(), vec![write])?;
        let bytes = rejected.to_bytes_le()?;
        assert_eq!(bytes[0], 7);
        assert_eq!(ConfirmedTransaction::read_le(bytes.as_slice())?, rejected);
        assert_eq!(ConfirmedTransaction::read_le_unchecked(bytes.as_slice())?, rejected);
        assert_eq!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&rejected.to_string())?, rejected);
        for count in [0, 2] {
            assert!(ConfirmedTransaction::rejected_signed_execution(7, tx.clone(), vec![write; count]).is_err());
            let invalid = ConfirmedTransaction::RejectedSignedExecution(7, tx.clone(), vec![write; count]);
            let bytes = invalid.to_bytes_le()?;
            assert!(ConfirmedTransaction::<CurrentNetwork>::read_le(bytes.as_slice()).is_err());
            assert!(ConfirmedTransaction::<CurrentNetwork>::read_le_unchecked(bytes.as_slice()).is_err());
        }
    }
    Ok(())
}

#[test]
fn validator_replacement_is_not_a_builtin() -> Result<()> {
    let (body, old) = golden_body()?;
    let tx = CurrentTransaction::from_intent(SignedIntent::sign_legacy(body, &old, &mut TestRng::fixed(4055))?)?;
    let mut wire = tx.to_bytes_le()?;
    wire[69] = 241;
    assert!(CurrentTransaction::from_bytes_le_unchecked(&wire).is_err());
    let bad = tx.to_string().replace("transfer_public", "migrate_validator");
    assert_ne!(bad, tx.to_string());
    assert!(bad.parse::<CurrentTransaction>().is_err());
    Ok(())
}

#[test]
fn arc53_legacy_transfer_public_vector() -> Result<()> {
    use snarkvm_console::{account::Signature, network::MainnetV0};
    let reference: Value = serde_json::from_str(include_str!("fixtures/signed_transfer_public_v1.json"))?;
    let key = PrivateKey::try_from(Field::<MainnetV0>::from_u64(3))?;
    let body: IntentBody<MainnetV0> = IntentBody {
        network: 0,
        genesis: Field::<MainnetV0>::from_u64(1).into(),
        state_root: Field::<MainnetV0>::from_u64(2).into(),
        expires_at: 420,
        base_fee: 2730,
        priority_fee: 7,
        salt: std::array::from_fn(|i| i as u8),
        signer: Identity::Old(Address::try_from(&key)?),
        action: IntentAction::transfer_public(
            Identity::Old(reference["inputs"][0].as_str().expect("fixture").parse()?),
            100_000_000,
        ),
    };
    let bytes = body.to_bytes_le()?;
    assert_eq!(body.minimum_base_fee()?, 3_021);
    for offset in [67, bytes.len() - 33] {
        for kind in [2, 128, 255] {
            let mut invalid = bytes.clone();
            invalid[offset] = kind;
            assert!(IntentBody::<MainnetV0>::from_body_bytes(IntentDomain::Execution, &invalid).is_err());
        }
    }
    assert_eq!(hex(&bytes), reference["unsigned_body_hex"]);
    assert_eq!(
        serde_json::to_value(Signature::<MainnetV0>::intent_message(IntentDomain::Execution, &bytes)?)?,
        reference["signing_message"]
    );
    let sign =
        |seed| Transaction::from_intent(SignedIntent::sign_legacy(body.clone(), &key, &mut TestRng::from_seed(seed))?);
    let tx = sign(LEGACY_SIGNATURE_RNG_SEED)?;
    assert_eq!(tx.id().to_string(), reference["transaction_id"]);
    assert_eq!(tx.to_bytes_le()?.len(), 425);
    assert_eq!(hex(&tx.to_bytes_le()?), reference["transaction_wire_hex"]);
    assert_eq!(Transaction::from_bytes_le(&tx.to_bytes_le()?)?, tx);
    assert_eq!(serde_json::from_value::<Transaction<MainnetV0>>(serde_json::to_value(&tx)?)?, tx);
    let other = sign(123)?;
    assert_ne!(other.to_bytes_le()?, tx.to_bytes_le()?);
    assert_eq!(other.id(), tx.id());
    Ok(())
}

#[test]
fn protocol_vote_id_covers_entries_and_excludes_payer_authorization() -> Result<()> {
    use snarkvm_console::account::{AccountSignature, Identity, IdentitySignature, IdentitySigningKey, ReceiveHash};
    use snarkvm_ledger_block::{ProofSwitchVote, ProofSystem, ProtocolVote};

    let (mut body, payer) = golden_body()?;
    let mut rng = TestRng::fixed(54);
    let vote = ProofSwitchVote {
        network_id: CurrentNetwork::ID,
        system: ProofSystem::Varuna,
        action: ProofSwitchVote::ACTION_ENABLE,
        nonce: 0x0807_0605_0403_0201,
        expires: 0x0c0b_0a09,
    };
    let message = vote.signing_bytes()?;
    assert_eq!(hex(&message), "0c010001020102030405060708090a0b0c");
    let key = P521SigningKey::from_slice(&[7; 65])?;
    let signature =
        IdentitySignature::sign_vote(IdentitySigningKey::P521(&key), ReceiveHash::public_only([9; 64]), &message)?;
    let identity = Identity::New(signature.identity());
    let fields = vote.to_fields::<CurrentNetwork>()?;
    let legacy = Address::try_from(&payer)?;
    let mut transaction = |rng: &mut TestRng| -> Result<CurrentTransaction> {
        let entries = vec![
            (Identity::Old(legacy), AccountSignature::Old(payer.sign(&fields, rng)?)),
            (identity, AccountSignature::New(signature.clone())),
        ];
        let payload = ProtocolVote::new(vote, entries)?;
        assert!(payload.verify_signatures()?);
        body.action = IntentAction::ProtocolVote(Box::new(payload));
        body.base_fee = body.minimum_base_fee()?;
        CurrentTransaction::from_intent(SignedIntent::sign_legacy(body.clone(), &payer, rng)?)
    };
    let first = transaction(&mut rng)?;
    let changed = transaction(&mut rng)?;
    assert_ne!(first.id(), changed.id());
    let CurrentTransaction::Builtin(_, signed) = &first else { bail!("Expected a built-in") };
    let resigned = CurrentTransaction::from_builtin(snarkvm_ledger_block::SignedBuiltin::sign_legacy(
        signed.body.clone(),
        &payer,
        &mut rng,
    )?)?;
    assert_eq!(first.id(), resigned.id());
    let wire = first.to_bytes_le()?;
    assert_ne!(wire, resigned.to_bytes_le()?);
    assert_eq!(&wire[69..86], &message);
    assert_eq!(&wire[86..88], &[2, 0]);
    assert_eq!(wire[87 + 161], 1);
    assert_eq!(wire[87 + 161 + 66], 2);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, first);
    Ok(())
}

#[test]
fn protocol_vote_mixed_signatures_and_limits() -> Result<()> {
    use snarkvm_console::account::{AccountSignature, Identity, IdentitySignature, IdentitySigningKey, ReceiveHash};
    use snarkvm_ledger_block::{ProofSwitchVote, ProofSystem, ProtocolVote};
    let (mut body, payer) = golden_body()?;
    let mut rng = TestRng::fixed(53);
    let vote = ProofSwitchVote {
        network_id: CurrentNetwork::ID,
        system: ProofSystem::Varuna,
        action: 1,
        nonce: 0,
        expires: 420,
    };
    let fields = vote.to_fields::<CurrentNetwork>()?;
    let legacy = (Identity::Old(Address::try_from(&payer)?), AccountSignature::Old(payer.sign(&fields, &mut rng)?));
    assert!(ProtocolVote::new(vote, vec![legacy.clone(); 65]).is_err());
    let mut entries = vec![legacy.clone(); 64];
    body.action = IntentAction::ProtocolVote(Box::new(ProtocolVote::new(vote, entries.clone())?));
    body.base_fee = body.minimum_base_fee()?;
    let tx = CurrentTransaction::from_intent(SignedIntent::sign_legacy(body.clone(), &payer, &mut rng)?)?;
    let wire = tx.to_bytes_le()?;
    assert_eq!(wire.len(), 10669);
    assert_eq!(wire[69], 12);
    assert_eq!(wire[86], 64);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, tx);
    assert_eq!(body.finalize_cost()?, 173_767);
    assert_eq!(body.base_fee, 197_532);
    let signing_bytes = vote.signing_bytes()?;
    assert_eq!(hex(&signing_bytes), "0c010001010000000000000000a4010000");
    assert_eq!(&wire[69..86], &signing_bytes);
    assert_eq!(fields.len(), 5);
    let mut unknown = wire.clone();
    unknown[69] = 242;
    assert!(CurrentTransaction::from_bytes_le_unchecked(&unknown).is_err());
    for (index, byte) in [(72, 2), (86, 65), (87, 2), (87, 255)] {
        let mut bad = wire.clone();
        bad[index] = byte;
        assert!(CurrentTransaction::from_bytes_le(&bad).is_err());
    }
    entries.truncate(1);
    let key = MlDsa65SigningKey::from_seed(&[19; 32]);
    let sig = IdentitySignature::sign_vote(IdentitySigningKey::MlDsa65(&key), ReceiveHash::ZERO_TAG, &signing_bytes)?;
    assert!(sig.verify_builtin(sig.identity(), &signing_bytes).is_err());
    assert!(!sig.verify_vote(sig.identity(), &fields.to_bytes_le()?));
    assert!(!sig.verify_vote(sig.identity(), &signing_bytes[1..]));
    for index in 0..signing_bytes.len() {
        let mut changed = signing_bytes.clone();
        changed[index] ^= 1;
        assert!(!sig.verify_vote(sig.identity(), &changed));
    }
    entries.push((Identity::New(sig.identity()), AccountSignature::New(sig.clone())));
    let p521 = P521SigningKey::from_slice(&[7; 65])?;
    let endorsement =
        IdentitySignature::sign_vote(IdentitySigningKey::P521(&p521), ReceiveHash::ZERO_TAG, &signing_bytes)?;
    entries.push((Identity::New(endorsement.identity()), AccountSignature::New(endorsement)));
    let mut payload = ProtocolVote::new(vote, entries)?;
    assert!(payload.verify_signatures()?);
    let mut full_committee = body.clone();
    let entry = (payload.entries[1].0, AccountSignature::New(sig.clone()));
    full_committee.action = IntentAction::ProtocolVote(Box::new(ProtocolVote::new(vote, vec![entry.clone(); 40])?));
    assert_eq!(full_committee.finalize_cost()?, 184_992);
    let bytes = full_committee.to_bytes_le()?;
    assert_eq!(bytes.len(), body.to_bytes_le()?.len() - 64 * 161 + 40 * (1 + 65 + IdentitySignature::ML_DSA_SIZE));
    let encoded = sig.to_bytes_le()?;
    for i in 0..40 {
        let start = 87 - 34 + i * (66 + encoded.len()) + 66;
        assert_eq!(&bytes[start..start + encoded.len()], &encoded);
    }
    for count in [25, 40, 64] {
        full_committee.action =
            IntentAction::ProtocolVote(Box::new(ProtocolVote::new(vote, vec![entry.clone(); count])?));
        full_committee.base_fee = full_committee.minimum_base_fee()?;
        let signed = SignedIntent::sign_legacy(full_committee.clone(), &payer, &mut rng)?;
        signed.verify()?;
    }
    payload.vote = ProofSwitchVote { nonce: 1, ..vote }.into();
    assert!(!payload.verify_signatures()?);
    payload.vote = vote.into();
    body.action = IntentAction::ProtocolVote(Box::new(payload));
    // The compute discount applies once to the fixed charge and all three endorsements.
    assert_eq!(body.finalize_cost()?, 29_892);
    body.base_fee = body.minimum_base_fee()?;
    let tx = CurrentTransaction::from_intent(SignedIntent::sign_legacy(body, &payer, &mut rng)?)?;
    assert_eq!(CurrentTransaction::from_bytes_le(&tx.to_bytes_le()?)?, tx);
    assert_eq!(tx.to_string().parse::<CurrentTransaction>()?, tx);
    let encoded = tx.to_string();
    for field in [r#""nonce":0"#, r#""kind":1"#] {
        let repeated = encoded.replacen(field, &format!("{field},{field}"), 1);
        assert_ne!(encoded, repeated);
        assert!(repeated.parse::<CurrentTransaction>().is_err());
    }
    let mut bad = serde_json::to_value(&tx)?;
    bad["builtin"]["body"]["signatures"][1]["kind"] = json!(0);
    assert!(serde_json::from_value::<CurrentTransaction>(bad).is_err());
    let op = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    for n in 0..5 {
        assert_eq!(ConfirmedTransaction::accepted_builtin(0, tx.clone(), vec![op; n]).is_ok(), n == 3);
        assert_eq!(ConfirmedTransaction::rejected_builtin(0, tx.clone(), vec![op; n]).is_ok(), n == 1);
    }
    Ok(())
}

#[test]
fn proved_transition_values_require_legacy_addresses() -> Result<()> {
    use snarkvm_console::program::{Argument, Future, Literal, Plaintext, ProgramID};
    use snarkvm_ledger_block::{Input, Output};

    let function = CurrentField::from_u64(17);
    let tcm = CurrentField::from_u64(29);
    let hash = |fields: Vec<CurrentField>| {
        CurrentNetwork::hash_psd8(&[vec![function], fields, vec![tcm, CurrentField::zero()]].concat())
    };
    let legacy = ProgramID::<CurrentNetwork>::credits().to_address()?;
    for (literal, allowed) in [
        (Literal::from(legacy), true),
        (Literal::Address(snarkvm_console::account::Identity::New(GOLDEN_RECIPIENT.parse()?)), false),
    ] {
        let value = Plaintext::from(literal);
        let id = hash(value.to_fields()?)?;
        for input in [Input::Public(id, Some(value.clone())), Input::Constant(id, Some(value.clone()))] {
            assert_eq!(input.verify(function, &tcm, 0), allowed);
        }
        for output in [Output::Public(id, Some(value.clone())), Output::Constant(id, Some(value.clone()))] {
            assert_eq!(output.verify(function, &tcm, 0), allowed);
        }
        let future = Future::new(ProgramID::credits(), "transfer_public".parse()?, vec![Argument::Plaintext(value)]);
        let output = Output::Future(hash(future.to_fields()?)?, Some(future));
        assert_eq!(output.verify(function, &tcm, 0), allowed);
    }
    Ok(())
}

#[test]
fn signed_execution_and_vote_frames_are_disjoint() -> Result<()> {
    let (body, key) = golden_body()?;
    let tx = CurrentTransaction::from_intent(SignedIntent::sign_legacy(body, &key, &mut TestRng::fixed(53))?)?;
    let mut wire = tx.to_bytes_le()?;
    assert_eq!(&wire[..2], &[1, 4]);
    assert_eq!(&wire[69..82], b"\x07credits\x04aleo");
    assert_eq!(&wire[82..101], b"\x00\x00\x0ftransfer_public\x02");
    assert_eq!(&wire[101..104], &[0, 18, 0]);
    for offset in [82, 100, 101, 102] {
        let mut wrong = wire.clone();
        wrong[offset] = 17;
        assert!(CurrentTransaction::from_bytes_le(&wrong).is_err());
    }
    wire[1] = 3;
    for tag in [3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
        wire[69] = tag;
        assert!(CurrentTransaction::from_bytes_le(&wire).is_err());
    }
    let write = FinalizeOperation::UpdateKeyValue(CurrentField::one(), CurrentField::one(), CurrentField::one());
    let accepted = ConfirmedTransaction::accepted_signed_execution(1, tx.clone(), vec![write; 3])?;
    let rejected = ConfirmedTransaction::rejected_signed_execution(1, tx, vec![write])?;
    for (receipt, tag) in [(accepted, 6), (rejected, 7)] {
        let mut bytes = receipt.to_bytes_le()?;
        assert_eq!(bytes[0], tag);
        bytes[0] -= 2;
        assert!(ConfirmedTransaction::<CurrentNetwork>::from_bytes_le(&bytes).is_err());
    }
    Ok(())
}

#[test]
fn signed_signature_domains_are_disjoint() -> Result<()> {
    use snarkvm_console::account::{IdentitySignature, IdentitySigningKey, ReceiveHash, Signature};
    let (body, payer) = golden_body()?;
    let mut rng = TestRng::fixed(54);
    let bytes = body.to_bytes_le()?;
    let address = Address::try_from(&payer)?;
    let domains = [IntentDomain::Execution, IntentDomain::Builtin];
    for domain in domains {
        let fields = Signature::<CurrentNetwork>::intent_message(domain, &bytes)?;
        assert!(payer.sign(&fields, &mut rng).is_err());
        let sig = Signature::sign_intent(&payer, domain, &bytes, &mut rng)?;
        for other in domains {
            assert_eq!(sig.verify(&address, &Signature::intent_message(other, &bytes)?), domain == other);
        }
    }
    let key = MlDsa65SigningKey::from_seed(&[53; 32]);
    let call = IdentitySignature::sign_execution(IdentitySigningKey::MlDsa65(&key), ReceiveHash::ZERO_TAG, &bytes)?;
    let vote = IdentitySignature::sign_builtin(IdentitySigningKey::MlDsa65(&key), ReceiveHash::ZERO_TAG, &bytes)?;
    assert!(vote.verify_execution(call.identity(), &bytes).is_err());
    assert!(call.verify_builtin(vote.identity(), &bytes).is_err());
    Ok(())
}

#[test]
fn freeze_vote_transcript_and_maximum_endorsements() -> Result<()> {
    use snarkvm_console::account::{AccountSignature, Identity, IdentitySignature, IdentitySigningKey, ReceiveHash};
    use snarkvm_ledger_block::{FreezeVote, ProtocolVote, ProtocolVoteMessage};
    let (mut body, payer) = golden_body()?;
    let vote = FreezeVote { network_id: 1, action: 1, duration: 61, nonce: 7, expires: 420 };
    let message = ProtocolVoteMessage::from(vote).signing_bytes()?;
    assert_eq!(hex(&message), "0c010000013d0000000700000000000000a4010000");
    let thaw = ProtocolVoteMessage::from(FreezeVote { action: 2, duration: 0, ..vote });
    assert_eq!(hex(&thaw.signing_bytes()?), "0c01000002000000000700000000000000a4010000");
    let key = MlDsa65SigningKey::from_seed(&[71; 32]);
    let sig = IdentitySignature::sign_vote(IdentitySigningKey::MlDsa65(&key), ReceiveHash::ZERO_TAG, &message)?;
    let entry = (Identity::New(sig.identity()), AccountSignature::New(sig));
    let mut payload = ProtocolVote::new(vote, vec![entry.clone()])?;
    assert!(payload.verify_signatures()?);
    payload.vote = FreezeVote { duration: 62, ..vote }.into();
    assert!(!payload.verify_signatures()?);
    body.action = IntentAction::ProtocolVote(Box::new(ProtocolVote::new(vote, vec![entry.clone(); 64])?));
    assert_eq!(body.to_bytes_le()?.len(), 345_262);
    SignedIntent::sign_legacy(body.clone(), &payer, &mut TestRng::fixed(54))?.verify()?;
    body.action = IntentAction::ProtocolVote(Box::new(ProtocolVote::new(vote, vec![entry])?));
    let tx = CurrentTransaction::from_intent(SignedIntent::sign_legacy(body, &payer, &mut TestRng::fixed(55))?)?;
    let wire = tx.to_bytes_le()?;
    assert_eq!(&wire[69..90], &message);
    assert_eq!(wire[90], 1);
    assert_eq!(CurrentTransaction::from_bytes_le(&wire)?, tx);
    let encoded = tx.to_string();
    assert_eq!(encoded.parse::<CurrentTransaction>()?, tx);
    for extra in [r#""duration":61"#, r#""system":"varuna""#] {
        let bad = encoded.replacen(r#""duration":61"#, &format!(r#""duration":61,{extra}"#), 1);
        assert_ne!(bad, encoded);
        assert!(bad.parse::<CurrentTransaction>().is_err());
    }
    Ok(())
}
