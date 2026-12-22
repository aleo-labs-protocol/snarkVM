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

use console::types::Boolean;

use super::*;

// Wycheproof `ecdsa_secp521r1_sha512_test.json`, test group 1, test 3: the message "123400".
const PUBLIC_KEY: &str = "02012a908bfc5b70e17bdfae74294994808bf2a42dab59af8b0523a026d640a2a3d6d344520b62177e2cfa339ca42fb0883ec425904fbda2833a3b5b0a9a00811365d8";
const MESSAGE: &str = "313233343030";
// Its `s` is above `n / 2`.
const SIGNATURE_HIGH_S: &str = "014141e4d94a58c1e747cbd9ee6670a41eac3c26fb4db3248e45d583179076e6b19a8e2003657a108f91f9a103157edff9b37df2b436a77dc112927d907ac9ba25870108afa91b34bd904c680471e943af336fb90c5fb2b91401a58c9b1f467bf81af8049965dd8b45f12e152f4f7fd3780e3492f31ed2680d4777fbe655fe779ad897ab";
// The same signature with `n - s` in place of `s`.
const SIGNATURE_LOW_S: &str = "014141e4d94a58c1e747cbd9ee6670a41eac3c26fb4db3248e45d583179076e6b19a8e2003657a108f91f9a103157edff9b37df2b436a77dc112927d907ac9ba258700f75056e4cb426fb397fb8e16bc50cc9046f3a04d46ebfe5a7364e0b98407e507f5b820a9f8793e6856507c81757efb713d4896f7507c54cfb2d519b8a6f65fcc5e";

const PROGRAM: &str = r"
program ecdsa_p521.aleo;

mapping results:
    key as u8.public;
    value as boolean.public;

function verify:
    input r0 as u8.public;
    input r1 as [u8; 132u32].public;
    input r2 as [u8; 67u32].public;
    input r3 as [u8; 6u32].public;
    async verify r0 r1 r2 r3 into r4;
    output r4 as ecdsa_p521.aleo/verify.future;

finalize verify:
    input r0 as u8.public;
    input r1 as [u8; 132u32].public;
    input r2 as [u8; 67u32].public;
    input r3 as [u8; 6u32].public;
    ecdsa.verify.p521.sha512 r1 r2 r3 into r4;
    set r4 into results[r0];

constructor:
    assert.eq true true;
";

fn byte_array(hex: &str) -> Value<CurrentNetwork> {
    let bytes = hex::decode(hex).unwrap();
    Value::Plaintext(Plaintext::Array(
        bytes.into_iter().map(|byte| Plaintext::from(Literal::U8(U8::new(byte)))).collect(),
        Default::default(),
    ))
}

// This test verifies that:
// - a program that uses `ecdsa.verify.p521.sha512` cannot be deployed before `V25`, and can be deployed at `V25`.
// - executing the program stores the result of the verification, for valid and invalid signatures.
#[test]
#[ignore = "slow"]
fn test_ecdsa_p521_sha512() {
    let rng = &mut TestRng::default();
    let caller_private_key = sample_genesis_private_key();
    let vm = deploy_across_v25(&Program::from_str(PROGRAM).unwrap(), V25_SYNTAX_ERROR, rng);

    // Each case is a (key in `results`, signature, message, expected result).
    let cases = [
        (0u8, SIGNATURE_LOW_S, MESSAGE, true),
        (1u8, SIGNATURE_HIGH_S, MESSAGE, true),
        (2u8, SIGNATURE_LOW_S, "313233343031", false),
    ];
    for (key, signature, message, expected) in cases {
        let inputs = [
            Value::Plaintext(Plaintext::from(Literal::U8(U8::new(key)))),
            byte_array(signature),
            byte_array(PUBLIC_KEY),
            byte_array(message),
        ];
        let execution = vm
            .execute(&caller_private_key, ("ecdsa_p521.aleo", "verify"), inputs.into_iter(), None, 0, None, rng)
            .unwrap();
        let block = sample_next_block(&vm, &caller_private_key, &[execution], rng).unwrap();
        assert_eq!(block.transactions().num_accepted(), 1);
        assert_eq!(block.transactions().num_rejected(), 0);
        assert_eq!(block.aborted_transaction_ids().len(), 0);
        vm.add_next_block(&block).unwrap();

        let stored = vm
            .finalize_store()
            .get_value_confirmed(
                ProgramID::from_str("ecdsa_p521.aleo").unwrap(),
                Identifier::from_str("results").unwrap(),
                &Plaintext::from(Literal::U8(U8::new(key))),
            )
            .unwrap();
        assert_eq!(stored, Some(Value::Plaintext(Plaintext::from(Literal::Boolean(Boolean::new(expected))))));
    }
}
