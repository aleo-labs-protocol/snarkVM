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

/// Deploys `program` and checks that the deployment verifies.
fn deploy_and_verify(program: &str) {
    let rng = &mut TestRng::default();
    let program = Program::<CurrentNetwork>::from_str(program).unwrap();
    let process = Process::<CurrentNetwork>::load().unwrap();
    let deployment = process.deploy::<CurrentAleo, _>(&program, rng).unwrap();
    process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V19, &deployment, rng).unwrap();
}

// The target of the `call.dynamic` is a closure or a function, depending on the last bit of `self.signer`. Key
// synthesis and the deployment check do not resolve a target that depends on a witness, so the program deploys
// and its deployment verifies.
#[test]
#[ignore = "slow"]
fn test_conditional_dynamic_call_target_deployment_via_signer() {
    deploy_and_verify(
        r"
        program program_signer.aleo;

        closure some_closure:
            input r0 as field;
            add r0 r0 into r1;
            output r1 as field;

        function some_function:
            input r0 as field.public;
            serialize.bits.raw self.signer (address) into r1 ([boolean; 253u32]);
            cast 'some_closure' into r2 as field;
            cast 'some_function' into r3 as field;
            ternary r1[0u32] r2 r3 into r4;
            call.dynamic 'program_signer' 'aleo' r4 with r0 (as field.public) into r5 (as field.public);
            output r5 as field.public;

        constructor:
            assert.eq true true;
        ",
    );
}

// The target of the `call.dynamic` is a closure or a function, depending on the last bit of an entry that
// `get.record.dynamic` reads. Key synthesis and the deployment check use a placeholder for that entry and do not
// resolve a target that depends on it, so the program deploys and its deployment verifies.
#[test]
#[ignore = "slow"]
fn test_conditional_dynamic_call_target_deployment_via_get_record_dynamic() {
    deploy_and_verify(
        r"
        program program_grd.aleo;

        closure some_closure:
            input r0 as u8;
            add r0 r0 into r1;
            output r1 as u8;

        function sink:
            input r0 as u8.public;
            output r0 as u8.public;

        function main:
            input r0 as dynamic.record;
            get.record.dynamic r0.secret into r1 as u8;
            and r1 1u8 into r2;
            is.eq r2 0u8 into r3;
            cast 'some_closure' into r4 as field;
            cast 'sink' into r5 as field;
            ternary r3 r4 r5 into r6;
            call.dynamic 'program_grd' 'aleo' r6 with r1 (as u8.public) into r7 (as u8.public);
            output r7 as u8.public;

        constructor:
            assert.eq true true;
        ",
    );
}
