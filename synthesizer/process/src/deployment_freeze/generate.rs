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

//! Generates `aleo_deployment_freeze.aleo`, the program behind the deployment freeze.
//!
//! Validators vote by signing a `freeze_vote` payload offline, for example with
//! `snarkos account sign --message '<literal>'`. Anyone submits signatures from validators holding a
//! quorum of stake in one `submit_votes` transaction and pays its fee. The function checks every
//! signature in the circuit; finalize checks the committee list, tallies the signed stake and
//! applies the action.
//!
//! Aleo instructions have no loops, so the signature checks and the committee tally are unrolled over
//! all `COMMITTEE_LIST_LENGTH` slots. Every slot is processed. A slot at index `i` is "active" when
//! `i < count`; an inactive slot (padding) contributes nothing and is not checked, except that its mask
//! bit must be clear. Branching cannot skip the padding, because a register written in skipped code
//! cannot be read after the jump.
//!
//! The program is committed, and `test_program_source_is_generated` checks it against this generator.
//! After a change here, regenerate it with
//!
//! ```text
//! REGENERATE_DEPLOYMENT_FREEZE_PROGRAM=1 cargo test -p snarkvm-synthesizer-process --lib \
//!     test_program_source_is_generated
//! ```
//!
//! Any change to the output changes the circuit, so the committed verifying keys (`resources/`) must
//! be regenerated with it (see `test_verifying_keys_match_program`);
//! `test_verifying_keys_are_for_this_program` fails until they are.

use super::{
    ACTION_FREEZE,
    ACTION_THAW,
    COMMITTEE_LIST_LENGTH,
    DEPLOYMENT_FREEZE_PROGRAM_SOURCE,
    FREEZE_DELAY,
    MAX_FREEZE_BLOCKS,
};

/// The `credits.aleo/metadata` key that stores the number of committee members.
const COMMITTEE_SIZE_KEY: &str = "aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc";

/// The body of a function or finalize. Allocates registers in order, as Aleo instructions require.
struct Body {
    lines: Vec<String>,
    next: usize,
}

impl Body {
    fn new(first: usize) -> Self {
        Self { lines: Vec::new(), next: first }
    }

    fn reg(&mut self) -> String {
        let register = format!("r{}", self.next);
        self.next += 1;
        register
    }

    fn emit(&mut self, line: impl AsRef<str>) {
        self.lines.push(format!("    {}", line.as_ref()));
    }

    fn comment(&mut self, text: impl AsRef<str>) {
        self.lines.push(format!("    // {}", text.as_ref()));
    }

    fn blank(&mut self) {
        self.lines.push(String::new());
    }

    /// Emits bit `i` of the mask, as a u128 that is 0 or 1, and returns its register.
    fn mask_bit(&mut self, mask: &str, i: usize) -> String {
        let shifted = self.reg();
        self.emit(format!("shr {mask} {i}u32 into {shifted};"));
        let bit = self.reg();
        self.emit(format!("and {shifted} 1u128 into {bit};"));
        bit
    }
}

/// Checks the domain tag, and the signature in every slot whose mask bit is set.
fn function_body(f: &mut Body, members: &str, mask: &str, signatures: &str, vote: &str) {
    f.comment("The payload is a deployment freeze vote.");
    f.emit(format!("assert.eq {vote}.aleo_deployment_freeze true;"));
    f.comment("For each slot i: if bit i of the mask is set, signatures[i] is members[i]'s signature over");
    f.comment("the vote. Unset slots carry any valid signature, which is checked and ignored.");
    for i in 0..COMMITTEE_LIST_LENGTH {
        let bit = f.mask_bit(mask, i);
        let unset = f.reg();
        f.emit(format!("is.eq {bit} 0u128 into {unset};"));
        let verified = f.reg();
        f.emit(format!("sign.verify {signatures}[{i}u32] {members}[{i}u32] {vote} into {verified};"));
        let ok = f.reg();
        f.emit(format!("or {unset} {verified} into {ok};"));
        f.emit(format!("assert.eq {ok} true;"));
    }
}

/// Checks the vote and the committee list, tallies the signed stake, and applies the action.
fn finalize_body(f: &mut Body, members: &str, count: &str, mask: &str, vote: &str) {
    let n = COMMITTEE_LIST_LENGTH;

    f.comment("1. Check the vote: this network, not expired, the current nonce, and a valid action.");
    let same_network = f.reg();
    f.emit(format!("is.eq {vote}.network network.id into {same_network};"));
    f.emit(format!("assert.eq {same_network} true;"));
    let live = f.reg();
    f.emit(format!("lt block.height {vote}.expires into {live};"));
    f.emit(format!("assert.eq {live} true;"));
    let nonce = f.reg();
    f.emit(format!("get.or_use nonce[0u8] 0u64 into {nonce};"));
    f.emit(format!("assert.eq {vote}.nonce {nonce};"));
    f.comment("A freeze has FREEZE_DELAY < duration <= MAX_FREEZE_BLOCKS; a thaw has duration 0.");
    let is_freeze = f.reg();
    f.emit(format!("is.eq {vote}.action {ACTION_FREEZE}u8 into {is_freeze};"));
    let long_enough = f.reg();
    f.emit(format!("gt {vote}.duration {FREEZE_DELAY}u32 into {long_enough};"));
    let short_enough = f.reg();
    f.emit(format!("lte {vote}.duration {MAX_FREEZE_BLOCKS}u32 into {short_enough};"));
    let duration_ok = f.reg();
    f.emit(format!("and {long_enough} {short_enough} into {duration_ok};"));
    let freeze_ok = f.reg();
    f.emit(format!("and {is_freeze} {duration_ok} into {freeze_ok};"));
    let is_thaw = f.reg();
    f.emit(format!("is.eq {vote}.action {ACTION_THAW}u8 into {is_thaw};"));
    let no_duration = f.reg();
    f.emit(format!("is.eq {vote}.duration 0u32 into {no_duration};"));
    let thaw_ok = f.reg();
    f.emit(format!("and {is_thaw} {no_duration} into {thaw_ok};"));
    let action_ok = f.reg();
    f.emit(format!("or {freeze_ok} {thaw_ok} into {action_ok};"));
    f.emit(format!("assert.eq {action_ok} true;"));
    f.blank();

    f.comment("2. Check that the list is the whole committee.");
    f.comment("2.1. The count equals the committee size, and fits in the list.");
    let committee_size = f.reg();
    f.emit(format!("get credits.aleo/metadata[{COMMITTEE_SIZE_KEY}] into {committee_size};"));
    f.emit(format!("assert.eq {committee_size} {count};"));
    let fits = f.reg();
    f.emit(format!("lte {count} {n}u32 into {fits};"));
    f.emit(format!("assert.eq {fits} true;"));
    f.blank();

    f.comment("2.2, 2.3 and 3. For each active slot: the member is in the committee, the list is");
    f.comment("strictly increasing by field cast, and its stake counts toward the total, and toward");
    f.comment("the signed stake if its mask bit is set. An inactive slot (i >= count) must have its");
    f.comment("mask bit clear, and is otherwise ignored.");
    let mut total = "0u64".to_string();
    let mut signed = "0u64".to_string();
    let mut previous_field: Option<String> = None;
    for i in 0..n {
        f.comment(format!("Slot {i}."));
        let member = format!("{members}[{i}u32]");
        let active = f.reg();
        f.emit(format!("lt {i}u32 {count} into {active};"));
        let inactive = f.reg();
        f.emit(format!("not {active} into {inactive};"));
        // The mask bit.
        let bit = f.mask_bit(mask, i);
        let is_set = f.reg();
        f.emit(format!("is.eq {bit} 1u128 into {is_set};"));
        let stray = f.reg();
        f.emit(format!("and {is_set} {inactive} into {stray};"));
        f.emit(format!("assert.eq {stray} false;"));
        // The member is in the committee.
        let in_committee = f.reg();
        f.emit(format!("contains credits.aleo/committee[{member}] into {in_committee};"));
        let member_ok = f.reg();
        f.emit(format!("or {in_committee} {inactive} into {member_ok};"));
        f.emit(format!("assert.eq {member_ok} true;"));
        // The list is strictly increasing.
        let as_field = f.reg();
        f.emit(format!("cast {member} into {as_field} as field;"));
        if let Some(previous_field) = &previous_field {
            let increasing = f.reg();
            f.emit(format!("lt {previous_field} {as_field} into {increasing};"));
            let order_ok = f.reg();
            f.emit(format!("or {increasing} {inactive} into {order_ok};"));
            f.emit(format!("assert.eq {order_ok} true;"));
        }
        previous_field = Some(as_field);
        // The member's stake, including its self-bond.
        let stake = f.reg();
        f.emit(format!("get.or_use credits.aleo/delegated[{member}] 0u64 into {stake};"));
        let counted = f.reg();
        f.emit(format!("ternary {active} {stake} 0u64 into {counted};"));
        let new_total = f.reg();
        f.emit(format!("add {total} {counted} into {new_total};"));
        total = new_total;
        // The member's stake counts as signed if its bit is set (only active slots can have one).
        let backing = f.reg();
        f.emit(format!("ternary {is_set} {stake} 0u64 into {backing};"));
        let new_signed = f.reg();
        f.emit(format!("add {signed} {backing} into {new_signed};"));
        signed = new_signed;
    }
    f.blank();

    f.comment("4. The signed stake must reach total * 2 / 3 + 1 (Committee::quorum_threshold).");
    let doubled = f.reg();
    f.emit(format!("mul {total} 2u64 into {doubled};"));
    let third = f.reg();
    f.emit(format!("div {doubled} 3u64 into {third};"));
    let threshold = f.reg();
    f.emit(format!("add {third} 1u64 into {threshold};"));
    let passed = f.reg();
    f.emit(format!("gte {signed} {threshold} into {passed};"));
    f.emit(format!("assert.eq {passed} true;"));
    f.blank();

    f.comment("5. Apply the action. A freeze that has not ended (in force, or passed and waiting for");
    f.comment("FREEZE_DELAY) keeps its start, so a renewal is continuous. A thaw sets {0, 0}.");
    let empty = f.reg();
    f.emit(format!("cast 0u32 0u32 into {empty} as freeze_window;"));
    let current = f.reg();
    f.emit(format!("get.or_use freeze[0u8] {empty} into {current};"));
    let not_ended = f.reg();
    f.emit(format!("lt block.height {current}.end into {not_ended};"));
    let end_freeze = f.reg();
    f.emit(format!("add block.height {vote}.duration into {end_freeze};"));
    let delayed = f.reg();
    f.emit(format!("add block.height {FREEZE_DELAY}u32 into {delayed};"));
    let start_freeze = f.reg();
    f.emit(format!("ternary {not_ended} {current}.start {delayed} into {start_freeze};"));
    let start = f.reg();
    f.emit(format!("ternary {is_freeze} {start_freeze} 0u32 into {start};"));
    let end = f.reg();
    f.emit(format!("ternary {is_freeze} {end_freeze} 0u32 into {end};"));
    let window = f.reg();
    f.emit(format!("cast {start} {end} into {window} as freeze_window;"));
    f.emit(format!("set {window} into freeze[0u8];"));
    let next_nonce = f.reg();
    f.emit(format!("add {nonce} 1u64 into {next_nonce};"));
    f.emit(format!("set {next_nonce} into nonce[0u8];"));
}

/// Returns the source of `aleo_deployment_freeze.aleo`.
fn generate() -> String {
    let n = COMMITTEE_LIST_LENGTH;
    let header = format!(
        "\
// Generated by generate.rs. Do not edit by hand: regenerate, and regenerate the verifying key.
//
// The program behind the deployment freeze ARC. Consensus reads only `freeze[0u8]`:
// from the deployment freeze ConsensusVersion, deployments are frozen in every block
// with `start <= height < end`.
//
// Built into the protocol like credits.aleo: nodes load it from source, and it is never deployed.
//
// FREEZE_DELAY = {FREEZE_DELAY}, MAX_FREEZE_BLOCKS = {MAX_FREEZE_BLOCKS}, committee list length = {n}.

import credits.aleo;

program aleo_deployment_freeze.aleo;

struct freeze_window:
    start as u32;
    end as u32;

// The payload a validator signs, for example with
// `snarkos account sign --message '{{ aleo_deployment_freeze: true, network: 0u16, action: 1u8,
// duration: 28800u32, nonce: 0u64, expires: 23500000u32 }}'`. The member names are signed, so
// `aleo_deployment_freeze` (always true) ties the signature to this payload.
// `action` is {ACTION_FREEZE} (freeze for `duration` blocks) or {ACTION_THAW} (thaw, `duration` 0). `nonce` is
// `nonce[0u8]`. The vote counts while `block.height < expires`.
struct freeze_vote:
    aleo_deployment_freeze as boolean;
    network as u16;
    action as u8;
    duration as u32;
    nonce as u64;
    expires as u32;

// Deployments are frozen in every block with `start <= height < end`. Absent, or `end = 0`, means not frozen.
mapping freeze:
    key as u8.public;
    value as freeze_window.public;

// Increases by one each time a vote passes. Absent means 0.
mapping nonce:
    key as u8.public;
    value as u64.public;

// Applies `vote` with signatures from validators holding a quorum of stake. Anyone can submit.
// `members` is the whole committee, sorted by field cast, padded to {n} with the zero address;
// `count` is the committee size; bit i of `signed_mask` marks `signatures[i]` as `members[i]`'s
// signature over `vote`.
function submit_votes:
    input r0 as [address; {n}u32].public;
    input r1 as u32.public;
    input r2 as u128.public;
    input r3 as [signature; {n}u32].public;
    input r4 as freeze_vote.public;"
    );
    let mut out: Vec<String> = header.lines().map(str::to_string).collect();

    let mut f = Body::new(5);
    function_body(&mut f, "r0", "r2", "r3", "r4");
    let future = f.reg();
    out.append(&mut f.lines);
    out.push(format!("    async submit_votes r0 r1 r2 r4 into {future};"));
    out.push(format!("    output {future} as aleo_deployment_freeze.aleo/submit_votes.future;"));
    out.push(String::new());
    out.push("finalize submit_votes:".to_string());
    out.push(format!("    input r0 as [address; {n}u32].public;"));
    out.push("    input r1 as u32.public;".to_string());
    out.push("    input r2 as u128.public;".to_string());
    out.push("    input r3 as freeze_vote.public;".to_string());

    let mut f = Body::new(4);
    finalize_body(&mut f, "r0", "r1", "r2", "r3");
    out.append(&mut f.lines);
    out.join("\n") + "\n"
}

/// The committed program is the output of this generator. With `REGENERATE_DEPLOYMENT_FREEZE_PROGRAM`
/// set, writes the output instead.
#[test]
fn test_program_source_is_generated() {
    let generated = generate();
    if std::env::var_os("REGENERATE_DEPLOYMENT_FREEZE_PROGRAM").is_some() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/deployment_freeze/aleo_deployment_freeze.aleo");
        std::fs::write(path, generated).unwrap();
        return;
    }
    assert!(
        DEPLOYMENT_FREEZE_PROGRAM_SOURCE == generated,
        "aleo_deployment_freeze.aleo is not the output of generate.rs; regenerate it with \
         REGENERATE_DEPLOYMENT_FREEZE_PROGRAM=1 (see generate.rs)"
    );
}
