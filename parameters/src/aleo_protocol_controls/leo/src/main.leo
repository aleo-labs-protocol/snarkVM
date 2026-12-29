// Protocol controls voted by validators. It holds the deployment freeze (ARC-0048), and is named
// generally so that other freezes can be added to it in a later network upgrade. Consensus reads
// only `freeze[0u8]`: from the deployment freeze ConsensusVersion, deployments are frozen in every
// block with `start <= height < end`.
//
// Built into the protocol like credits.aleo: nodes load the compiled program, and it is never
// deployed. `build.sh` compiles this source into `../aleo_protocol_controls.aleo`. The constants
// below must match `synthesizer/process/src/aleo_protocol_controls.rs`, which the process tests check.
//
// Validators vote by signing a `freeze_vote` payload offline, for example with
// `snarkos account sign --message '<literal>'`. Anyone submits signatures from validators holding a
// quorum of stake in one `submit_votes` transaction and pays its fee. The function checks every
// signed slot's signature in the circuit; finalize checks the committee list, tallies the signed
// stake and applies the action.
//
// Both loops run over every slot of the list, and Leo unrolls them. A slot `i` is "active" when
// `i < count`; an inactive slot (padding) contributes nothing and is not checked, except that its
// mask bit must be clear.

import credits.aleo;

// The number of blocks between a freeze passing and it taking effect (`FREEZE_DELAY`).
const FREEZE_DELAY: u32 = 60u32;
// The maximum length of a freeze, in blocks (`MAX_FREEZE_BLOCKS`).
const MAX_FREEZE_BLOCKS: u32 = 201600u32;
// The length of the committee list (`COMMITTEE_LIST_LENGTH`).
const COMMITTEE_LIST_LENGTH: u32 = 64u32;
// The `action` of a freeze (`ACTION_FREEZE`) and of a thaw (`ACTION_THAW`).
const ACTION_FREEZE: u8 = 1u8;
const ACTION_THAW: u8 = 2u8;

struct freeze_window {
    start: u32,
    end: u32,
}

// The payload a validator signs, for example
// `{ aleo_protocol_controls: true, network_id: 0u16, action: 1u8, duration: 28800u32, nonce: 0u64, expires: 23500000u32 }`.
// The member names are signed, so `aleo_protocol_controls` (always true) ties the signature to this
// payload. `action` is ACTION_FREEZE (freeze until `duration` blocks after the vote passes) or
// ACTION_THAW (thaw, `duration` 0). `nonce` is `nonce[0u8]`. The vote counts while
// `block.height < expires`.
struct freeze_vote {
    aleo_protocol_controls: bool,
    network_id: u16,
    action: u8,
    duration: u32,
    nonce: u64,
    expires: u32,
}

program protocol_controls.aleo {
    // Deployments are frozen in every block with `start <= height < end`. Absent, or `end = 0`,
    // means not frozen.
    mapping freeze: u8 => freeze_window;
    // Increases by one each time a vote passes. Absent means 0.
    mapping nonce: u8 => u64;

    // Applies `vote` with signatures from validators holding a quorum of stake. Anyone can submit.
    // `members` is the whole committee, sorted by field cast, padded with the zero address; `count`
    // is the committee size; bit i of `signed_mask` marks `signatures[i]` as `members[i]`'s
    // signature over `vote`.
    fn submit_votes(
        public members: [address; COMMITTEE_LIST_LENGTH],
        public count: u32,
        public signed_mask: u64,
        public signatures: [signature; COMMITTEE_LIST_LENGTH],
        public vote: freeze_vote,
    ) -> Final {
        // The payload is a deployment freeze vote.
        assert(vote.aleo_protocol_controls);
        // If bit i of the mask is set, signatures[i] is members[i]'s signature over the vote. Unset
        // slots carry any valid signature, which is checked and ignored.
        for i: u32 in 0u32..COMMITTEE_LIST_LENGTH {
            let unset: bool = ((signed_mask >> i) & 1u64) == 0u64;
            assert(unset || signature::verify(signatures[i], members[i], vote));
        }
        return final { finalize_submit_votes(members, count, signed_mask, vote); };
    }

    @noupgrade
    constructor() {}
}

final fn finalize_submit_votes(
    members: [address; COMMITTEE_LIST_LENGTH],
    count: u32,
    signed_mask: u64,
    vote: freeze_vote,
) {
    // 1. The vote is for this network, not expired, on the current nonce, with a valid action:
    // a freeze has FREEZE_DELAY < duration <= MAX_FREEZE_BLOCKS, and a thaw has duration 0.
    assert_eq(vote.network_id, std::ctx::network_id());
    assert(std::ctx::block_height() < vote.expires);
    let current_nonce: u64 = nonce.get_or_use(0u8, 0u64);
    assert_eq(vote.nonce, current_nonce);
    let is_freeze: bool = vote.action == ACTION_FREEZE;
    let freeze_ok: bool = is_freeze && vote.duration > FREEZE_DELAY && vote.duration <= MAX_FREEZE_BLOCKS;
    let thaw_ok: bool = vote.action == ACTION_THAW && vote.duration == 0u32;
    assert(freeze_ok || thaw_ok);

    // 2. The list is the whole committee: the count is the committee size (the `credits.aleo/metadata`
    // key for it is the zero address), and fits in the list.
    let committee_size: u32 = credits.aleo::metadata.get(aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc);
    assert_eq(committee_size, count);
    assert(count <= COMMITTEE_LIST_LENGTH);

    // 3. For each active slot: the member is in the committee, the list is strictly increasing by
    // field cast, and the member's stake (including its self-bond) counts toward the total, and
    // toward the signed stake if its mask bit is set.
    let total: u64 = 0u64;
    let signed: u64 = 0u64;
    let previous: field = 0field;
    for i: u32 in 0u32..COMMITTEE_LIST_LENGTH {
        let member: address = members[i];
        let active: bool = i < count;
        // Computed once, so the compiled program does not negate `active` at each use.
        let inactive: bool = !active;
        let is_set: bool = ((signed_mask >> i) & 1u64) == 1u64;
        assert_eq(is_set && inactive, false);
        let in_committee: bool = credits.aleo::committee.contains(member);
        assert(in_committee || inactive);
        let as_field: field = member as field;
        if i > 0u32 {
            assert(previous < as_field || inactive);
        }
        previous = as_field;
        let stake: u64 = credits.aleo::delegated.get_or_use(member, 0u64);
        total = total + (active ? stake : 0u64);
        signed = signed + (is_set ? stake : 0u64);
    }

    // 4. The signed stake reaches total * 2 / 3 + 1 (`Committee::quorum_threshold`).
    assert(signed >= total * 2u64 / 3u64 + 1u64);

    // 5. Apply the action. A freeze that has not ended (in force, or passed and waiting for
    // FREEZE_DELAY) keeps its start, so a renewal is continuous. A thaw sets {0, 0}.
    let height: u32 = std::ctx::block_height();
    let current: freeze_window = freeze.get_or_use(0u8, freeze_window { start: 0u32, end: 0u32 });
    let start_freeze: u32 = height < current.end ? current.start : height + FREEZE_DELAY;
    let start: u32 = is_freeze ? start_freeze : 0u32;
    let end: u32 = is_freeze ? height + vote.duration : 0u32;
    freeze.set(0u8, freeze_window { start, end });
    nonce.set(0u8, current_nonce + 1u64);
}
