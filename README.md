# Short identities in snarkVM

This development branch prototypes the first release of short identities in [snarkVM issue 4055](https://github.com/aleo-labs-protocol/snarkVM/issues/4055). It shares the existing `credits.aleo` mappings across legacy addresses and new identities. Start a fresh development ledger with matching snarkOS sources. Prototype ledgers from earlier address formats are incompatible.

## Activation and validator migration

The first V25 block accepts proof-less transfers, staking and protocol votes from legacy accounts. A signature can authorize a separate `fee_public` once the committed tip is V25. The first V26 block accepts short identities and typed validator signatures. Address pricing changes in that block. The default development schedule activates V25 at height 28 and V26 at height 29. Proved fees remain valid. Development networks can override that schedule with `CONSENSUS_VERSION_HEIGHTS`. Mainnet and testnet have no V26 date.

A public transfer or staking transaction is a signed call to `credits.aleo` (variant 4). The body names the program, edition 0, function and up to 16 ordered plaintext inputs. The VM checks the allowlist, restrictions and input types, then evaluates the function with the payer as both signer and caller. A failed body pays nothing. The VM debits the public fee and runs the resulting future through the program’s finalize interpreter. A failed finalize keeps only the fee. Accepted and rejected receipts use tags 6 and 7. The only built-in (variant 3) is `protocol_vote`, with receipt tags 4 and 5.

Legacy payers sign under `aleo/signed_execution/v1` for calls and `aleo/builtin/v1` for votes. Transaction leaves commit to the respective variant and the hash of `aleo/signed_execution/intent/v1` or `aleo/builtin/intent/v1` followed by the body. The VM uses the personalization `Aleo_Sig_PubCall` for new-identity calls, over the 65-byte signer followed by the body. Votes retain `Aleo_Sig_BuiltIn`. Call inputs use standard plaintext encoding, including literal 18 for a short identity. Only the signer, authorization and vote entries use address kind bytes here.

A wallet should quote `transfer_public` with the actual payer scheme and recipient. From V26, finalize prices both kinds of address at 65 bytes. Each transfer costs 1,596 microcredits for finalize and 1,000 for authorization, plus storage. For a signed transaction of `n` bytes, storage costs `max(n, floor(n² / 5000))` microcredits.

| Payer | Recipient | Bytes | Storage | Minimum fee (microcredits) |
| --- | --- | ---: | ---: | ---: |
| Legacy | Legacy | 425 | 425 | 3,021 |
| Legacy | Short | 458 | 458 | 3,054 |
| P-521 | Legacy | 627 | 627 | 3,223 |
| P-521 | Short | 660 | 660 | 3,256 |
| ML-DSA-65 | Legacy | 5,689 | 6,472 | 9,068 |
| ML-DSA-65 | Short | 5,722 | 6,548 | 9,144 |

The 2,730 and approximately 8,850 microcredit examples in [ARC-54](https://github.com/aleo-labs-protocol/ARCs/tree/master/arc-0054#signed-transactions) use the lower finalize cost. The [wire tests](ledger/block/tests/builtin_transfer.rs) preserve the original ARC-53 fixture and check the V26 minimum separately.

The other permitted functions are `bond_validator`, `bond_public`, `unbond_public`, `claim_unbond_public` and `set_validator_state`. Delegators can choose a validator and a withdrawal address of either kind. The program permits delegating before the validator registers. An existing position can be topped up with the same validator and withdrawal destination. The withdrawal authority can unbond, a validator's withdrawal authority can force an exit, and anyone can submit a matured claim. Proceeds always go to the registered withdrawal destination.

The V26 finalize charges in microcredits are 5,943 for `bond_validator`, 5,211 for `bond_public`, 11,245 for `unbond_public`, 1,920 for `claim_unbond_public` and 859 for `set_validator_state`. A 456-byte legacy delegation costs 6,667 microcredits including storage and authorization. A vote costs 24,820 compute units plus 67,490 per legacy signature, 115,000 per ML-DSA-65 signature and 540,000 per P-521 signature. Divide the sum by 25 and round down to get the finalize cost in microcredits.

A new validator key creates a separate staking position. The operator unbonds, waits for maturity, claims, funds the new identity and calls `bond_validator` with the chosen commission. Stagger exits so the current and recent committees can still reach quorum.

When the old validator leaves the committee, its delegators stop earning rewards. Their balances stay bonded to the old address. The exit does not start their unbonding period. Each delegator must unbond, wait until the height in `unbonding`, claim to the registered withdrawal address and delegate again. A new `bond_public` cannot redirect an existing position. The delegator can keep the same wallet.

## Identity and signing

A short identity is version 1 followed by a 64-byte BLAKE2b digest. Its text form is a 115-character `aleo1` Bech32m string. An old address remains 63 characters. Both have type `address`. In a built-in or a versioned address container, kind 0 precedes the 32 legacy bytes and kind 1 precedes the 65 identity bytes. The draft leaves the precise batch and committee layouts open. This branch uses version 2 for typed headers, certificates and committees. Legacy-only containers keep their old encoding. Literal variant 18 carries a short identity. A mapping key uses address type ID 0 with a 520-bit body.

The wallet derives the identity using BLAKE2b-512 with the indicated personalization at each step. The signing scheme is 1 for ML-DSA-65 and 2 for compressed P-521. A public-only identity uses KEM scheme 0, a 64-byte tag (zero by default) and no encryption key. A receiving identity uses scheme 1 and commits to the full ML-KEM-768 encapsulation key. Back up the tag or receiving information along with the signing key. A different tag or key changes the address.

```text
nk_pub     = Aleo_Id_NkCommit(nk)                  for scheme 1
spend_hash = Aleo_Id_SpendKey(sig_scheme || signing_public_key)
recv_hash  = Aleo_Id_RecvKeys(0x00 || tag)        for scheme 0
           | Aleo_Id_RecvKeys(0x01 || nk_pub || ek) for scheme 1
short      = 0x01 || Aleo_Id_Identity(spend_hash || recv_hash)
```

Wallets supply the receive hash. For scheme 1, the wallet manages the independent secret `nk` and validates the encapsulation key. The reference function `ReceiveHash::from_receiving_keys` accepts only public bytes. The account crate has no wallet seed derivation or long-form parser.

An external signer can request the digest with `ShortIdentity::signing_digest`. Use `IdentitySignature::from_parts` to assemble the response, then verify it against the expected identity, context and message. The lowercase `signid1` text form is provisional.

A signer hashes the short identity followed by the message with a separate personalization for each use. ML-DSA-65 signs the digest with an empty context. P-521 uses SHA-512. The local signer produces low-S signatures. Both valid S forms verify under the same ARC-51 checks. Changing the payer signature alone preserves the transaction ID. A validator endorsement is part of the vote body, so changing it changes the ID.

A standalone identity signature carries the scheme, the signing public key, the receive hash and the signature bytes. The signature occupies 5,326 bytes for ML-DSA-65 and 264 bytes for P-521. P-521 is a classical option. Validators use the same format for proposals, endorsements, votes and handshakes. A verifier derives the identity from the key and receive hash before checking the signature. Votes use the committed committee and batches use the committee for their round.

Use a different validator key on each network. A proposal signs the 32-byte little-endian batch ID under `Aleo_Sig_Propose`. An endorsement signs the same bytes under `Aleo_Sig_Endorse`. A version 2 header includes the genesis hash in its batch ID preimage. A legacy header retains its original ID even in a mixed certificate. A validator signs the handshake transcript under `Aleo_Sig_BftPeer` and the two peer nonces under `Aleo_Sig_P2pPeer`.

### Vote and validator encodings

These are the prototype's choices for the open layout questions in the draft. All integer fields use little-endian byte order. Legacy-only objects retain version 1.

| Object | Version 2 fields in wire order |
|---|---|
| Committee | Version byte 2, committee ID, starting round (u64), member count (u16), ordered members, total stake (u64). Each member has a tagged address, stake (u64), open flag (one byte) and commission (u8). |
| Batch header | Version byte 2, genesis hash, batch ID, kind 1 and short identity, round (u64), timestamp (i64), committee ID, transmission count (u32) and IDs, previous certificate count (u16) and IDs, full identity signature. |
| Batch certificate | Version byte 2, genesis hash, complete header, endorsement count (u16), endorsements. A legacy author retains a version 1 header even in a mixed certificate. A legacy endorsement uses byte 0 and 128 signature bytes. A new endorsement starts with the signature's scheme byte. |

A subdag with one typed certificate uses version 2. With two or more it uses version 3. In version 3 the first signature for each distinct combination of scheme, public key and receive hash carries all three. Later occurrences carry byte 3, a zero-based u16 index in first-use order, and the bare signature (3,309 bytes for ML-DSA-65 or 132 for P-521). The table resets for each subdag. A reference saves bytes and confers no authority. Validators still check membership, quorum, genesis and signatures. Start a fresh devnet if your ledger contains version 2 subdags with multiple typed certificates.

For a proof switch, all voters approve the same five values. Legacy validators sign the five field elements of the ARC-53 literal with members in this order — `aleo_proof_switch: true`, `network_id: u16`, `system: 'varuna'`, `action: u8`, `nonce: u64`, `expires: u32`. New identities sign the 17 bytes starting at the function tag in the transaction. The count and entries follow the signed message.

```text
vote            = network_id (u16) || 0x01 || action (u8) || nonce (u64) || expires (u32)                 # Varuna
                | network_id (u16) || 0x00 || action (u8) || duration (u32) || nonce (u64) || expires (u32) # freeze or thaw
message         = 0x0c || vote
voter_digest    = BLAKE2b-512["Aleo_Sig_VoteMsg"](voter_short || message)
arguments       = vote || count (u8) || entries
legacy_entry    = 0x00 || address (32 bytes) || Schnorr signature (128 bytes)
identity_entry  = 0x01 || short (65 bytes) || identity signature
payer_digest    = BLAKE2b-512["Aleo_Sig_BuiltIn"](payer_short || body)
authorization   = tagged payer address || payer signature
```

The short form in a digest is exactly 65 bytes, including the version byte. The payer digest above applies to a new identity. A legacy payer signs the domain, length and packed body fields with `sign_intent`. The transaction ID commits to the body, including all voter signatures. It excludes the payer authorization. Changing the payer signature alone preserves the ID. Changing an embedded vote signature changes the body and requires the payer to sign again.

Keep legacy validator keys separate from general message signing. The legacy vote has no separate signing domain. Its five fields can also encode a 136-byte message.

The Varuna system byte is 1. Actions 1 and 2 disable and enable proofs. The deployment freeze instead uses control byte 0 and actions 1 and 2 for freeze and thaw. Both freeze and thaw include a little-endian u32 duration between action and nonce. Thaw uses zero. Both messages occupy 21 bytes including the tag. Legacy validators sign the unchanged ARC-48 literal. The controls have separate nonces. Once the tip reaches V25, the VM refuses executions of `submit_votes`. The expiry is exclusive. The [wire tests](ledger/block/tests/builtin_transfer.rs) check these little-endian messages for network 1 and expiry 420.

| Control | Nonce | Duration | Message bytes before hashing |
| --- | ---: | ---: | --- |
| Disable Varuna | 0 | Omitted | `0c010001010000000000000000a4010000` |
| Freeze | 7 | 61 | `0c010000013d0000000700000000000000a4010000` |
| Thaw | 7 | 0 | `0c01000002000000000700000000000000a4010000` |

A vote can carry up to 64 entries. With 64 legacy entries and a legacy payer it occupies 10,669 bytes. Forty ML-DSA-65 entries alone occupy 215,680 bytes.

## Programs and private value

Finalize code can store, compare, hash and commit to short identities, including in compound values. Old-pool proof inputs and outputs, callers, signers and record owners remain legacy. Conversions that require a curve point and legacy fixed-width serialization reject short identities. Existing program identifiers are unchanged.

V26 checks new declarations against the largest public encoding, including 520 bits per address and type and length metadata. A struct member must fit in 65,535 bits. For an address array the size is `34 + n × (16 + 26 + 520)` bits. A new member can hold 116 addresses. An upgrade can retain a larger pre-V26 declaration because the VM checks that its layout is unchanged. New declarations that reuse it must pass the V26 check. Existing raw size, nesting and runtime limits still apply.

### Reproducing raw messages off chain

The following is the branch's encoding rule for byte-oriented raw hash instructions, raw and Ethereum ECDSA verification, and the message operand of the ARC-51 signature instructions. ARC-54 does not yet specify this rule. The deployment check for byte alignment uses the declared raw type.

1. Check the entire plaintext for a short identity, including nested structs and arrays. If there is none, use the original raw bit stream with 253 bits per legacy address.
2. If any short identity is present, use a 520-bit slot for every address in that plaintext. A short identity contributes its 65 bytes, including version 1. A legacy address contributes `0x00 || address_le[32] || zero[32]`. These slots have no additional kind byte.
3. Emit struct members in declaration order and array elements in index order. Omit names, lengths and type tags. Other literals retain their ordinary little-endian raw bits. Append bits least significant first, starting at bit zero of the first output byte. Each member starts at the next bit, even in the middle of a byte.
4. For an identity-bearing value, zero-fill only the high bits of the last byte of the complete message.

For example, eight legacy addresses occupy 253 bytes. Replacing any one with a short identity makes the message 520 bytes. The [mixed struct test](synthesizer/program/src/logic/instruction/operation/signature_verify.rs) gives a 131-byte vector for a boolean, two addresses and five more booleans. Its slots start at bits 1 and 521. The last five booleans start at bit 1041.

### Program restrictions and private value

Program restrictions use the committed tip for proof-less and proved calls. A proof-less call has no transition outputs, so an active restriction on a function output disables that call. Protocol votes remain available during a deployment freeze or proof switch and do not depend on program restrictions.

Only legacy accounts can deploy programs or authorize Varuna calls. A short identity cannot sign a program message, receive a payment from a proved call, own a legacy record or make a general proofless program call. The proved deployment freeze vote requires a legacy committee. The native `protocol_vote` path accepts mixed committees and uses control key 0 for deployment-only votes. A freeze starts 60 blocks after approval and ends after the chosen duration of 61 through 201,600 blocks from approval. Renewal preserves the start. A thaw clears the pending or active freeze.

Payments to new identities are public. A legacy owner can unshield credits to a legacy account and pay a short identity publicly. This reveals the amount. The release provides no new private pool, account alias, program ownership migration or USDCx migration.

## ARC-0051 proof of concept

The development VM runs `mldsa65.verify`, `mldsa65.verify.ctx` and `ecdsa.verify.p521.sha512` in finalize, constructors and views. V25 activates the opcodes and the 8,192-element array limit. The default development schedule activates V25 at height 28.

The opcode tests cover NIST ACVP and Wycheproof vectors, ML-DSA contexts and both forms of a P-521 signature. They also feed signatures from the native identity signers through the program opcodes with the original signing context or domain. The VM tests deploy programs across the V25 boundary, run their finalize scopes and check the stored results. [ARC-0051 proposal](https://github.com/aleo-labs-protocol/ARCs/pull/160)

```sh
cargo test --locked -p snarkvm-synthesizer-program --test lib -- \
  instruction::ecdsa_p521:: instruction::mldsa65::
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-synthesizer --features dev-network \
  --lib -- --include-ignored vm::tests::test_v25::
```

## Public transfers on a development ledger

Use the signed `transfer_public` call for each supported direction. Each signature covers the unsigned body including the chain, root, expiry, fee and salt. A rejected action pays its fee. An aborted transaction makes no writes, but still takes space in a batch. The first transmission of a built-in ID determines its position, even if it aborts. Output restrictions on a credits function block the entire corresponding signed call. The base fee includes 1,000 microcredits, storage and discounted compute. For a transaction of n bytes, storage costs n up to 5,000 bytes and floor(n² / 5,000) above that threshold. Address pricing uses 65 bytes after activation, including legacy values.

`protocol_vote` (12) submits a stake-weighted vote on the proof system. The committee comes from committed state. Votes in a block share that committee and read the nonce and switch state in transaction order. A successful disable starts with the next block.

[Public transfer fixture](ledger/block/tests/fixtures/signed_transfer_public_v1.json)

```sh
cargo test --locked -p snarkvm-ledger-block -p snarkvm-ledger --features snarkvm-ledger/dev-network --test builtin_transfer
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-ledger --features dev-network --lib test_builtin_public_transfers_on_local_ledger
```

A companion snarkOS build must use the same VM revision and typed mapping keys. Query public balances using `credits.aleo/account` and either the 63-character address or the 115-character short form. Wallets must retain the receive hash to sign as a receiving account. Use `SignedIntent::sign_identity` or the scheme-specific `_with_binding` helpers with that commitment. The default helpers use `ReceiveHash::ZERO_TAG`, the public-only binding with an all-zero tag.

<p align="center">
    <img alt="snarkVM" width="1412" src=".resources/snarkVM-banner.png">
</p>

<p align="center">
    <a href="https://github.com/aleo-labs-protocol/snarkVM/actions/workflows/ci.yml?query=branch%3Astaging"><img src="https://github.com/aleo-labs-protocol/snarkVM/actions/workflows/ci.yml/badge.svg?branch=staging"></a>
    <a href="https://codecov.io/gh/ProvableHQ/snarkVM"><img src="https://codecov.io/gh/ProvableHQ/snarkVM/branch/master/graph/badge.svg?token=cck8tS9HpO"/></a>
    <a href="https://discord.gg/aleo"><img src="https://img.shields.io/discord/700454073459015690?logo=discord"/></a>
    <a href="https://twitter.com/AleoHQ"><img src="https://img.shields.io/twitter/follow/AleoHQ?style=social"/></a>
    <a href="https://github.com/ProvableHQ/snarkVM"><img src="https://img.shields.io/badge/contributors-41-ee8449"/></a>
</p>

## Table of Contents

* [1. Overview](#1-overview)
* [2. Build Guide](#2-build-guide)
* [3. Contributors](#3-contributors)
* [4. License](#4-license)

## 1. Overview

| Package             | crates.io                                                                                                         | docs.rs                                                                                              |       `std`        |       `wasm`       | Description                                   |
|:-------------------:|:-----------------------------------------------------------------------------------------------------------------:|:----------------------------------------------------------------------------------------------------:|:------------------:|:------------------:|:----------------------------------------------|
| snarkvm             | [![crates.io](https://img.shields.io/crates/v/snarkvm)            ](https://crates.io/crates/snarkvm)             | [![docs.rs](https://img.shields.io/docsrs/snarkvm)            ](https://docs.rs/snarkvm)             | :white_check_mark: | :white_check_mark: | Meta-package that contains all other crates   |
| snarkvm-algorithms  | [![crates.io](https://img.shields.io/crates/v/snarkvm-algorithms) ](https://crates.io/crates/snarkvm-algorithms)  | [![docs.rs](https://img.shields.io/docsrs/snarkvm-algorithms) ](https://docs.rs/snarkvm-algorithms)  | :white_check_mark: | :white_check_mark: |                                               |
| snarkvm-circuit     | [![crates.io](https://img.shields.io/crates/v/snarkvm-circuit)    ](https://crates.io/crates/snarkvm-circuit)     | [![docs.rs](https://img.shields.io/docsrs/snarkvm-circuit)    ](https://docs.rs/snarkvm-circuit)     | :white_check_mark: | :white_check_mark: | Arithmetic circuits for snarkVM               |
| snarkvm-console     | [![crates.io](https://img.shields.io/crates/v/snarkvm-console)    ](https://crates.io/crates/snarkvm-console)     | [![docs.rs](https://img.shields.io/docsrs/snarkvm-console)    ](https://docs.rs/snarkvm-console)     | :white_check_mark: | :white_check_mark: |                                               |
| snarkvm-curves      | [![crates.io](https://img.shields.io/crates/v/snarkvm-curves)     ](https://crates.io/crates/snarkvm-curves)      | [![docs.rs](https://img.shields.io/docsrs/snarkvm-curves)     ](https://docs.rs/snarkvm-curves)      | :white_check_mark: | :white_check_mark: | Cryptographic curves for snarkVM              |
| snarkvm-fields      | [![crates.io](https://img.shields.io/crates/v/snarkvm-fields)     ](https://crates.io/crates/snarkvm-fields)      | [![docs.rs](https://img.shields.io/docsrs/snarkvm-fields)     ](https://docs.rs/snarkvm-fields)      | :white_check_mark: | :white_check_mark: | Arithmetic fields for snarkVM                 |
| snarkvm-ledger      | [![crates.io](https://img.shields.io/crates/v/snarkvm-ledger)     ](https://crates.io/crates/snarkvm-ledger)      | [![docs.rs](https://img.shields.io/docsrs/snarkvm-ledger)     ](https://docs.rs/snarkvm-ledger)      | :white_check_mark: | :white_check_mark: | Ledger implementation for the Aleo blockchain |
| snarkvm-parameters  | [![crates.io](https://img.shields.io/crates/v/snarkvm-parameters) ](https://crates.io/crates/snarkvm-parameters)  | [![docs.rs](https://img.shields.io/docsrs/snarkvm-parameters) ](https://docs.rs/snarkvm-parameters)  | :white_check_mark: | :white_check_mark: |                                               |
| snarkvm-synthesizer | [![crates.io](https://img.shields.io/crates/v/snarkvm-synthesizer)](https://crates.io/crates/snarkvm-synthesizer) | [![docs.rs](https://img.shields.io/docsrs/snarkvm-synthesizer)](https://docs.rs/snarkvm-synthesizer) | :white_check_mark: | :white_check_mark: | Program synthesizer for snarkVM               |
| snarkvm-utilities   | [![crates.io](https://img.shields.io/crates/v/snarkvm-utilities)  ](https://crates.io/crates/snarkvm-utilities)   | [![docs.rs](https://img.shields.io/docsrs/snarkvm-utilities)  ](https://docs.rs/snarkvm-utilities)   | :white_check_mark: | :white_check_mark: | Helper functions for snarkVM                   |
| snarkvm-wasm        | [![crates.io](https://img.shields.io/crates/v/snarkvm-wasm)       ](https://crates.io/crates/snarkvm-wasm)        | [![docs.rs](https://img.shields.io/docsrs/snarkvm-wasm)       ](https://docs.rs/snarkvm-wasm)        | :white_check_mark: | :white_check_mark: | WASM bindings for snarkVM                     |
  
For more information, visit [Welcome to Aleo](https://github.com/AleoNet/welcome) to get started.

## 2. Build Guide

### 2.1 Install Rust

We recommend installing Rust using [rustup](https://www.rustup.rs/). You can install `rustup` as follows:

- macOS or Linux:
  ```bash
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  ```

  For macOS users, you will need to subsequently install the following packages:
  ```bash
  brew install pkgconf
  brew install openssl
  ```

- Windows (64-bit):

  Download the [Windows 64-bit executable](https://win.rustup.rs/x86_64) or
  [Windows 32-bit executable](https://win.rustup.rs/i686) and follow the on-screen instructions.

### 2.2 Using snarkVM as a Library

snarkVM is primarily designed to be used as a library in Rust projects. Add it to your `Cargo.toml` with your favourite published version:

```toml
[dependencies]
snarkvm = "<major>.<minor>.<patch>"
```

### 2.3 Build from Source Code

You can also build snarkVM from source:

```bash
# Fetch the repository's development (staging) branch
git clone --branch staging --single-branch https://github.com/ProvableHQ/snarkVM.git 
cd snarkVM
# Build the library
cargo build --release
```

## 3. Contributors

Thank you for helping make snarkVM better!  
[🧐 What do the emojis mean?](https://allcontributors.org/docs/en/emoji-key)

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tbody>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/howardwu"><img src="https://avatars.githubusercontent.com/u/9260812?v=4?s=100" width="100px;" alt="Howard Wu"/><br /><sub><b>Howard Wu</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkVM/commits?author=howardwu" title="Code">💻</a> <a href="#maintenance-howardwu" title="Maintenance">🚧</a> <a href="#ideas-howardwu" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Ahowardwu" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/raychu86"><img src="https://avatars.githubusercontent.com/u/14917648?v=4?s=100" width="100px;" alt="Raymond Chu"/><br /><sub><b>Raymond Chu</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=raychu86" title="Code">💻</a> <a href="#maintenance-raychu86" title="Maintenance">🚧</a> <a href="#ideas-raychu86" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Araychu86" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/d0cd"><img src="https://avatars.githubusercontent.com/u/23022326?v=4?s=100" width="100px;" alt="d0cd"/><br /><sub><b>d0cd</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=d0cd" title="Code">💻</a> <a href="#maintenance-d0cd" title="Maintenance">🚧</a> <a href="#ideas-d0cd" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Ad0cd" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Pratyush"><img src="https://avatars.githubusercontent.com/u/3220730?v=4?s=100" width="100px;" alt="Pratyush Mishra"/><br /><sub><b>Pratyush Mishra</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=Pratyush" title="Code">💻</a> <a href="#maintenance-Pratyush" title="Maintenance">🚧</a> <a href="#ideas-Pratyush" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3APratyush" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://victorsintnicolaas.com/"><img src="https://avatars.githubusercontent.com/u/24724627?v=4?s=100" width="100px;" alt="vicsn"/><br /><sub><b>vicsn</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=vicsn" title="Code">💻</a> <a href="#maintenance-vicsn" title="Maintenance">🚧</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=vicsn" title="Documentation">📖</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Avicsn" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/ljedrz"><img src="https://avatars.githubusercontent.com/u/3750347?v=4?s=100" width="100px;" alt="ljedrz"/><br /><sub><b>ljedrz</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=ljedrz" title="Code">💻</a> <a href="#tool-ljedrz" title="Tools">🔧</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Aljedrz" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/iamalwaysuncomfortable"><img src="https://avatars.githubusercontent.com/u/26438809?v=4?s=100" width="100px;" alt="Mike Turner"/><br /><sub><b>Mike Turner</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=iamalwaysuncomfortable" title="Code">💻</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=iamalwaysuncomfortable" title="Documentation">📖</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Aiamalwaysuncomfortable" title="Reviewed Pull Requests">👀</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/collinc97"><img src="https://avatars.githubusercontent.com/u/16715212?v=4?s=100" width="100px;" alt="Collin Chin"/><br /><sub><b>Collin Chin</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=collinc97" title="Code">💻</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=collinc97" title="Documentation">📖</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Acollinc97" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://alessandrocoglio.info"><img src="https://avatars.githubusercontent.com/u/2409151?v=4?s=100" width="100px;" alt="Alessandro Coglio"/><br /><sub><b>Alessandro Coglio</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=acoglio" title="Code">💻</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=acoglio" title="Documentation">📖</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=acoglio" title="Tests">⚠️</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/niklaslong"><img src="https://avatars.githubusercontent.com/u/13221615?v=4?s=100" width="100px;" alt="Niklas Long"/><br /><sub><b>Niklas Long</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=niklaslong" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/jules"><img src="https://avatars.githubusercontent.com/u/30194392?v=4?s=100" width="100px;" alt="jules"/><br /><sub><b>jules</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=jules" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/amousa11"><img src="https://avatars.githubusercontent.com/u/12452142?v=4?s=100" width="100px;" alt="Ali Mousa"/><br /><sub><b>Ali Mousa</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=amousa11" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://www.chenweikeng.com/"><img src="https://avatars.githubusercontent.com/u/14937807?v=4?s=100" width="100px;" alt="Weikeng Chen"/><br /><sub><b>Weikeng Chen</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=weikengchen" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/evan-schott"><img src="https://avatars.githubusercontent.com/u/53463459?v=4?s=100" width="100px;" alt="Evan Schott"/><br /><sub><b>Evan Schott</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=evan-schott" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Protryon"><img src="https://avatars.githubusercontent.com/u/8600837?v=4?s=100" width="100px;" alt="Max Bruce"/><br /><sub><b>Max Bruce</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=Protryon" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/zhiqiangxu"><img src="https://avatars.githubusercontent.com/u/1265027?v=4?s=100" width="100px;" alt="zhiqiangxu"/><br /><sub><b>zhiqiangxu</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=zhiqiangxu" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/jrchatruc"><img src="https://avatars.githubusercontent.com/u/49622509?v=4?s=100" width="100px;" alt="Javier Rodríguez Chatruc"/><br /><sub><b>Javier Rodríguez Chatruc</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=jrchatruc" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/emmorais"><img src="https://avatars.githubusercontent.com/u/13047772?v=4?s=100" width="100px;" alt="Eduardo Morais"/><br /><sub><b>Eduardo Morais</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=emmorais" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/zvolin"><img src="https://avatars.githubusercontent.com/u/34972409?v=4?s=100" width="100px;" alt="Maciej Zwoliński"/><br /><sub><b>Maciej Zwoliński</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=zvolin" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/ilitteri"><img src="https://avatars.githubusercontent.com/u/67517699?v=4?s=100" width="100px;" alt="Ivan Litteri"/><br /><sub><b>Ivan Litteri</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=ilitteri" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/FranFiuba"><img src="https://avatars.githubusercontent.com/u/5733366?v=4?s=100" width="100px;" alt="Francisco Strambini"/><br /><sub><b>Francisco Strambini</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=FranFiuba" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/HarukaMa"><img src="https://avatars.githubusercontent.com/u/861659?v=4?s=100" width="100px;" alt="Haruka"/><br /><sub><b>Haruka</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/issues?q=author%3AHarukaMa" title="Bug reports">🐛</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=HarukaMa" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/StarLI-Trapdoor"><img src="https://avatars.githubusercontent.com/u/55707687?v=4?s=100" width="100px;" alt="StarLI-Trapdoor"/><br /><sub><b>StarLI-Trapdoor</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=StarLI-Trapdoor" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/vvp"><img src="https://avatars.githubusercontent.com/u/700877?v=4?s=100" width="100px;" alt="Vesa-Ville"/><br /><sub><b>Vesa-Ville</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=vvp" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/joske"><img src="https://avatars.githubusercontent.com/u/532423?v=4?s=100" width="100px;" alt="Jos Dehaes"/><br /><sub><b>Jos Dehaes</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=joske" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/apruden2008"><img src="https://avatars.githubusercontent.com/u/39969542?v=4?s=100" width="100px;" alt="apruden2008"/><br /><sub><b>apruden2008</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=apruden2008" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/evanmarshall"><img src="https://avatars.githubusercontent.com/u/1102811?v=4?s=100" width="100px;" alt="Evan Marshall"/><br /><sub><b>Evan Marshall</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/issues?q=author%3Aevanmarshall" title="Bug reports">🐛</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=evanmarshall" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/psivesely"><img src="https://avatars.githubusercontent.com/u/3538418?v=4?s=100" width="100px;" alt="Psi Vesely"/><br /><sub><b>Psi Vesely</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=psivesely" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/swift-mx"><img src="https://avatars.githubusercontent.com/u/80231732?v=4?s=100" width="100px;" alt="swift-mx"/><br /><sub><b>swift-mx</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=swift-mx" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://www.linkedin.com/in/ignacio-avecilla-39386a191/"><img src="https://avatars.githubusercontent.com/u/63374472?v=4?s=100" width="100px;" alt="Nacho Avecilla"/><br /><sub><b>Nacho Avecilla</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=IAvecilla" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/qy3u"><img src="https://avatars.githubusercontent.com/u/65523321?v=4?s=100" width="100px;" alt="qy3u"/><br /><sub><b>qy3u</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=qy3u" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/happysalada"><img src="https://avatars.githubusercontent.com/u/5317234?v=4?s=100" width="100px;" alt="Yt"/><br /><sub><b>Yt</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=happysalada" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/unordered-set"><img src="https://avatars.githubusercontent.com/u/78592281?v=4?s=100" width="100px;" alt="Kostyan"/><br /><sub><b>Kostyan</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=unordered-set" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/stanlagermin"><img src="https://avatars.githubusercontent.com/u/40028493?v=4?s=100" width="100px;" alt="stanlagermin"/><br /><sub><b>stanlagermin</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=stanlagermin" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/sukey2008"><img src="https://avatars.githubusercontent.com/u/35202440?v=4?s=100" width="100px;" alt="Sukey"/><br /><sub><b>Sukey</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=sukey2008" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/AlexZhao6666"><img src="https://avatars.githubusercontent.com/u/136443781?v=4?s=100" width="100px;" alt="Alex Zhao"/><br /><sub><b>Alex Zhao</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=AlexZhao6666" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/ghostant-1017"><img src="https://avatars.githubusercontent.com/u/53888545?v=4?s=100" width="100px;" alt="ghost ant"/><br /><sub><b>ghost ant</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=ghostant-1017" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/psivesely"><img src="https://avatars.githubusercontent.com/u/3538418?v=4?s=100" width="100px;" alt="Psi Vesely"/><br /><sub><b>Psi Vesely</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=psivesely" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/features/security"><img src="https://avatars.githubusercontent.com/u/27347476?v=4?s=100" width="100px;" alt="Dependabot"/><br /><sub><b>Dependabot</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=dependabot" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/apps/dependabot-preview"><img src="https://avatars.githubusercontent.com/u/27347476?v=4?s=100" width="100px;" alt="Dependabot Preview"/><br /><sub><b>Dependabot Preview</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=dependabot-preview" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://allcontributors.org/"><img src="https://avatars.githubusercontent.com/u/46410174?v=4?s=100" width="100px;" alt="All Contributors"/><br /><sub><b>All Contributors</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=all-contributors" title="Documentation">📖</a></td>
    </tr>
  </tbody>
  <tfoot>
    <tr>
      <td align="center" size="13px" colspan="7">
        <img src="https://raw.githubusercontent.com/all-contributors/all-contributors-cli/1b8533af435da9854653492b1327a23a4dbd0a10/assets/logo-small.svg">
          <a href="https://all-contributors.js.org/docs/en/bot/usage">Add your contributions</a>
        </img>
      </td>
    </tr>
  </tfoot>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

This project follows the [all-contributors](https://github.com/all-contributors/all-contributors) specification. Contributions of any kind welcome!

## 4. License

[![License: GPL v3](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE.md)
