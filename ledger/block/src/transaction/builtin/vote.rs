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

//! The votes on the protocol controls: the message a validator signs off chain for each control,
//! and the built-in action that carries a set of those signatures on chain. The controls are the
//! deployment freeze and the switch of each proof system.

use super::*;
use console::{
    account::{IdentitySignature, TAddress, ValidatorIdentity, ValidatorSignature},
    program::{Identifier, Literal, Plaintext, Value},
};

/// The consensus version from which the proof switch is enforced and `protocol_vote` built-in
/// transactions are accepted.
pub const PROOF_SWITCH_CONSENSUS_VERSION: ConsensusVersion = ConsensusVersion::V25;

/// The consensus version from which a `protocol_vote` built-in transaction carries the deployment
/// freeze vote. Once the tip is at this version, the VM refuses an execution of
/// `aleo_protocol_controls.aleo`, whose `submit_votes` carries the vote until then.
pub const DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION: ConsensusVersion = ConsensusVersion::V25;

/// The most `(address, signature)` entries a protocol vote carries. This is the length of the
/// committee list that `aleo_protocol_controls.aleo/submit_votes` takes.
pub const MAX_PROTOCOL_VOTE_ENTRIES: usize = 64;

/// The key of the deployment freeze in `aleo_protocol_controls.aleo/freeze` and `nonce`. The switch
/// of a proof system is under [`ProofSystem::control_key`].
pub const DEPLOYMENT_FREEZE_KEY: u8 = 0;

/// The number of blocks between a freeze passing and it taking effect.
///
/// It must exceed the BFT garbage-collection window (`MAX_GC_ROUNDS` = 100 rounds, which is 50
/// blocks, because leaders are on even rounds), so that a deployment certified before the freeze
/// passed is committed or dropped before the freeze starts. The 10 blocks above 50 are margin.
pub const FREEZE_DELAY: u32 = 60;
/// The maximum length of a freeze, in blocks (about 7 days).
pub const MAX_FREEZE_BLOCKS: u32 = 201_600;

/// The `action` of a freeze vote.
pub const ACTION_FREEZE: u8 = 1;
/// The `action` of a thaw vote. A thaw has duration `0`.
pub const ACTION_THAW: u8 = 2;

/// The `freeze_vote` payload a validator signs: a vote for one action on the current nonce, valid
/// in blocks with `height < expires`.
///
/// Validators sign [`FreezeVote::literal`] with `snarkos account sign --message '<literal>'`, which
/// signs the literal's fields. Those fields include the member names and their order, so a payload
/// counts only in exactly the program's form, which [`FreezeVote::parse`] enforces.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct FreezeVote {
    /// The network ID.
    pub network_id: u16,
    /// [`ACTION_FREEZE`] or [`ACTION_THAW`].
    pub action: u8,
    /// The length of the freeze, in blocks. Zero for a thaw.
    pub duration: u32,
    /// The current `nonce[0u8]`.
    pub nonce: u64,
    /// The vote counts in blocks with `height < expires`.
    pub expires: u32,
}

impl FreezeVote {
    /// The members of the program's `freeze_vote` struct, in order. The first is a tag that is always
    /// `true`; it ties a signature to this payload.
    pub const MEMBERS: [&'static str; 6] =
        ["aleo_protocol_controls", "network_id", "action", "duration", "nonce", "expires"];

    /// Returns the payload as the one-line literal validators sign, with the members in the program's order.
    pub fn literal(&self) -> String {
        let Self { network_id, action, duration, nonce, expires } = self;
        format!(
            "{{ aleo_protocol_controls: true, network_id: {network_id}u16, action: {action}u8, duration: {duration}u32, nonce: {nonce}u64, expires: {expires}u32 }}"
        )
    }

    /// Parses a payload literal. See [`FreezeVote::from_value`].
    pub fn parse<N: Network>(literal: &str) -> Result<Self> {
        let value = Value::<N>::from_str(literal.trim())
            .map_err(|error| anyhow!("The payload is not an Aleo value: {error}"))?;
        Self::from_value(&value)
    }

    /// Parses a payload value. It must be a struct with exactly the program's members, in order,
    /// with the tag set to `true`.
    pub fn from_value<N: Network>(value: &Value<N>) -> Result<Self> {
        let Value::Plaintext(Plaintext::Struct(members, _)) = value else {
            bail!("The payload is not a struct: {value}");
        };
        ensure!(
            members.keys().map(ToString::to_string).eq(Self::MEMBERS),
            "The payload members must be exactly {}, in that order",
            Self::MEMBERS.join(", ")
        );
        let get = |name: &str| -> Result<&Literal<N>> {
            match members.get(&Identifier::from_str(name)?) {
                Some(Plaintext::Literal(literal, _)) => Ok(literal),
                _ => bail!("The payload member '{name}' is not a literal"),
            }
        };
        ensure!(
            matches!(get("aleo_protocol_controls")?, Literal::Boolean(tag) if **tag),
            "The payload member 'aleo_protocol_controls' must be true"
        );
        match (get("network_id")?, get("action")?, get("duration")?, get("nonce")?, get("expires")?) {
            (
                Literal::U16(network_id),
                Literal::U8(action),
                Literal::U32(duration),
                Literal::U64(nonce),
                Literal::U32(expires),
            ) => Ok(Self {
                network_id: **network_id,
                action: **action,
                duration: **duration,
                nonce: **nonce,
                expires: **expires,
            }),
            _ => bail!("The payload members have the wrong types"),
        }
    }

    /// Returns the fields a validator signs: the fields of the literal parsed as a value.
    pub fn to_fields<N: Network>(&self) -> Result<Vec<Field<N>>> {
        // The literal is built from typed members, so it parses.
        Value::<N>::from_str(&self.literal())?.to_fields()
    }

    /// Checks the action and duration as the program does: a freeze lasts more than `FREEZE_DELAY`
    /// and at most `MAX_FREEZE_BLOCKS` blocks, and a thaw has duration `0`.
    pub fn validate(&self) -> Result<()> {
        match self.action {
            ACTION_FREEZE => {
                ensure!(
                    self.duration > FREEZE_DELAY,
                    "The duration must be greater than FREEZE_DELAY ({FREEZE_DELAY} blocks)"
                );
                ensure!(
                    self.duration <= MAX_FREEZE_BLOCKS,
                    "The duration must be at most MAX_FREEZE_BLOCKS ({MAX_FREEZE_BLOCKS} blocks)"
                );
            }
            ACTION_THAW => ensure!(self.duration == 0, "A thaw has duration 0"),
            action => bail!("Unknown action {action}"),
        }
        Ok(())
    }
}

/// A proof system that the software supports. Validators disable and enable each system by name
/// with a [`ProofSwitchVote`].
///
/// The state of a system's switch is `aleo_protocol_controls.aleo/freeze[k]` and `nonce[k]`, where
/// `k` is [`ProofSystem::control_key`]. Key `0u8` is the deployment freeze, so no system has it.
/// A name or a control key outside this list is an error: it has no encoding.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProofSystem {
    /// Varuna, in the protocol version that the consensus version selects. Every execution proof,
    /// fee proof, verifying key and certificate is of this system.
    Varuna,
}

impl ProofSystem {
    /// Every proof system, in the order of the control keys.
    pub const ALL: [Self; 1] = [Self::Varuna];

    /// Returns the name of the system, which a vote message carries as an identifier literal.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Varuna => "varuna",
        }
    }

    /// Returns the key of the system's switch in `freeze` and `nonce`.
    pub const fn control_key(&self) -> u8 {
        match self {
            Self::Varuna => 1,
        }
    }

    /// Returns the system with the given name.
    pub fn from_name(name: &str) -> Result<Self> {
        match Self::ALL.into_iter().find(|system| system.name() == name) {
            Some(system) => Ok(system),
            None => bail!("Unknown proof system '{name}'"),
        }
    }

    /// Returns the system with the given control key.
    pub fn from_control_key(key: u8) -> Result<Self> {
        match Self::ALL.into_iter().find(|system| system.control_key() == key) {
            Some(system) => Ok(system),
            None => bail!("Unknown proof system control key {key}"),
        }
    }
}

impl Display for ProofSystem {
    /// Writes the name of the system.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The vote message a validator signs for the proof switch of one system: a vote for one action on
/// the system's current `aleo_protocol_controls.aleo/nonce[k]`, valid in blocks with
/// `height < expires`. `k` is the system's control key.
///
/// Validators sign [`ProofSwitchVote::literal`] with `snarkos account sign --message "<literal>"`,
/// which signs the fields of the literal parsed as a value. Those fields include the member names
/// and their order, so a signature counts only over exactly this form, which
/// [`ProofSwitchVote::parse`] enforces. The first member is a tag that is always `true`; it differs
/// from the tag of the deployment freeze vote, so no signature serves both controls. The fields
/// include the name of the system, so no signature serves two systems.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProofSwitchVote {
    /// The network ID.
    pub network_id: u16,
    /// The proof system the vote disables or enables.
    pub system: ProofSystem,
    /// [`ProofSwitchVote::ACTION_DISABLE`] or [`ProofSwitchVote::ACTION_ENABLE`].
    pub action: u8,
    /// The system's current `nonce[k]`.
    pub nonce: u64,
    /// The vote counts in blocks with `height < expires`.
    pub expires: u32,
}

impl ProofSwitchVote {
    /// The `action` that stops the acceptance of the system's proofs.
    pub const ACTION_DISABLE: u8 = 1;
    /// The `action` that restores the acceptance of the system's proofs.
    pub const ACTION_ENABLE: u8 = 2;
    /// The members of the vote message, in order.
    pub const MEMBERS: [&'static str; 6] = ["aleo_proof_switch", "network_id", "system", "action", "nonce", "expires"];
    /// The number of fields that [`ProofSwitchVote::to_fields`] returns. Every member has a fixed size, so
    /// every vote message has this many fields.
    pub const NUM_FIELDS: usize = 5;

    /// Returns the vote as the one-line literal validators sign. The system is an identifier literal.
    pub fn literal(&self) -> String {
        let Self { network_id, system, action, nonce, expires } = self;
        format!(
            "{{ aleo_proof_switch: true, network_id: {network_id}u16, system: '{system}', action: {action}u8, nonce: {nonce}u64, expires: {expires}u32 }}"
        )
    }

    /// Parses a vote literal. See [`ProofSwitchVote::from_value`].
    pub fn parse<N: Network>(literal: &str) -> Result<Self> {
        let value = Value::<N>::from_str(literal.trim())
            .map_err(|error| anyhow!("The vote message is not an Aleo value: {error}"))?;
        Self::from_value(&value)
    }

    /// Parses a vote value. It must be a struct with exactly [`ProofSwitchVote::MEMBERS`], in order,
    /// with the tag set to `true` and the system set to the name of a [`ProofSystem`].
    pub fn from_value<N: Network>(value: &Value<N>) -> Result<Self> {
        let Value::Plaintext(Plaintext::Struct(members, _)) = value else {
            bail!("The vote message is not a struct: {value}");
        };
        ensure!(
            members.keys().map(ToString::to_string).eq(Self::MEMBERS),
            "The vote message members must be exactly {}, in that order",
            Self::MEMBERS.join(", ")
        );
        let get = |name: &str| -> Result<&Literal<N>> {
            match members.get(&Identifier::from_str(name)?) {
                Some(Plaintext::Literal(literal, _)) => Ok(literal),
                _ => bail!("The vote message member '{name}' is not a literal"),
            }
        };
        ensure!(
            matches!(get("aleo_proof_switch")?, Literal::Boolean(tag) if **tag),
            "The vote message member 'aleo_proof_switch' must be true"
        );
        let system = match get("system")? {
            Literal::Identifier(name) => {
                let name = &name.bytes()[..usize::from(name.length())];
                ProofSystem::from_name(std::str::from_utf8(name)?)?
            }
            _ => bail!("The vote message member 'system' must be an identifier literal"),
        };
        match (get("network_id")?, get("action")?, get("nonce")?, get("expires")?) {
            (Literal::U16(network_id), Literal::U8(action), Literal::U64(nonce), Literal::U32(expires)) => {
                Ok(Self { network_id: **network_id, system, action: **action, nonce: **nonce, expires: **expires })
            }
            _ => bail!("The vote message members have the wrong types"),
        }
    }

    /// Returns the fields a validator signs: the fields of the literal parsed as a value.
    pub fn to_fields<N: Network>(&self) -> Result<Vec<Field<N>>> {
        // The literal is built from typed members, so it parses.
        Value::<N>::from_str(&self.literal())?.to_fields()
    }

    /// Checks the action: a disable or an enable. Other values are reserved.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.action == Self::ACTION_DISABLE || self.action == Self::ACTION_ENABLE,
            "Unknown proof switch action {}",
            self.action
        );
        Ok(())
    }

    /// Returns `true` if the vote stops the acceptance of the system's proofs.
    pub const fn disables(&self) -> bool {
        self.action == Self::ACTION_DISABLE
    }
}

/// The vote message of a protocol vote: a vote on one protocol control.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolVoteMessage {
    /// A vote on the deployment freeze, the control under [`DEPLOYMENT_FREEZE_KEY`].
    DeploymentFreeze(FreezeVote),
    /// A vote on the switch of a proof system, the control under [`ProofSystem::control_key`].
    ProofSwitch(ProofSwitchVote),
}

impl ProtocolVoteMessage {
    /// Returns the key of the control in `aleo_protocol_controls.aleo/freeze` and `nonce`.
    pub const fn control_key(&self) -> u8 {
        match self {
            Self::DeploymentFreeze(..) => DEPLOYMENT_FREEZE_KEY,
            Self::ProofSwitch(vote) => vote.system.control_key(),
        }
    }

    /// Returns the consensus version from which a `protocol_vote` built-in transaction carries this message.
    pub const fn consensus_version(&self) -> ConsensusVersion {
        match self {
            Self::DeploymentFreeze(..) => DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION,
            Self::ProofSwitch(..) => PROOF_SWITCH_CONSENSUS_VERSION,
        }
    }

    /// Returns the message as the one-line literal validators sign.
    pub fn literal(&self) -> String {
        match self {
            Self::DeploymentFreeze(vote) => vote.literal(),
            Self::ProofSwitch(vote) => vote.literal(),
        }
    }

    /// Returns the fields a validator signs: the fields of the literal parsed as a value.
    pub fn to_fields<N: Network>(&self) -> Result<Vec<Field<N>>> {
        match self {
            Self::DeploymentFreeze(vote) => vote.to_fields(),
            Self::ProofSwitch(vote) => vote.to_fields(),
        }
    }
}

impl From<FreezeVote> for ProtocolVoteMessage {
    fn from(vote: FreezeVote) -> Self {
        Self::DeploymentFreeze(vote)
    }
}

impl From<ProofSwitchVote> for ProtocolVoteMessage {
    fn from(vote: ProofSwitchVote) -> Self {
        Self::ProofSwitch(vote)
    }
}

impl ProofSwitchVote {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        ProtocolVoteMessage::from(*self).signing_bytes()
    }
}

impl ProtocolVoteMessage {
    pub const fn nonce(&self) -> u64 {
        match self {
            Self::ProofSwitch(v) => v.nonce,
            Self::DeploymentFreeze(v) => v.nonce,
        }
    }

    pub const fn expires(&self) -> u32 {
        match self {
            Self::ProofSwitch(v) => v.expires,
            Self::DeploymentFreeze(v) => v.expires,
        }
    }

    /// The identity transcript includes the action tag and the exact vote bytes, excluding the entries.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(21);
        bytes.push(PROTOCOL_VOTE_TAG);
        self.write_vote(&mut bytes)?;
        Ok(bytes)
    }

    fn write_vote<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match *self {
            ProtocolVoteMessage::DeploymentFreeze(FreezeVote { network_id, action, duration, nonce, expires }) => {
                network_id.write_le(&mut writer)?;
                DEPLOYMENT_FREEZE_KEY.write_le(&mut writer)?;
                action.write_le(&mut writer)?;
                duration.write_le(&mut writer)?;
                nonce.write_le(&mut writer)?;
                expires.write_le(&mut writer)?;
            }
            ProtocolVoteMessage::ProofSwitch(ProofSwitchVote { network_id, system, action, nonce, expires }) => {
                network_id.write_le(&mut writer)?;
                system.control_key().write_le(&mut writer)?;
                action.write_le(&mut writer)?;
                nonce.write_le(&mut writer)?;
                expires.write_le(&mut writer)?;
            }
        }

        Ok(())
    }
}

/// A vote contains legacy Schnorr signatures and self-contained identity signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolVote<N: Network> {
    /// The vote message the entries sign.
    pub vote: ProtocolVoteMessage,
    /// The validators' addresses and their signatures over the vote message.
    pub entries: Vec<(ValidatorIdentity<N>, ValidatorSignature<N>)>,
}

impl<N: Network> ProtocolVote<N> {
    /// Builds a vote from validators using legacy account keys.
    pub fn new_legacy(vote: impl Into<ProtocolVoteMessage>, entries: Vec<(Address<N>, Signature<N>)>) -> Result<Self> {
        Self::new(vote, entries.into_iter().map(|(id, sig)| (id.into(), ValidatorSignature::Legacy(sig))).collect())
    }

    /// Returns a protocol vote with at most [`MAX_PROTOCOL_VOTE_ENTRIES`] entries.
    pub fn new(
        vote: impl Into<ProtocolVoteMessage>,
        entries: Vec<(ValidatorIdentity<N>, ValidatorSignature<N>)>,
    ) -> Result<Self> {
        let vote = Self { vote: vote.into(), entries };
        vote.check_entries()?;
        Ok(vote)
    }

    /// Checks that the vote carries at most [`MAX_PROTOCOL_VOTE_ENTRIES`] entries, which is what its
    /// encoding can hold.
    pub(in crate::transaction) fn check_entries(&self) -> Result<()> {
        ensure!(
            self.entries.len() <= MAX_PROTOCOL_VOTE_ENTRIES,
            "A protocol vote carries at most {MAX_PROTOCOL_VOTE_ENTRIES} entries, found {}",
            self.entries.len()
        );
        for (address, signature) in &self.entries {
            match (address, signature) {
                (ValidatorIdentity::Legacy(_), ValidatorSignature::Legacy(_)) => {}
                (ValidatorIdentity::Transparent(a), ValidatorSignature::Transparent(s)) if *a == s.identity() => {}
                _ => bail!("Invalid vote signature kind or identity"),
            }
        }
        Ok(())
    }

    /// The vote struct member names separate the signed fields from other messages.
    pub fn verify_signatures(&self) -> Result<bool> {
        let fields = self.vote.to_fields::<N>()?;
        let bytes = self.vote.signing_bytes()?;
        Ok(self.entries.iter().all(|(address, sig)| match (address, sig) {
            (ValidatorIdentity::Legacy(a), ValidatorSignature::Legacy(s)) => s.verify(a, &fields),
            (ValidatorIdentity::Transparent(a), ValidatorSignature::Transparent(s)) => s.verify_vote(*a, &bytes),
            _ => false,
        }))
    }

    /// Writes the vote message and the entries. The system is written as its control key.
    pub(super) fn write_arguments<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.check_entries().map_err(error)?;
        self.vote.write_vote(&mut writer)?;
        // The count fits a byte: `new` and `read_arguments` cap it at `MAX_PROTOCOL_VOTE_ENTRIES`.
        u8::try_from(self.entries.len()).map_err(error)?.write_le(&mut writer)?;
        for (address, signature) in &self.entries {
            match (address, signature) {
                (ValidatorIdentity::Legacy(a), ValidatorSignature::Legacy(sig)) => {
                    0u8.write_le(&mut writer)?;
                    a.write_le(&mut writer)?;
                    sig.write_le(&mut writer)?;
                }
                (ValidatorIdentity::Transparent(a), ValidatorSignature::Transparent(sig)) => {
                    1u8.write_le(&mut writer)?;
                    a.write_le(&mut writer)?;
                    sig.write_le(&mut writer)?;
                }
                _ => return Err(error("Mismatched vote signature kind")),
            }
        }
        Ok(())
    }

    /// Reads the vote message and the entries. A control key of no proof system is an error.
    pub(super) fn read_arguments<R: Read>(mut reader: R) -> IoResult<Self> {
        let network_id = u16::read_le(&mut reader)?;
        let vote = match u8::read_le(&mut reader)? {
            DEPLOYMENT_FREEZE_KEY => ProtocolVoteMessage::DeploymentFreeze(FreezeVote {
                network_id,
                action: u8::read_le(&mut reader)?,
                duration: u32::read_le(&mut reader)?,
                nonce: u64::read_le(&mut reader)?,
                expires: u32::read_le(&mut reader)?,
            }),
            key => {
                let system = ProofSystem::from_control_key(key).map_err(|e| error(e.to_string()))?;
                ProtocolVoteMessage::ProofSwitch(ProofSwitchVote {
                    network_id,
                    system,
                    action: u8::read_le(&mut reader)?,
                    nonce: u64::read_le(&mut reader)?,
                    expires: u32::read_le(&mut reader)?,
                })
            }
        };
        let count = usize::from(u8::read_le(&mut reader)?);
        if count > MAX_PROTOCOL_VOTE_ENTRIES {
            return Err(error("Too many protocol vote entries"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(match u8::read_le(&mut reader)? {
                0 => (
                    ValidatorIdentity::Legacy(Address::read_le(&mut reader)?),
                    ValidatorSignature::Legacy(Signature::read_le(&mut reader)?),
                ),
                1 => (
                    ValidatorIdentity::Transparent(TAddress::read_le(&mut reader)?),
                    ValidatorSignature::Transparent(IdentitySignature::read_le(&mut reader)?),
                ),
                _ => return Err(error("Invalid protocol vote signer kind")),
            });
        }
        Self::new(vote, entries).map_err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ConfirmedTransaction,
        transaction::intent::{LEGACY_AUTHORIZATION_SIZE, LEGACY_SIGNATURE_SIZE, OPERATION_COST},
    };
    use console::{account::PrivateKey, network::MainnetV0};
    use snarkvm_synthesizer_program::FinalizeOperation;

    type CurrentNetwork = MainnetV0;

    /// A vote for the Varuna system on `nonce` that expires at `expires`.
    fn vote_message(action: u8, nonce: u64, expires: u32) -> ProofSwitchVote {
        ProofSwitchVote { network_id: CurrentNetwork::ID, system: ProofSystem::Varuna, action, nonce, expires }
    }

    #[test]
    fn test_proof_system_registry() {
        assert_eq!(ProofSystem::ALL, [ProofSystem::Varuna]);
        assert_eq!(ProofSystem::Varuna.name(), "varuna");
        assert_eq!(ProofSystem::Varuna.control_key(), 1);
        assert_eq!(ProofSystem::Varuna.to_string(), "varuna");
        for (index, system) in ProofSystem::ALL.into_iter().enumerate() {
            assert_eq!(ProofSystem::from_name(system.name()).unwrap(), system);
            assert_eq!(ProofSystem::from_control_key(system.control_key()).unwrap(), system);
            // Key 0 is the deployment freeze.
            assert_ne!(system.control_key(), 0);
            // The name is an identifier literal, and no two systems share a name or a key.
            let literal = format!("'{}'", system.name());
            assert_eq!(Literal::<CurrentNetwork>::from_str(&literal).unwrap().to_string(), literal);
            for other in &ProofSystem::ALL[index + 1..] {
                assert_ne!(system.name(), other.name());
                assert_ne!(system.control_key(), other.control_key());
            }
        }
        // A name or a key outside the list is an error.
        for name in ["", "Varuna", "varuna ", "'varuna'", "plonk", "1"] {
            assert!(ProofSystem::from_name(name).is_err(), "name '{name}'");
        }
        for key in [0, 2, u8::MAX] {
            assert!(ProofSystem::from_control_key(key).is_err(), "key {key}");
        }
    }

    #[test]
    fn test_proof_switch_vote_literal_parse_and_validate() {
        let vote = vote_message(ProofSwitchVote::ACTION_DISABLE, 3, 1_000);
        let literal = vote.literal();
        assert_eq!(
            literal,
            "{ aleo_proof_switch: true, network_id: 0u16, system: 'varuna', action: 1u8, nonce: 3u64, expires: 1000u32 }"
        );
        assert_eq!(ProofSwitchVote::MEMBERS.len(), 6);
        assert_eq!(ProofSwitchVote::parse::<CurrentNetwork>(&literal).unwrap(), vote);
        assert_eq!(ProofSwitchVote::parse::<CurrentNetwork>(&format!("  {literal}\n")).unwrap(), vote);
        assert!(vote.validate().is_ok());
        assert!(vote.disables());
        // The fields signed are the fields of the literal as a value.
        let fields = Value::<CurrentNetwork>::from_str(&literal).unwrap().to_fields().unwrap();
        assert_eq!(vote.to_fields::<CurrentNetwork>().unwrap(), fields);
        assert_eq!(fields.len(), 5);

        // Reordered members, a false tag, the freeze vote's tag, a missing member, an extra member or
        // a wrong type are refused.
        let reordered = literal.replace("network_id: 0u16, system: 'varuna'", "system: 'varuna', network_id: 0u16");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&reordered).is_err());
        let reordered = literal.replace("system: 'varuna', action: 1u8", "action: 1u8, system: 'varuna'");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&reordered).is_err());
        let untagged = literal.replace("aleo_proof_switch: true", "aleo_proof_switch: false");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&untagged).is_err());
        let freeze_tag = literal.replace("aleo_proof_switch", "aleo_protocol_controls");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&freeze_tag).is_err());
        let missing = literal.replace(", expires: 1000u32", "");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&missing).is_err());
        let extra = literal.replace("action: 1u8,", "action: 1u8, duration: 0u32,");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&extra).is_err());
        let wrong_type = literal.replace("nonce: 3u64", "nonce: 3u32");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&wrong_type).is_err());
        assert!(ProofSwitchVote::parse::<CurrentNetwork>("1u8").is_err());

        // The system is the identifier literal of a known system. A message without the member, with
        // an unknown name, or with the name or the control key in another literal type is refused.
        // Each of them is an Aleo value, so it is the vote parser that refuses it.
        let refused = [
            literal.replace(" system: 'varuna',", ""),
            literal.replace("'varuna'", "'plonk'"),
            literal.replace("'varuna'", "'Varuna'"),
            literal.replace("'varuna'", "'varuna_2'"),
            literal.replace("'varuna'", "\"varuna\""),
            literal.replace("'varuna'", "1u8"),
            literal.replace("'varuna'", "true"),
            literal.replace("system:", "proof_system:"),
        ];
        for message in &refused {
            assert_ne!(*message, literal);
            assert!(Value::<CurrentNetwork>::from_str(message).is_ok(), "{message}");
            assert!(ProofSwitchVote::parse::<CurrentNetwork>(message).is_err(), "{message}");
        }

        for action in [0, 3, 4, 5, u8::MAX] {
            assert!(ProofSwitchVote { action, ..vote }.validate().is_err(), "action {action}");
        }
        let enable = ProofSwitchVote { action: ProofSwitchVote::ACTION_ENABLE, ..vote };
        assert!(enable.validate().is_ok());
        assert!(!enable.disables());
    }

    /// The signed fields cover the system. No second system exists, so the member is changed in the
    /// value: the fields change, and a signature over the vote does not verify over them.
    #[test]
    fn test_proof_switch_vote_num_fields() {
        for system in ProofSystem::ALL {
            for (action, nonce, expires) in [(0, 0, 0), (ProofSwitchVote::ACTION_ENABLE, u64::MAX, u32::MAX)] {
                for network_id in [0, u16::MAX] {
                    let vote = ProofSwitchVote { network_id, system, action, nonce, expires };
                    assert_eq!(vote.to_fields::<CurrentNetwork>().unwrap().len(), ProofSwitchVote::NUM_FIELDS);
                }
            }
        }
    }

    #[test]
    fn test_signed_fields_cover_the_system() {
        let rng = &mut TestRng::default();
        let vote = vote_message(ProofSwitchVote::ACTION_DISABLE, 0, 25_000_000);
        let value = Value::<CurrentNetwork>::from_str(&vote.literal()).unwrap();
        let Value::Plaintext(Plaintext::Struct(mut members, _)) = value.clone() else { panic!("not a struct") };
        let system = Identifier::from_str("system").unwrap();
        assert_eq!(members[&system].to_string(), "'varuna'");
        members[&system] = Plaintext::from_str("'other'").unwrap();
        let other = Value::Plaintext(Plaintext::Struct(members, Default::default()));
        assert!(ProofSwitchVote::from_value(&other).is_err());

        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        let other_fields = other.to_fields().unwrap();
        assert_eq!(fields, value.to_fields().unwrap());
        assert_ne!(fields, other_fields);
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let address = Address::try_from(&key).unwrap();
        let signature = key.sign(&fields, rng).unwrap();
        assert!(signature.verify(&address, &fields));
        assert!(!signature.verify(&address, &other_fields));
    }

    /// A legacy vote uses the same packed fields as the zero-padded raw payload.
    #[test]
    fn test_legacy_vote_byte_packing() -> Result<()> {
        let rng = &mut TestRng::fixed(31);
        let key = PrivateKey::<CurrentNetwork>::new(rng)?;
        let vote = vote_message(ProofSwitchVote::ACTION_DISABLE, 5, 25_000_000);
        let fields = vote.to_fields::<CurrentNetwork>()?;
        let mut bits = Vec::new();
        for field in &fields {
            bits.extend_from_slice(&field.to_bits_le()[..Field::<CurrentNetwork>::size_in_data_bits()]);
        }
        assert!(bits[136 * 8..].iter().all(|b| !b));
        let packed = snarkvm_utilities::bytes_from_bits_le(&bits[..136 * 8]);
        let signature = key.sign_bytes(&packed, rng)?;
        let address = Address::try_from(&key)?;
        assert!(signature.verify(&address, &fields));
        assert!(!signature.verify_bytes(&address, &vote.signing_bytes()?));
        Ok(())
    }

    #[test]
    fn test_account_sign_literal_verifies_over_fields() {
        let rng = &mut TestRng::default();
        let vote = vote_message(ProofSwitchVote::ACTION_DISABLE, 0, 25_000_000);
        assert_eq!(
            vote.literal(),
            "{ aleo_proof_switch: true, network_id: 0u16, system: 'varuna', action: 1u8, nonce: 0u64, expires: 25000000u32 }"
        );
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let address = Address::try_from(&key).unwrap();
        // Exactly what `snarkos account sign` does for a non-raw message.
        let fields = Value::<CurrentNetwork>::from_str(&vote.literal()).unwrap().to_fields().unwrap();
        let signature = key.sign(&fields, rng).unwrap();
        assert!(signature.verify(&address, &vote.to_fields().unwrap()));
        let other = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
        assert!(!signature.verify(&other, &vote.to_fields().unwrap()));
        let other_vote = ProofSwitchVote { nonce: 1, ..vote };
        assert!(!signature.verify(&address, &other_vote.to_fields().unwrap()));
    }

    /// Returns a signed `protocol_vote` built-in that carries a proof switch vote with `count`
    /// entries, and the body's signer key.
    fn vote_transaction(count: usize, rng: &mut TestRng) -> (Transaction<CurrentNetwork>, PrivateKey<CurrentNetwork>) {
        transaction_of(vote_message(ProofSwitchVote::ACTION_DISABLE, 0, 10), count, rng)
    }

    /// A `protocol_vote` transaction round-trips through bytes, bincode, JSON and its string form,
    /// its fee quote follows its size, and a frame with a reserved signer kind or more than
    /// `MAX_PROTOCOL_VOTE_ENTRIES` entries is refused.
    #[test]
    fn test_protocol_vote_transaction_round_trips() {
        let rng = &mut TestRng::default();
        let (small, _) = vote_transaction(0, rng);
        let (full, _) = vote_transaction(MAX_PROTOCOL_VOTE_ENTRIES, rng);
        for transaction in [&small, &full] {
            let bytes = transaction.to_bytes_le().unwrap();
            assert_eq!(Transaction::<CurrentNetwork>::from_bytes_le(&bytes).unwrap(), *transaction);
            assert_eq!(
                bincode::deserialize::<Transaction<CurrentNetwork>>(&bincode::serialize(transaction).unwrap()).unwrap(),
                *transaction
            );
            let json = serde_json::to_string(transaction).unwrap();
            assert_eq!(serde_json::from_str::<Transaction<CurrentNetwork>>(&json).unwrap(), *transaction);
            assert_eq!(Transaction::<CurrentNetwork>::from_str(&transaction.to_string()).unwrap(), *transaction);
            assert!(transaction.is_builtin());
            let signed = transaction.builtin().unwrap();
            assert_eq!(signed.body.function_name(), "protocol_vote");
            assert_eq!(signed.body.action.tag(), PROTOCOL_VOTE_TAG);
        }
        // Every entry adds a kind byte, an address and a signature to the body, and its compute charge, to the fee
        // quote. The compute charge of a vote is its fixed cost and the cost of each entry, after the compute discount.
        let charge =
            |transaction: &Transaction<CurrentNetwork>| transaction.builtin().unwrap().body.action.compute_charge();
        assert_eq!(charge(&small), 992);
        assert_eq!(charge(&full), 173_767);
        let body_size = |transaction: &Transaction<CurrentNetwork>| {
            transaction.builtin().unwrap().body.to_bytes_le().unwrap().len()
        };
        assert_eq!(body_size(&full) - body_size(&small), MAX_PROTOCOL_VOTE_ENTRIES * (1 + 32 + LEGACY_SIGNATURE_SIZE));
        assert!(full.builtin().unwrap().body.header.base_fee > small.builtin().unwrap().body.header.base_fee);
        assert_eq!(
            small.builtin().unwrap().body.header.base_fee,
            OPERATION_COST + 34 + body_size(&small) as u64 + LEGACY_AUTHORIZATION_SIZE as u64 + charge(&small)
        );
        let full_size = 34 + body_size(&full) as u64 + LEGACY_AUTHORIZATION_SIZE as u64;
        assert!(full_size > CurrentNetwork::EXECUTION_STORAGE_PENALTY_THRESHOLD);
        assert_eq!(
            full.builtin().unwrap().body.header.base_fee,
            OPERATION_COST
                + full_size * full_size / CurrentNetwork::EXECUTION_STORAGE_FEE_SCALING_FACTOR
                + charge(&full)
        );

        // The full vote is 10,669 bytes, and its minimum base fee is 197,532 microcredits.
        assert_eq!(full.to_bytes_le().unwrap().len() as u64, full_size);
        assert_eq!(full_size, 10_669);
        assert_eq!(full.builtin().unwrap().body.header.base_fee, 197_532);
        // A vote with 40 entries is 6,805 bytes, and its minimum base fee is 119,237 microcredits.
        let (forty, _) = vote_transaction(40, rng);
        assert_eq!(forty.to_bytes_le().unwrap().len(), 6_805);
        assert_eq!(charge(&forty), 108_976);
        assert_eq!(forty.builtin().unwrap().body.header.base_fee, 119_237);

        // Sixty-five entries are refused by the constructor and by the reader.
        let (one_more, _) = vote_transaction(1, rng);
        let BuiltinAction::ProtocolVote(one) = &one_more.builtin().unwrap().body.action;
        let BuiltinAction::ProtocolVote(sixty_four) = &full.builtin().unwrap().body.action;
        let mut entries = sixty_four.entries.clone();
        entries.extend(one.entries.iter().cloned());
        assert!(ProtocolVote::new(sixty_four.vote, entries.clone()).is_err());
        let too_many = ProtocolVote { vote: sixty_four.vote, entries };
        let mut body = full.builtin().unwrap().body.clone();
        body.action = BuiltinAction::ProtocolVote(Box::new(too_many));
        assert!(body.to_bytes_le().is_err());
        assert!(body.validate().is_err());
        let mut bytes = full.builtin().unwrap().body.to_bytes_le().unwrap();
        let count_offset = 1 + 2 + 32 + 1 + 16;
        assert_eq!(bytes[count_offset] as usize, MAX_PROTOCOL_VOTE_ENTRIES);
        bytes[count_offset] += 1;
        let first = count_offset + 1;
        let entry = bytes[first..first + 1 + 32 + LEGACY_SIGNATURE_SIZE].to_vec();
        bytes.splice(first..first, entry);
        assert!(BuiltinBody::<CurrentNetwork>::from_bytes_le(&bytes).is_err());

        // A reserved signer kind on an entry is refused in bytes and in JSON.
        let mut bytes = full.to_bytes_le().unwrap();
        // The first entry's kind byte follows the header (34), the body version, the network, the
        // genesis hash, the tag, the five vote fields (16) and the count.
        let kind_offset = 34 + 1 + 2 + 32 + 1 + 16 + 1;
        assert_eq!(bytes[kind_offset], 0);
        bytes[kind_offset] = 2;
        assert!(Transaction::<CurrentNetwork>::from_bytes_le(&bytes).is_err());
        let mut json = serde_json::to_value(&full).unwrap();
        json["builtin"]["body"]["signatures"][0]["kind"] = serde_json::json!(2);
        assert!(serde_json::from_value::<Transaction<CurrentNetwork>>(json.clone()).is_err());
        json["builtin"]["body"]["signatures"][0]["kind"] = serde_json::json!(0);
        assert!(serde_json::from_value::<Transaction<CurrentNetwork>>(json).is_ok());
    }

    /// The system travels as its control key in bytes, after the network ID of the vote, and as its
    /// name in JSON. A control key or a name of no system is refused.
    #[test]
    fn test_protocol_vote_system_encoding() {
        let rng = &mut TestRng::default();
        let (transaction, _) = vote_transaction(2, rng);
        let body = &transaction.builtin().unwrap().body;

        // The control key follows the body version, the network, the genesis hash, the tag and the
        // network ID of the vote.
        let system_offset = 1 + 2 + 32 + 1 + 2;
        let bytes = body.to_bytes_le().unwrap();
        assert_eq!(bytes[system_offset], ProofSystem::Varuna.control_key());
        assert_eq!(BuiltinBody::<CurrentNetwork>::from_bytes_le(&bytes).unwrap(), *body);
        for key in [2, u8::MAX] {
            let mut bytes = bytes.clone();
            bytes[system_offset] = key;
            let error = BuiltinBody::<CurrentNetwork>::from_bytes_le(&bytes).unwrap_err().to_string();
            assert!(error.contains("Unknown proof system control key"), "{error}");
        }
        // Key 0 selects the members of a deployment freeze vote, which are four bytes longer, so
        // the bytes of a proof switch vote do not parse under it.
        let mut freeze_key = bytes.clone();
        freeze_key[system_offset] = DEPLOYMENT_FREEZE_KEY;
        assert!(BuiltinBody::<CurrentNetwork>::from_bytes_le(&freeze_key).is_err());
        // In the transaction, the body follows the header (34).
        let mut bytes = transaction.to_bytes_le().unwrap();
        assert_eq!(bytes[34 + system_offset], ProofSystem::Varuna.control_key());
        bytes[34 + system_offset] = 2;
        assert!(Transaction::<CurrentNetwork>::from_bytes_le(&bytes).is_err());

        // JSON and the string form carry the name.
        let json = serde_json::to_value(&transaction).unwrap();
        assert_eq!(json["builtin"]["body"]["vote"]["system"], serde_json::json!("varuna"));
        assert!(transaction.to_string().contains("\"system\":\"varuna\""));
        assert_eq!(serde_json::from_value::<Transaction<CurrentNetwork>>(json.clone()).unwrap(), transaction);
        for system in [serde_json::json!("plonk"), serde_json::json!("Varuna"), serde_json::json!(1)] {
            let mut json = json.clone();
            json["builtin"]["body"]["vote"]["system"] = system.clone();
            assert!(serde_json::from_value::<Transaction<CurrentNetwork>>(json).is_err(), "{system}");
        }
        let mut missing = json.clone();
        missing["builtin"]["body"]["vote"].as_object_mut().unwrap().remove("system");
        assert!(serde_json::from_value::<Transaction<CurrentNetwork>>(missing).is_err());
    }

    #[test]
    fn test_protocol_vote_entry_limit() {
        let rng = &mut TestRng::default();
        let vote = vote_message(ProofSwitchVote::ACTION_DISABLE, 0, 10);
        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        let entry = |rng: &mut TestRng| {
            let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
            (Address::try_from(&key).unwrap(), key.sign(&fields, rng).unwrap())
        };
        let entries: Vec<_> = (0..=MAX_PROTOCOL_VOTE_ENTRIES).map(|_| entry(rng)).collect();
        assert!(ProtocolVote::new_legacy(vote, entries[..MAX_PROTOCOL_VOTE_ENTRIES].to_vec()).is_ok());
        assert!(ProtocolVote::<CurrentNetwork>::new(vote, Vec::new()).is_ok());
        assert!(ProtocolVote::new_legacy(vote, entries).is_err());
    }

    /// An accepted `protocol_vote` holds the fee debit and the writes of the window and nonce. A rejected one holds the fee debit alone.
    #[test]
    fn test_confirmed_protocol_vote_operation_count() {
        let rng = &mut TestRng::default();
        let (transaction, _) = vote_transaction(3, rng);
        let write = |rng: &mut TestRng| {
            FinalizeOperation::<CurrentNetwork>::UpdateKeyValue(
                Uniform::rand(rng),
                Uniform::rand(rng),
                Uniform::rand(rng),
            )
        };
        for (count, is_valid) in [(0, false), (1, false), (2, false), (3, true), (4, false)] {
            let operations = (0..count).map(|_| write(rng)).collect();
            let confirmed = ConfirmedTransaction::accepted_builtin(0, transaction.clone(), operations);
            assert_eq!(confirmed.is_ok(), is_valid, "{count}");
        }
        let operations: Vec<_> = (0..3).map(|_| write(rng)).collect();
        let accepted = ConfirmedTransaction::accepted_builtin(0, transaction.clone(), operations).unwrap();
        let rejected = ConfirmedTransaction::rejected_builtin(0, transaction.clone(), vec![write(rng)]).unwrap();
        for confirmed in [accepted, rejected] {
            assert_eq!(confirmed.id(), transaction.id());
            assert_eq!(confirmed.to_unconfirmed_transaction_id().unwrap(), transaction.id());
            assert_eq!(ConfirmedTransaction::from_bytes_le(&confirmed.to_bytes_le().unwrap()).unwrap(), confirmed);
            let json = serde_json::to_string(&confirmed).unwrap();
            assert_eq!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&json).unwrap(), confirmed);
        }
    }

    /// A deployment freeze vote on `nonce` that expires at `expires`.
    fn freeze_message(action: u8, duration: u32, nonce: u64, expires: u32) -> FreezeVote {
        FreezeVote { network_id: CurrentNetwork::ID, action, duration, nonce, expires }
    }

    /// Returns a signed `protocol_vote` built-in that carries `vote` with `count` entries, and the
    /// body's signer key.
    fn transaction_of(
        vote: impl Into<ProtocolVoteMessage>,
        count: usize,
        rng: &mut TestRng,
    ) -> (Transaction<CurrentNetwork>, PrivateKey<CurrentNetwork>) {
        let vote = vote.into();
        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        let entries = (0..count)
            .map(|_| {
                let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
                (Address::try_from(&key).unwrap(), key.sign(&fields, rng).unwrap())
            })
            .collect();
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let body = BuiltinBody::new(
            Field::<CurrentNetwork>::from_u64(1).into(),
            Field::<CurrentNetwork>::from_u64(2).into(),
            10,
            0,
            [7; 32],
            Address::try_from(&key).unwrap(),
            BuiltinAction::ProtocolVote(Box::new(ProtocolVote::new_legacy(vote, entries).unwrap())),
        )
        .unwrap();
        (Transaction::from_builtin(SignedBuiltin::sign_legacy(body, &key, rng).unwrap()).unwrap(), key)
    }

    /// The arguments of a vote with no entries are the network ID, the control key, the other members
    /// of the message of that control, and a zero count. The members of a proof switch vote are the
    /// action, the nonce and the expiry; those of a deployment freeze vote are the action, the
    /// duration, the nonce and the expiry.
    #[test]
    fn test_protocol_vote_argument_bytes() {
        let arguments = |vote: ProtocolVoteMessage| {
            let mut bytes = Vec::new();
            ProtocolVote::<CurrentNetwork>::new(vote, vec![]).unwrap().write_arguments(&mut bytes).unwrap();
            bytes
        };
        let switch = ProofSwitchVote {
            network_id: 0x0102,
            system: ProofSystem::Varuna,
            action: ProofSwitchVote::ACTION_ENABLE,
            nonce: 0x0807_0605_0403_0201,
            expires: 0x0d0c_0b0a,
        };
        #[rustfmt::skip]
        let switch_bytes: [u8; 17] = [
            0x02, 0x01, // The network ID.
            0x01, // The control key of `varuna`.
            0x02, // The action.
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // The nonce.
            0x0a, 0x0b, 0x0c, 0x0d, // The expiry.
            0x00, // The number of entries.
        ];
        assert_eq!(arguments(switch.into()), switch_bytes);
        let freeze = FreezeVote {
            network_id: 0x0102,
            action: ACTION_FREEZE,
            duration: 0x1413_1211,
            nonce: 0x0807_0605_0403_0201,
            expires: 0x0d0c_0b0a,
        };
        #[rustfmt::skip]
        let freeze_bytes: [u8; 21] = [
            0x02, 0x01, // The network ID.
            0x00, // The control key of the deployment freeze.
            0x01, // The action.
            0x11, 0x12, 0x13, 0x14, // The duration.
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // The nonce.
            0x0a, 0x0b, 0x0c, 0x0d, // The expiry.
            0x00, // The number of entries.
        ];
        assert_eq!(arguments(freeze.into()), freeze_bytes);
        for vote in [ProtocolVoteMessage::from(switch), ProtocolVoteMessage::from(freeze)] {
            let read = ProtocolVote::<CurrentNetwork>::read_arguments(arguments(vote).as_slice()).unwrap();
            assert_eq!(read.vote, vote);
            assert!(read.entries.is_empty());
        }
    }

    /// The message of each control: its control key, its version, its literal and its fields.
    #[test]
    fn test_protocol_vote_message_of_each_control() {
        let freeze = freeze_message(ACTION_FREEZE, 28_800, 3, 1_000);
        let switch = vote_message(ProofSwitchVote::ACTION_DISABLE, 3, 1_000);
        let (freeze_vote, switch_vote) = (ProtocolVoteMessage::from(freeze), ProtocolVoteMessage::from(switch));
        assert_eq!(freeze_vote, ProtocolVoteMessage::DeploymentFreeze(freeze));
        assert_eq!(switch_vote, ProtocolVoteMessage::ProofSwitch(switch));
        assert_eq!(freeze_vote.control_key(), DEPLOYMENT_FREEZE_KEY);
        assert_eq!(freeze_vote.control_key(), 0);
        assert_eq!(switch_vote.control_key(), ProofSystem::Varuna.control_key());
        assert_eq!(freeze_vote.consensus_version(), DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION);
        assert_eq!(switch_vote.consensus_version(), PROOF_SWITCH_CONSENSUS_VERSION);
        assert_eq!(
            freeze_vote.literal(),
            "{ aleo_protocol_controls: true, network_id: 0u16, action: 1u8, duration: 28800u32, nonce: 3u64, expires: 1000u32 }"
        );
        assert_eq!(freeze_vote.literal(), freeze.literal());
        assert_eq!(switch_vote.literal(), switch.literal());
        // The fields signed are the fields of the literal as a value.
        let fields = Value::<CurrentNetwork>::from_str(&freeze.literal()).unwrap().to_fields().unwrap();
        assert_eq!(freeze.to_fields::<CurrentNetwork>().unwrap(), fields);
        assert_eq!(freeze_vote.to_fields::<CurrentNetwork>().unwrap(), fields);
        let switch_fields = switch.to_fields::<CurrentNetwork>().unwrap();
        assert_eq!(switch_vote.to_fields::<CurrentNetwork>().unwrap(), switch_fields);
        assert_ne!(fields, switch_fields);
        // A deployment freeze vote has no more fields than a proof switch vote, whose number of
        // fields prices the signature check of an entry.
        for vote in [freeze, freeze_message(u8::MAX, u32::MAX, u64::MAX, u32::MAX), freeze_message(0, 0, 0, 0)] {
            assert!(vote.to_fields::<CurrentNetwork>().unwrap().len() <= ProofSwitchVote::NUM_FIELDS);
        }
    }

    /// A signature made the way `snarkos account sign --message '<literal>'` makes it over a
    /// deployment freeze vote verifies over `to_fields`, and not over a proof switch vote.
    #[test]
    fn test_account_sign_freeze_literal_verifies_over_fields() {
        let rng = &mut TestRng::default();
        let vote = freeze_message(ACTION_THAW, 0, 0, 25_000_000);
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let address = Address::try_from(&key).unwrap();
        // Exactly what `snarkos account sign` does for a non-raw message.
        let fields = Value::<CurrentNetwork>::from_str(&vote.literal()).unwrap().to_fields().unwrap();
        let signature = key.sign(&fields, rng).unwrap();
        assert!(signature.verify(&address, &vote.to_fields().unwrap()));
        let other_vote = FreezeVote { nonce: 1, ..vote };
        assert!(!signature.verify(&address, &other_vote.to_fields().unwrap()));
        let switch = vote_message(ProofSwitchVote::ACTION_ENABLE, 0, 25_000_000);
        assert!(!signature.verify(&address, &switch.to_fields().unwrap()));
    }

    /// A `protocol_vote` transaction that carries a deployment freeze vote round-trips through bytes,
    /// bincode, JSON and its string form. It is four bytes longer than one that carries a proof
    /// switch vote with the same number of entries, and its compute charge is the same. With 64
    /// entries it is 10,673 bytes, and its minimum base fee is 197,549 microcredits.
    #[test]
    fn test_freeze_vote_transaction_round_trips() {
        let rng = &mut TestRng::default();
        let freeze = freeze_message(ACTION_FREEZE, 28_800, 0, 10);
        let switch = vote_message(ProofSwitchVote::ACTION_DISABLE, 0, 10);
        let charge =
            |transaction: &Transaction<CurrentNetwork>| transaction.builtin().unwrap().body.action.compute_charge();
        let cases = [(0, 365, 2_361), (40, 6_805, 119_248), (MAX_PROTOCOL_VOTE_ENTRIES, 10_669, 197_549)];
        for (count, switch_size, base_fee) in cases {
            let (transaction, _) = transaction_of(freeze, count, rng);
            let bytes = transaction.to_bytes_le().unwrap();
            assert_eq!(Transaction::<CurrentNetwork>::from_bytes_le(&bytes).unwrap(), transaction);
            assert_eq!(
                bincode::deserialize::<Transaction<CurrentNetwork>>(&bincode::serialize(&transaction).unwrap())
                    .unwrap(),
                transaction
            );
            let json = serde_json::to_string(&transaction).unwrap();
            assert_eq!(serde_json::from_str::<Transaction<CurrentNetwork>>(&json).unwrap(), transaction);
            assert_eq!(Transaction::<CurrentNetwork>::from_str(&transaction.to_string()).unwrap(), transaction);
            let signed = transaction.builtin().unwrap();
            assert_eq!(signed.body.function_name(), "protocol_vote");
            assert_eq!(signed.body.action.tag(), PROTOCOL_VOTE_TAG);
            assert_eq!(signed.body.action.consensus_version(), DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION);
            let Some(vote) = transaction.protocol_vote() else { panic!("not a protocol vote") };
            assert_eq!(vote.vote, ProtocolVoteMessage::DeploymentFreeze(freeze));
            assert_eq!(vote.entries.len(), count);

            // A proof switch vote with as many entries is four bytes shorter, and has the same compute charge.
            let (other, _) = transaction_of(switch, count, rng);
            assert_eq!(other.to_bytes_le().unwrap().len(), switch_size);
            assert_eq!(bytes.len(), switch_size + 4);
            assert_eq!(charge(&transaction), charge(&other));
            // The minimum base fee follows the size.
            assert_eq!(signed.body.header.base_fee, base_fee);
            assert_eq!(signed.body.minimum_base_fee().unwrap(), base_fee);
        }
    }

    /// A deployment freeze vote travels under control key `0` in bytes, and as its members, without
    /// a `system`, in JSON. A vote with the members of both messages, or without a member, is refused;
    /// one with neither a `system` nor a `duration` is refused as an unknown vote.
    #[test]
    fn test_freeze_vote_encoding() {
        let rng = &mut TestRng::default();
        let freeze = freeze_message(ACTION_FREEZE, 28_800, 5, 10);
        let (transaction, _) = transaction_of(freeze, 2, rng);
        let body = &transaction.builtin().unwrap().body;

        // The control key follows the body version, the network, the genesis hash, the tag and the
        // network ID of the vote. The action and the duration follow it.
        let key_offset = 1 + 2 + 32 + 1 + 2;
        let bytes = body.to_bytes_le().unwrap();
        assert_eq!(bytes[key_offset], DEPLOYMENT_FREEZE_KEY);
        assert_eq!(bytes[key_offset + 1], ACTION_FREEZE);
        assert_eq!(bytes[key_offset + 2..key_offset + 6], 28_800u32.to_le_bytes());
        assert_eq!(BuiltinBody::<CurrentNetwork>::from_bytes_le(&bytes).unwrap(), *body);
        // Under the control key of a proof system the members are four bytes shorter, so the bytes do not parse.
        let mut switch_key = bytes.clone();
        switch_key[key_offset] = ProofSystem::Varuna.control_key();
        assert!(BuiltinBody::<CurrentNetwork>::from_bytes_le(&switch_key).is_err());

        // JSON and the string form carry the members of the message.
        let json = serde_json::to_value(&transaction).unwrap();
        assert_eq!(
            json["builtin"]["body"]["vote"],
            serde_json::json!({ "network_id": 0, "action": 1, "duration": 28_800, "nonce": 5, "expires": 10 })
        );
        assert!(transaction.to_string().contains("\"duration\":28800"));
        assert_eq!(serde_json::from_value::<Transaction<CurrentNetwork>>(json.clone()).unwrap(), transaction);
        // A vote that also names a system is read as a proof switch vote, which has no duration.
        let mut both = json.clone();
        both["builtin"]["body"]["vote"]["system"] = serde_json::json!("varuna");
        assert!(serde_json::from_value::<Transaction<CurrentNetwork>>(both).is_err());
        for member in ["network_id", "action", "duration", "nonce", "expires"] {
            let mut missing = json.clone();
            missing["builtin"]["body"]["vote"].as_object_mut().unwrap().remove(member);
            let error = serde_json::from_value::<Transaction<CurrentNetwork>>(missing).unwrap_err().to_string();
            // A vote with neither a `system` nor a `duration` is the message of no control.
            assert_eq!(error.contains("Unknown protocol vote"), member == "duration", "{member}: {error}");
        }
        let mut extra = json.clone();
        extra["builtin"]["body"]["vote"]["control"] = serde_json::json!(0);
        assert!(serde_json::from_value::<Transaction<CurrentNetwork>>(extra).is_err());
    }
}
