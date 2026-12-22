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

impl<N: Network> BatchHeader<N> {
    /// Returns the batch ID.
    pub fn to_id(&self) -> Result<Field<N>> {
        Self::compute_batch_id(
            self.author,
            self.round,
            self.timestamp,
            self.committee_id,
            &self.transmission_ids,
            &self.previous_certificate_ids,
        )
    }

    /// Returns the batch digest: the BLAKE2b-512 digest of the preimage of the batch ID, under
    /// `BATCH_DIGEST_PERSONALIZATION`.
    ///
    /// The digest is computed from the fields of the batch header. It does not depend on the batch ID that the
    /// batch header holds, or on the signature.
    pub fn to_digest(&self) -> Result<[u8; 64]> {
        let mut hasher = Blake2b512::new(&BATCH_DIGEST_PERSONALIZATION);
        Self::write_batch_id_preimage(
            &mut hasher,
            self.author,
            self.round,
            self.timestamp,
            self.committee_id,
            &self.transmission_ids,
            &self.previous_certificate_ids,
        )?;
        Ok(hasher.finalize())
    }
}

impl<N: Network> BatchHeader<N> {
    /// Returns the batch ID.
    pub fn compute_batch_id(
        author: Address<N>,
        round: u64,
        timestamp: i64,
        committee_id: Field<N>,
        transmission_ids: &IndexSet<TransmissionID<N>>,
        previous_certificate_ids: &IndexSet<Field<N>>,
    ) -> Result<Field<N>> {
        let mut preimage = Vec::new();
        Self::write_batch_id_preimage(
            &mut preimage,
            author,
            round,
            timestamp,
            committee_id,
            transmission_ids,
            previous_certificate_ids,
        )?;
        // Hash the preimage.
        N::hash_bhp1024(&preimage.to_bits_le())
    }

    /// Writes the preimage of the batch ID to the buffer.
    fn write_batch_id_preimage<W: Write>(
        mut writer: W,
        author: Address<N>,
        round: u64,
        timestamp: i64,
        committee_id: Field<N>,
        transmission_ids: &IndexSet<TransmissionID<N>>,
        previous_certificate_ids: &IndexSet<Field<N>>,
    ) -> Result<()> {
        // Insert the author.
        author.write_le(&mut writer)?;
        // Insert the round number.
        round.write_le(&mut writer)?;
        // Insert the timestamp.
        timestamp.write_le(&mut writer)?;
        // Insert the committee ID.
        committee_id.write_le(&mut writer)?;
        // Insert the number of transmissions.
        u32::try_from(transmission_ids.len())?.write_le(&mut writer)?;
        // Insert the transmission IDs.
        for transmission_id in transmission_ids {
            transmission_id.write_le(&mut writer)?;
        }
        // Insert the number of previous certificate IDs.
        u32::try_from(previous_certificate_ids.len())?.write_le(&mut writer)?;
        // Insert the previous certificate IDs.
        for certificate_id in previous_certificate_ids {
            // Insert the certificate ID.
            certificate_id.write_le(&mut writer)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::{network::MainnetV0, types::Scalar};

    type CurrentNetwork = MainnetV0;

    /// The bytes of a batch header at round 2 with three transmission IDs and two previous certificate IDs,
    /// encoded as hex.
    const PINNED_BATCH_HEADER_HEX: &str = "013f6e5fc69f4ac001448912697fde8177426ef1e49695f32c02e506839bb36a05e39f4cfabb2db4d1ca8cada3d7185398bda6fb847db328b92e12b126a8955b0202000000000000001292d866000000002261cd1b0a685d78f942e283367d503ffa4f06b21e2ba28f92ecd2e561323604030000000001887766554433221100112233445566778899aabbccddeeff02e023afa1c5184ea671ce8e41ea97fb83beb0796c21bed2a77c808b4947ff17047766554433221100efcdab8967452301020040ea15565adc7867ce4b07ce7f7ae018e3506774fa03fe802ef1c09f219349018eb70425f24e428e95e5524e1e940d2f87cabe33a41c94a618580a89344eda099226b6fffdd8ec94bc79c7e3d4994b2f4eed9b6b2fc8dbc8af91952f551c6502f1815e8b041bc31131ad693e851cad956c8bebff30ebabb3e8a6c257231e7c033331797a1f45f18d9c18cfb940bc4fdb6d430f034a1a05ae3ec6ee5665ed820009d14d4a3d01532aa30a09d2e60a75f19f969aa29336791f8dd614e60a885c10";

    /// The batch ID of the batch header in [`PINNED_BATCH_HEADER_HEX`].
    const PINNED_BATCH_ID: &str = "2450089636969396067955088981600546229087589322706620506225145479198339460671field";

    /// The batch digest of the batch header in [`PINNED_BATCH_HEADER_HEX`], encoded as hex.
    const PINNED_BATCH_DIGEST_HEX: &str = "97c545eac6fd2b82ae90bf0a6810031fa66ce9ebdb03b1cfc2d368c1ed87e345c35f4a1501985dcd83007c4a15d3b457fa970f0838d4dd7fb067196fa3f19f26";

    /// Returns the bytes encoded by the hex string `hex`.
    fn decode_hex(hex: &str) -> Vec<u8> {
        // The hex constants in these tests are well-formed, so `unwrap` does not panic.
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    /// Returns the lowercase hex string of the given bytes.
    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Returns the batch header in [`PINNED_BATCH_HEADER_HEX`].
    fn pinned_batch_header() -> BatchHeader<CurrentNetwork> {
        // The pinned bytes encode a valid batch header, so `unwrap` does not panic.
        BatchHeader::read_le(&decode_hex(PINNED_BATCH_HEADER_HEX)[..]).unwrap()
    }

    /// Returns the batch digest of the batch header with the given fields, and with the batch ID and the
    /// signature of `header`.
    fn digest_of(
        header: &BatchHeader<CurrentNetwork>,
        author: Address<CurrentNetwork>,
        round: u64,
        timestamp: i64,
        committee_id: Field<CurrentNetwork>,
        transmission_ids: &[TransmissionID<CurrentNetwork>],
        previous_certificate_ids: &[Field<CurrentNetwork>],
    ) -> Result<[u8; 64]> {
        BatchHeader::from_unchecked(
            author,
            header.batch_id(),
            round,
            timestamp,
            committee_id,
            transmission_ids.iter().copied().collect(),
            previous_certificate_ids.iter().copied().collect(),
            *header.signature(),
        )
        .to_digest()
    }

    #[test]
    fn test_pinned_batch_id() -> Result<()> {
        let header = pinned_batch_header();
        assert_eq!(header.to_bytes_le()?, decode_hex(PINNED_BATCH_HEADER_HEX));
        assert_eq!(header.to_id()?.to_string(), PINNED_BATCH_ID);
        assert_eq!(header.batch_id().to_string(), PINNED_BATCH_ID);
        Ok(())
    }

    #[test]
    fn test_pinned_batch_digest() -> Result<()> {
        let header = pinned_batch_header();
        assert_eq!((header.round(), header.timestamp()), (2, 1_725_469_202));
        assert_eq!((header.transmission_ids().len(), header.previous_certificate_ids().len()), (3, 2));
        assert_eq!(encode_hex(&header.to_digest()?), PINNED_BATCH_DIGEST_HEX);

        // The digest is the BLAKE2b-512 digest of the fields in order, with a `u32` count before each list.
        let mut preimage = Vec::new();
        header.author().write_le(&mut preimage)?;
        preimage.extend_from_slice(&header.round().to_le_bytes());
        preimage.extend_from_slice(&header.timestamp().to_le_bytes());
        header.committee_id().write_le(&mut preimage)?;
        preimage.extend_from_slice(&3u32.to_le_bytes());
        for transmission_id in header.transmission_ids() {
            transmission_id.write_le(&mut preimage)?;
        }
        preimage.extend_from_slice(&2u32.to_le_bytes());
        for certificate_id in header.previous_certificate_ids() {
            certificate_id.write_le(&mut preimage)?;
        }
        assert_eq!(header.to_digest()?, Blake2b512::hash(&preimage, b"AleoBatchDigest0"));

        // The preimage is the preimage of the batch ID.
        assert_eq!(header.to_id()?, CurrentNetwork::hash_bhp1024(&preimage.to_bits_le())?);

        // A check outside of these tests reads these lines, which `--nocapture` shows, to recompute the digest.
        println!("VECTOR batch_header {PINNED_BATCH_HEADER_HEX}");
        println!("VECTOR batch_digest {PINNED_BATCH_DIGEST_HEX}");
        Ok(())
    }

    #[test]
    fn test_batch_digest_binds_each_field() -> Result<()> {
        let rng = &mut TestRng::default();

        let header = pinned_batch_header();
        let (author, round, timestamp, committee_id) =
            (header.author(), header.round(), header.timestamp(), header.committee_id());
        let transmission_ids: Vec<_> = header.transmission_ids().iter().copied().collect();
        let previous_ids: Vec<_> = header.previous_certificate_ids().iter().copied().collect();
        let transmission_id = TransmissionID::Transaction(
            <CurrentNetwork as Network>::TransactionID::from_legacy_field(Field::rand(rng)),
            rng.random(),
        );

        let expected = header.to_digest()?;
        // The control has the digest of the pinned batch header.
        let digest = digest_of(&header, author, round, timestamp, committee_id, &transmission_ids, &previous_ids)?;
        assert_eq!(digest, expected);

        let mut digests = vec![
            // A change to the author, the round, the timestamp or the committee ID.
            digest_of(&header, Address::rand(rng), round, timestamp, committee_id, &transmission_ids, &previous_ids)?,
            digest_of(&header, author, round + 1, timestamp, committee_id, &transmission_ids, &previous_ids)?,
            digest_of(&header, author, round, timestamp + 1, committee_id, &transmission_ids, &previous_ids)?,
            digest_of(&header, author, round, timestamp, Field::rand(rng), &transmission_ids, &previous_ids)?,
        ];
        // A change to one item, a swap of two items, an appended item or a removed item, in each list.
        let mut changed = transmission_ids.clone();
        changed[2] = transmission_id;
        let mut swapped = transmission_ids.clone();
        swapped.swap(0, 2);
        let mut appended = transmission_ids.clone();
        appended.push(transmission_id);
        for transmission_ids in [&changed[..], &swapped[..], &appended[..], &transmission_ids[..2], &[]] {
            digests.push(digest_of(&header, author, round, timestamp, committee_id, transmission_ids, &previous_ids)?);
        }
        let mut changed = previous_ids.clone();
        changed[1] = Field::rand(rng);
        let mut swapped = previous_ids.clone();
        swapped.swap(0, 1);
        let mut appended = previous_ids.clone();
        appended.push(Field::rand(rng));
        for previous_ids in [&changed[..], &swapped[..], &appended[..], &previous_ids[..1], &[]] {
            digests.push(digest_of(&header, author, round, timestamp, committee_id, &transmission_ids, previous_ids)?);
        }

        // Each change gives another digest.
        digests.push(expected);
        for (i, digest) in digests.iter().enumerate() {
            assert!(!digests[i + 1..].contains(digest), "digest {i} is not unique");
        }
        Ok(())
    }

    #[test]
    fn test_batch_digest_does_not_bind_batch_id_or_signature() -> Result<()> {
        let rng = &mut TestRng::default();

        let header = pinned_batch_header();
        let other = BatchHeader::<CurrentNetwork>::from_unchecked(
            header.author(),
            Field::rand(rng),
            header.round(),
            header.timestamp(),
            header.committee_id(),
            header.transmission_ids().clone(),
            header.previous_certificate_ids().clone(),
            Signature::from((Scalar::rand(rng), Scalar::rand(rng), header.signature().compute_key())),
        );
        assert_ne!(other.batch_id(), header.batch_id());
        assert_ne!(other.signature(), header.signature());
        assert_ne!(other.to_bytes_le()?, header.to_bytes_le()?);
        assert_eq!(other.to_digest()?, header.to_digest()?);
        // The batch ID that the batch header holds is not its batch ID.
        assert_eq!(other.to_id()?, header.batch_id());
        Ok(())
    }
}
