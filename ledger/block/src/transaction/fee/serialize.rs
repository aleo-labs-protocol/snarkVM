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
use crate::transaction::serialize::{LEGACY_ANCHOR_KEY, take_anchor_from_value};

impl<N: Network> Serialize for Fee<N> {
    /// Serializes the fee into string or bytes.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                let mut fee = serializer.serialize_struct("Fee", 2 + self.proof.is_some() as usize)?;
                fee.serialize_field("transition", &self.transition)?;
                // Readers that predate the key `anchor` parse only `global_state_root`.
                fee.serialize_field(LEGACY_ANCHOR_KEY, &self.anchor)?;
                if let Some(proof) = &self.proof {
                    fee.serialize_field("proof", proof)?;
                }
                fee.end()
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for Fee<N> {
    /// Deserializes the fee from a string or bytes.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                // Parse the fee from a string into a value.
                let mut fee = serde_json::Value::deserialize(deserializer)?;
                // Retrieve the transitions.
                let transition = DeserializeExt::take_from_value::<D>(&mut fee, "transition")?;
                // Retrieve the anchor.
                let anchor = take_anchor_from_value::<D, N>(&mut fee)?;
                // Retrieve the proof.
                let proof = serde_json::from_value(fee.get_mut("proof").unwrap_or(&mut serde_json::Value::Null).take())
                    .map_err(de::Error::custom)?;
                // Recover the fee.
                Self::from(transition, anchor, proof).map_err(de::Error::custom)
            }
            false => FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "fee"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    /// The JSON of the fee of the first transaction of the shipped `MainnetV0` genesis block, as written before the
    /// anchor field had its name.
    const PINNED_JSON: &str = r#"{"transition":{"id":"au1uxjvt23raukg4xa4ss49sw7wkl26qd8c88ff7v3xpnh6me0qzy9qpajar3","program":"credits.aleo","function":"fee_public","inputs":[{"type":"public","id":"1468829800310050669065192301567799494096777171957551855040569068472642150802field","value":"26439u64"},{"type":"public","id":"6612682536585514124387122265046576780061896310722105720896149866752078712434field","value":"0u64"},{"type":"public","id":"5306452485121984406862366828701162073587787169840013662058429347126583357930field","value":"4833964957435117911449315062303566154268238941707963815694930889750386793497field"}],"outputs":[{"type":"future","id":"6735606683654545955854658364759526969810558926263156698353586555753430114278field","value":"{\n  program_id: credits.aleo,\n  function_name: fee_public,\n  arguments: [\n    aleo176kj4y74n3ls24erc848e8wf3kf3vhwh6yp64qcuw93z469payqs38anfg,\n    26439u64\n  ]\n}"}],"tpk":"3200212204653230049064379822080590312341173059243402775962074874287340627711group","tcm":"5900839810320063256234269761302930762384711112855631081268843229066390867813field","scm":"7734641516788167789229208130276801155426202313005540330503484676536572647364field"},"global_state_root":"sr1ekees06ce437zyrpy3xryal7wpfsw2zlsvwrr0rrfv3ywc8ehcrs6mjr2t","proof":"proof1qyqsqqqqqqqqqqqpqqqqqqqqqqq880jlzap00959c8c0e8hyzuv96clslls3vqz47mky8c8q58zyjr7s8qxj7l6sf4a8mmavndg8mqcqq8n09r0uu4484y8uv8ka9fy072d9weddzn4qyu0rvfn46wg2jdwmxt3jcpz5wg446h0u7szyljan0qpkfmdgj28vkj0qd677au398mgqmrmpkq4duhklcquxl94crlxc7jffahasg9qh8qsevec7gsmph7qxmwlhy7hnpuddk5pdrss4ly9cmtwwfsq96t9grfl06j3kt726scz9ezfgvskzkcua62un07l5gu5pxlgdj3dhlh0nwajd3qds2h7epe8kfwj48kjshx76633amrpz2guqcw64vt6aay30sjzglyt0sk5sqt7ss6zd9pctnjhltyjfn4xvgt45tn2lfp0saswc658780cwpnqdjq748gp9ck8n9v89mx5h9kq3q8l2uj7n4vcxkfmk5fzwjyk73fgj9umnhupqlr4fe88rg3z3avw3s0u58jqg3sfvam6slgtmttnp8qzdgxf20ru8gdeqqrmj8lplpjxnklxzh2n0ay7tlqme3z8musqkzn9hujgjhgv6a98qc5fe4usp2xqef9vgtmjsgzj30u8aefzfyvgpha4gjtk53qmna55xqnk5yq0vd5wtqvrn6y9ll4hnn5xhdmhtxagplnntupk677857l56chkcs2x0qrgtzck9xfazt0yw3uteshp95upejukwujj256c2eash7vwuepyy2n4c9d3tgl30lxcw7pwmu3ffcrhy7dye3x0j363lkka2jedpcyf9kwmx768hty9wandatrp9dzp4qpcnprceew9ttqd8z4cac25ncqw6pcqnv0tt6q2na5szz4xxgvqs228au7w9luc6curpa75gzyps43ah52y3fd00rfay5n7svp8gr5qdx7x74d9lj8aadq2xtg9juycpgjq7fhht6tfc3cw6mdl9gv3zv5xdchgeghxygg49wh9p22haaqawere4xn2syjg6gknzd7se35z5czzxqzh2tq8ue5tedmj966uxqea2ma77e27j5phv2pq40d3qv9vgptfu394qpd3regav8qwe4az8npe8pf8tnrky7wts3zfv4g5zwpxpyta6l98q5y2vftv5gmt5y203mjncyg93cw4eunwh75uq3nuzczqdqvqqqqqqqqqqp237q65knyxn4rvnzwcn6ekxn6lz4rdfw9nlrppauh8r65fv66fduzjfza6tlvk2m7whvaryzpl8sqqdxswvdqmc3cxms34a3fxkr8re7vnv2estv6z3an8tj6mqkmwl542m5y6akpejr02dhtxlcdscjpvqq8ydexn7z0z7s9uml68h657mmqyx0xrlh5euektf48e5saxxq4q3zvjyprmnyfq6g6na0qhgnqqe5tu5ynxydn8ks94yvksu4da2u8dhgxvg5m6nrv8jhuntv26zy02dsyqq7nhe9y"}"#;

    /// Returns the fee of the first transaction of the shipped genesis block, if this build decodes it.
    fn shipped_fee() -> Option<Fee<CurrentNetwork>> {
        let block = crate::test_helpers::shipped_genesis_block()?;
        let transaction = block.transactions().iter().next().unwrap().deref().clone();
        Some(transaction.fee_transition().unwrap())
    }

    #[test]
    fn test_serde_json_pinned() -> Result<()> {
        // The pinned JSON parses and serializes back to the same string.
        let candidate = Fee::<CurrentNetwork>::from_str(PINNED_JSON)?;
        assert_eq!(serde_json::to_string(&candidate)?, PINNED_JSON);
        assert_eq!(candidate.to_string(), PINNED_JSON);

        // It is the fee of the shipped genesis block, whose bytes are pinned.
        if let Some(expected) = shipped_fee() {
            assert_eq!(candidate, expected);
            let expected_bytes = expected.to_bytes_le()?;
            assert_eq!(candidate.to_bytes_le()?, expected_bytes);
            assert_eq!(Fee::<CurrentNetwork>::read_le(&expected_bytes[..])?.to_bytes_le()?, expected_bytes);
        }
        Ok(())
    }

    #[test]
    fn test_serde_json_anchor_keys() -> Result<()> {
        let expected = Fee::<CurrentNetwork>::from_str(PINNED_JSON)?;
        let mut value: serde_json::Value = serde_json::from_str(PINNED_JSON)?;
        let anchor = value.as_object_mut().unwrap().remove("global_state_root").unwrap();

        // The anchor reads under the key `anchor`, and writes under the key `global_state_root`.
        let mut with_anchor = value.clone();
        with_anchor.as_object_mut().unwrap().insert("anchor".to_string(), anchor.clone());
        let candidate: Fee<CurrentNetwork> = serde_json::from_value(with_anchor)?;
        assert_eq!(candidate, expected);
        assert_eq!(candidate.anchor().to_string(), anchor.as_str().unwrap());
        assert_eq!(serde_json::to_string(&candidate)?, PINNED_JSON);

        // An object with both keys is rejected, even if they agree.
        let mut with_both = value.clone();
        with_both.as_object_mut().unwrap().insert("anchor".to_string(), anchor.clone());
        with_both.as_object_mut().unwrap().insert("global_state_root".to_string(), anchor);
        assert!(serde_json::from_value::<Fee<CurrentNetwork>>(with_both).is_err());

        // An object with neither key is rejected.
        assert!(serde_json::from_value::<Fee<CurrentNetwork>>(value).is_err());
        Ok(())
    }

    #[test]
    fn test_serde_json() -> Result<()> {
        let rng = &mut TestRng::default();

        // Sample the private fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng);

        // Serialize
        let expected_string = &expected.to_string();
        let candidate_string = serde_json::to_string(&expected)?;
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Deserialize
        assert_eq!(expected, Fee::from_str(expected_string)?);
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Sample the public fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);

        // Serialize
        let expected_string = &expected.to_string();
        let candidate_string = serde_json::to_string(&expected)?;
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Deserialize
        assert_eq!(expected, Fee::from_str(expected_string)?);
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        Ok(())
    }

    #[test]
    fn test_bincode() -> Result<()> {
        let rng = &mut TestRng::default();

        // Sample the private fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng);

        // Serialize
        let expected_bytes = expected.to_bytes_le()?;
        let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
        assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

        // Deserialize
        assert_eq!(expected, Fee::read_le(&expected_bytes[..])?);
        assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);

        // Sample the public fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);

        // Serialize
        let expected_bytes = expected.to_bytes_le()?;
        let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
        assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

        // Deserialize
        assert_eq!(expected, Fee::read_le(&expected_bytes[..])?);
        assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);

        Ok(())
    }
}
