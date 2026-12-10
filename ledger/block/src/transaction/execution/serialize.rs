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

impl<N: Network> Serialize for Execution<N> {
    /// Serializes the execution into string or bytes.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                let mut execution = serializer.serialize_struct("Execution", 2 + self.proof.is_some() as usize)?;
                execution
                    .serialize_field("transitions", &self.transitions.values().collect::<Vec<&Transition<N>>>())?;
                // Readers that predate the key `anchor` parse only `global_state_root`.
                execution.serialize_field(LEGACY_ANCHOR_KEY, &self.anchor)?;
                if let Some(proof) = &self.proof {
                    execution.serialize_field("proof", proof)?;
                }
                execution.end()
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for Execution<N> {
    /// Deserializes the execution from a string or bytes.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                // Parse the execution from a string into a value.
                let mut execution = serde_json::Value::deserialize(deserializer)?;
                // Retrieve the transitions.
                let transitions: Vec<_> = DeserializeExt::take_from_value::<D>(&mut execution, "transitions")?;
                // Retrieve the anchor.
                let anchor = take_anchor_from_value::<D, N>(&mut execution)?;
                // Retrieve the proof.
                let proof =
                    serde_json::from_value(execution.get_mut("proof").unwrap_or(&mut serde_json::Value::Null).take())
                        .map_err(de::Error::custom)?;
                // Recover the execution.
                Self::from(transitions.into_iter(), anchor, proof).map_err(de::Error::custom)
            }
            false => FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "execution"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    /// The JSON of the execution of the first transaction of the shipped `MainnetV0` genesis block, as written before the
    /// anchor field had its name.
    const PINNED_JSON: &str = r#"{"transitions":[{"id":"au1etcd2fyae6v5wx4ls7dr0evthehv4cxuah7remcut5hlnjf48spqpc03vt","program":"credits.aleo","function":"transfer_public_to_private","inputs":[{"type":"private","id":"3726580324835047844610467249997466676191531357398710913874543895795966539081field","value":"ciphertext1qgqvg9u5mz8d8f9lju5urf5wkeppukg2zrmfmnrkwmvmmrhezf7vspyhgmcxa9w8yy85p0ner2493lcsm5y4yc9h0mwexlvwksf3yegtqqgzzcaj"},{"type":"public","id":"7838885689957553054581339274618074624446159853124016413622984664198832750053field","value":"1250000u64"}],"outputs":[{"type":"record","id":"2980260824382367089472695215221920780433204434112626301212361888499504860333field","checksum":"684109156431559501174933664332430724445703561014736669659830848896351161869field","value":"record1qyqsp8hrzpn73z30jf49q8sg7nmjcznpcp4745h6r96kx03s8pfc0ccgqyxx66trwfhkxun9v35hguerqqpqzqxusm9wcewmemfxa7ycrqfkud7qydsf0m06cvm9yh8wmp5x23q6pcm9x5gg48ykwmgwcs6zvv4pcjps3km6gycu2jcnfjz5gfgycffsvg5hj2g"},{"type":"future","id":"3579029673085667770807591285379955086337017758781823160255797525090478886793field","value":"{\n  program_id: credits.aleo,\n  function_name: transfer_public_to_private,\n  arguments: [\n    aleo176kj4y74n3ls24erc848e8wf3kf3vhwh6yp64qcuw93z469payqs38anfg,\n    1250000u64\n  ]\n}"}],"tpk":"6246348133341270574411187883162078914816115006306430473401564001567714481889group","tcm":"6764444138107553003530087077302408042128424723440841158392346441165155360112field","scm":"2291100204863069556305239294963332315069453201394992638806502888226313003443field"}],"global_state_root":"sr1ekees06ce437zyrpy3xryal7wpfsw2zlsvwrr0rrfv3ywc8ehcrs6mjr2t","proof":"proof1qyqsqqqqqqqqqqqpqqqqqqqqqqqp7wjcragkgqq44pudnc9zgzmarxht9ja0urrwr8skas794xs6uwy8wstvulymnh7umw9hpyyjugvqqy3euvdhfvpmjzcvhaysa6gsem4d8uwwp8l6a9sepmq6fe0jhzpzjz75e34eeslmajmrqrcrg7nfeqygvgpzna8dj0wrd4kt0lys3cepy72p7ffms6zhhuymynmd90uunns3tdv8gurm7qtpgwmszcpt0jqx2kweswkcwyftut3sslln20uauldphh0jw6tdyhkgux6fpnm6h6t63vrsduppw7huy8g3qpwuecuqv5krnrghehez9c7k89rezm8yh03uhl9kcca7z7wszz8rltrmz2nlfpts9xpju97psec49jmj8vxsqmszkap064jjl887uts9h03lsfz3gyqzhmr6hpuhmd640urmtnk6s6rs2n03rg7spqf7m3qr3042q9v0w3w8sarwkn0w4q77wnsyrshxmsav7ldwczlphs388xlkztycw3tql5fnr54xdkjyu5uzv6x35qqnstqxcuh9nr877g5qw62zm3qh6j3upec69ee8vvwzdk0n3hnv2auddr356qscc0puseztu4r49vqra0dhmfdfuj9a9u0taa3tlqj32ykm40qksdwnrg3t2lvmnlnt5ndzhkrvj4knfdn0j904texevzypvzkqe58nz72e8z6ld53tdsfvpu0647m589vm6s6qqvkzr2nq6uz3fwu4ef57vq63jtt7qwx3rtsf05m5l0e4mxfrtemhnvkfppprqqyfqvekj0jqkfg4aes7x5nq0cg23gqa9fj4ldw430rw5kfey287qrufulq64alr9csrd077y9e2hgxdn009udqxuafzeejv6s8pkjzqddczv6vqcfmhlh0mwcacnqjy23xreuca00snfsgeqhw6ed3emqq0aztmsaa8zuxgl745u7s25tja0ehlh93e0my02zu2wsgvyhgkfyqyxjauuzj2c06vvp4x03ksdx5kudmardnddtyuw5v6d7ddnt4yxrmvf5alfaavtln9vk8x7cpkqh9tk3snaj7hzqf2ccyqrq2z9agazg6g8t503twl3tz5pm5aqyy64zufwzerm8du9wfhrenhqsn7lmlqyat9fem7d2lr08c3vtvu7yep4dt28yaylxxpmc49ut6l5ph2crggqvqqqqqqqqqqplkrrxfawg83fpmdch7ft4w6fnlndgsgnzue0k0lemye9ml7d2ljc4xwp3jy9w8ztfmh3ejlpscyqqqq5xf08npenthf2crrt53z6d5ws8dfs2yvmf6gk5u4x2rzdraqa0na2yr9smylhrtaez3j4ykhxtcqq8j9w9mrzuq5l3r5wh3ud8u2lshtfvel2jpf5v2tdjp0ju0nvf2prk9asx8pm0hmvaxe7sg9w6c4622at086d7lr6sc0sqafpd3cvrfpk3flncavsj9kr4sxpgrvp924qqqq8w9f3c"}"#;

    /// Returns the execution of the first transaction of the shipped genesis block, if this build decodes it.
    fn shipped_execution() -> Option<Execution<CurrentNetwork>> {
        let block = crate::test_helpers::shipped_genesis_block()?;
        let transaction = block.transactions().iter().next().unwrap().deref().clone();
        match transaction {
            Transaction::Execute(_, _, execution, _) => Some(*execution),
            _ => panic!("The first genesis transaction is an execution"),
        }
    }

    #[test]
    fn test_serde_json_pinned() -> Result<()> {
        // The pinned JSON parses and serializes back to the same string.
        let candidate = Execution::<CurrentNetwork>::from_str(PINNED_JSON)?;
        assert_eq!(serde_json::to_string(&candidate)?, PINNED_JSON);
        assert_eq!(candidate.to_string(), PINNED_JSON);

        // It is the execution of the shipped genesis block, whose bytes are pinned.
        if let Some(expected) = shipped_execution() {
            assert_eq!(candidate, expected);
            let expected_bytes = expected.to_bytes_le()?;
            assert_eq!(candidate.to_bytes_le()?, expected_bytes);
            assert_eq!(Execution::<CurrentNetwork>::read_le(&expected_bytes[..])?.to_bytes_le()?, expected_bytes);
        }
        Ok(())
    }

    #[test]
    fn test_serde_json_anchor_keys() -> Result<()> {
        let expected = Execution::<CurrentNetwork>::from_str(PINNED_JSON)?;
        let mut value: serde_json::Value = serde_json::from_str(PINNED_JSON)?;
        let anchor = value.as_object_mut().unwrap().remove("global_state_root").unwrap();

        // The anchor reads under the key `anchor`, and writes under the key `global_state_root`.
        let mut with_anchor = value.clone();
        with_anchor.as_object_mut().unwrap().insert("anchor".to_string(), anchor.clone());
        let candidate: Execution<CurrentNetwork> = serde_json::from_value(with_anchor)?;
        assert_eq!(candidate, expected);
        assert_eq!(candidate.anchor().to_string(), anchor.as_str().unwrap());
        assert_eq!(serde_json::to_string(&candidate)?, PINNED_JSON);

        // An object with both keys is rejected, even if they agree.
        let mut with_both = value.clone();
        with_both.as_object_mut().unwrap().insert("anchor".to_string(), anchor.clone());
        with_both.as_object_mut().unwrap().insert("global_state_root".to_string(), anchor);
        assert!(serde_json::from_value::<Execution<CurrentNetwork>>(with_both).is_err());

        // An object with neither key is rejected.
        assert!(serde_json::from_value::<Execution<CurrentNetwork>>(value).is_err());
        Ok(())
    }

    #[test]
    fn test_serde_json() -> Result<()> {
        let rng = &mut TestRng::default();

        // Sample the execution.
        let expected = crate::transaction::execution::test_helpers::sample_execution(rng, 0);

        // Serialize
        let expected_string = &expected.to_string();
        let candidate_string = serde_json::to_string(&expected)?;
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Deserialize
        assert_eq!(expected, Execution::from_str(expected_string)?);
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        Ok(())
    }

    #[test]
    fn test_bincode() -> Result<()> {
        let rng = &mut TestRng::default();

        // Sample the execution.
        let expected = crate::transaction::execution::test_helpers::sample_execution(rng, 0);

        // Serialize
        let expected_bytes = expected.to_bytes_le()?;
        let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
        assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

        // Deserialize
        assert_eq!(expected, Execution::read_le(&expected_bytes[..])?);
        assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);

        Ok(())
    }
}
