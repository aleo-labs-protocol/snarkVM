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

use sha2::{Digest, Sha256};

use snarkvm_console_account::{
    Address,
    FromBytes,
    LongBech32m,
    P521SigningKey,
    Result,
    TAddress,
    TestRng,
    ToBytes,
    ZAddress,
    ZViewKey,
    bech32,
    p521_builtin_public_key,
};
use snarkvm_console_network::MainnetV0;

const ML_DSA: &[u8; 1952] = include_bytes!("fixtures/ml-dsa-65-case-26.pk");

#[test]
fn v1_spend_hashes_and_view_rotation() -> Result<()> {
    let view = ZViewKey::from_legacy_seed(&[3; 64]);
    let public = view.public_key();
    let ml = ZAddress::from_ml_dsa_65_public_key(ML_DSA, &public, view.serial_commitment()?)?;
    let mut one = [0; 66];
    one[65] = 1;
    let key = P521SigningKey::from_slice(&one)?;
    let p521 = ZAddress::from_p521_public_key(&p521_builtin_public_key(&key), &public, view.serial_commitment()?)?;
    // Independent BLAKE2b-512 vectors for ACVP case 26 and the SEC 2 generator.
    assert_eq!(
        hex::encode(ml.spend_public_key()),
        "d3f4586506bf447a5237b39cf786d5e8c4b262ae0e81f23fb9f8504c1422b3e1f6e191c0d596607ee488581d32f8284eb3861d5d26f2564ad14b095a005a2710"
    );
    assert_eq!(
        hex::encode(p521.spend_public_key()),
        "6dc7a66d1e46236ff5de1837cd95aef90343a6c37b1fc5a5c0eab77fc649425ea435e01b810db28110d7e8242d9b6a509a21bb3c7c8dcea8ecdb305844358784"
    );
    use snarkvm_console_account::KemBinding;
    assert_eq!(ml.kem_binding(), p521.kem_binding());
    for (binding, receive, ml_id, p521_id) in [
        (
            KemBinding::NONE,
            "21f9d518869500a94de9c74b6b84b101d9bf37be852ec0012914603d486a7898396c4af7460fb13e2bd70ce69dee6d76227c95efd91c4d404426c75164f9370d",
            "01582c1e9d155dc5731197d32057bdfe48915ddeb06f62f3a133744a66d4a18fd754448f07a955e46b170a51202aae0fa5c0921f673a8e4aaa32c1e236cf3bcb80",
            "01cb874200a5b3c9a3fd7c59a8e71ec14617a6c6da66f7d5467c95cdb09c1ae91a41e7f168448a4b654524f59a27153be78fae73fa282c5f5191d5ebda129925c4",
        ),
        (
            KemBinding::public_only([9; 64]),
            "b320020cc1fb9a8fb17d5b525077f1f5b616d85ea8aa5ff47ceb3a5322b4c8d3150ec8bfa6940657eb4a15dd50d2863f59e04f92b4e767885aac54f02fb4dd46",
            "019ef23727d17d3cc5b4d761807817573cdfe959b5de960cfea28ad9635f234f873cb6b5b26c6d907b70eabf9205be335ee2bacec442581896835cc86127c1c724",
            "01a3cb11ba84844934bee34b66b2401af967553c2a0b68ed6d65e1f7d18d0ea78b6c11d8902d9e4242099fd44a270c6e91aedd8827a7bc3042f19978ca8edab817",
        ),
        (
            ml.kem_binding(),
            "6709c950c3d25fd51e03f953570e2dcb780872195f4312042f51835fce8292c5eb62a3f89c6ef5ce9520e02ab6b090e15c357ec2f42522a07bbb1674fc1926bd",
            "0195c76eeced3983fc5103d16adf6bd3f9feb6f7d82aae07a134e465db419e5d1bed03440d959c9293e894727d9a0a4ad5d73016127e6eacae96b64851b8f69633",
            "016a8d5b144dead8f393df1c55af949cb17082173536e9b0ee6a277622efc7e8b4680c374928c7bf415ea255eb241996e5da91a76654bee0cdb604f8dbee6da8fa",
        ),
    ] {
        assert_eq!(hex::encode(binding.as_bytes()), receive);
        for (long, expected) in [(&ml, ml_id), (&p521, p521_id)] {
            let identity = TAddress::from_spend(long.spend_public_key(), binding);
            assert_eq!(hex::encode(identity.as_bytes()), expected);
            if binding == long.kem_binding() {
                assert_eq!(identity, long.identity());
            }
        }
    }
    assert_eq!(ml.view_public_key(), &public);
    let new_view = ZViewKey::generate(&mut TestRng::fixed(45));
    let seed = new_view.to_seed()?;
    let restored = ZViewKey::from_seed(&seed);
    assert_eq!(new_view.public_key(), restored.public_key());
    let rotated = ZAddress::from_ml_dsa_65_public_key(ML_DSA, &restored.public_key(), restored.serial_commitment()?)?;
    assert_ne!(rotated, ml);
    assert_ne!(rotated.identity(), ml.identity());
    assert_eq!(rotated.spend_public_key(), ml.spend_public_key());
    assert!(ZAddress::from_ml_dsa_65_public_key(&ML_DSA[1..], &public, view.serial_commitment()?).is_err());
    assert!(ZAddress::from_p521_public_key(&[2; 66], &public, view.serial_commitment()?).is_err());
    assert!(ZAddress::from_p521_public_key(&[0; 67], &public, view.serial_commitment()?).is_err());
    assert!(ZAddress::from_ml_dsa_65_public_key(ML_DSA, &[0xff; 1184], view.serial_commitment()?).is_err());
    Ok(())
}

#[test]
fn v1_address_wire_and_text() -> Result<()> {
    let view = ZViewKey::from_legacy_seed(&[3; 64]);
    let address = ZAddress::from_ml_dsa_65_public_key(ML_DSA, &view.public_key(), view.serial_commitment()?)?;
    assert_eq!(
        hex::encode(view.serial_commitment()?),
        "a4778d7b70e1d9ccadeff738c8f2f31dd73de2c3899214e953f06b8e1b613de29b4dda569173e3f9da641463d13b4b0c8a528b64489898ca4f553c0846824f53"
    );
    let raw = address.to_bytes_le()?;
    assert_eq!(raw.len(), 1378);
    assert_eq!(raw[0], 1);
    assert_eq!(&raw[..65], address.identity().as_bytes());
    assert_eq!(&address.to_string()[..109], &address.identity().to_string()[..109]);
    assert_ne!(address.identity(), TAddress::from_ml_dsa_65_public_key(ML_DSA)?);
    assert_eq!(&raw[65..129], address.spend_public_key());
    assert_eq!(raw[129], 1);
    let mut public_only = raw.clone();
    public_only[129] = 0;
    assert!(ZAddress::from_bytes_le(&public_only).is_err());
    let mut invalid = view.public_key();
    invalid[0] = 1;
    invalid[1] = (invalid[1] & 0xf0) | 0x0d;
    assert!(ZAddress::from_ml_dsa_65_public_key(ML_DSA, &invalid, view.serial_commitment()?).is_err());
    assert_eq!(&raw[130..194], &view.serial_commitment()?);
    assert_eq!(&raw[194..], view.public_key());
    assert_eq!(ZAddress::from_bytes_le(&raw)?, address);
    assert_eq!(bincode::serialize(&address)?, raw);
    assert_eq!(bincode::deserialize::<ZAddress>(&raw)?, address);
    let text = address.to_string();
    assert_eq!(text.len(), 2216);
    assert!(text.starts_with("aleo1"));
    // Fixed digest of the complete v1 Bech32m text.
    assert_eq!(
        hex::encode(Sha256::digest(text.as_bytes())),
        "478b1edb31b6e835eb1c99b7ef8daac4807442006a8e37d32229e2106c2c42f3"
    );
    assert_eq!(text.parse::<ZAddress>()?, address);
    assert!(text.to_ascii_uppercase().parse::<ZAddress>().is_err());
    assert_eq!(serde_json::to_value(&address)?, text);
    assert_eq!(serde_json::from_value::<ZAddress>(serde_json::json!(text))?, address);
    assert!(text.parse::<TAddress>().is_err());
    assert!(text.parse::<Address<MainnetV0>>().is_err());
    assert!(TAddress::from_ml_dsa_65_public_key(ML_DSA)?.to_string().parse::<ZAddress>().is_err());
    let mut framed = raw.clone();
    framed.push(0xaa);
    let mut stream = framed.as_slice();
    assert_eq!(ZAddress::read_le(&mut stream)?, address);
    assert_eq!(stream, [0xaa]);
    for bytes in [&raw[..1377], &framed] {
        assert!(ZAddress::from_bytes_le(bytes).is_err());
        assert!(ZAddress::from_bytes_le_unchecked(bytes).is_err());
    }
    for offset in [0, 1, 65, 129, 130, 162, 194, 1377] {
        let mut malformed = raw.clone();
        malformed[offset] ^= 0xff;
        if offset == 194 {
            malformed[195] = 0xff;
        }
        let invalid = bech32::encode::<LongBech32m>(bech32::Hrp::parse("aleo")?, &malformed)?;
        assert!(invalid.parse::<ZAddress>().is_err());
        assert!(ZAddress::from_bytes_le(&malformed).is_err());
        assert!(bincode::deserialize::<ZAddress>(&malformed).is_err());
    }
    for invalid in [
        text.replacen("aleo", "Aleo", 1),
        text.replacen("aleo1q", "aleo1p", 1),
        text[..2215].to_string(),
        format!("{text}q"),
        bech32::encode::<LongBech32m>(bech32::Hrp::parse("aleot")?, &raw)?,
    ] {
        assert!(invalid.parse::<ZAddress>().is_err());
        assert!(serde_json::from_value::<ZAddress>(serde_json::json!(invalid)).is_err());
    }
    Ok(())
}

#[test]
fn signatures_authenticate_the_encryption_commitment() -> Result<()> {
    use snarkvm_console_account::{IdentitySignature, KemBinding, MlDsa65SigningKey, ZSigningKey};
    let view = ZViewKey::from_seed(&[3; 64]);
    let rotated = ZViewKey::from_seed(&[4; 64]);
    let ml = MlDsa65SigningKey::from_seed(&[5; 32]);
    let ec = P521SigningKey::from_slice(&[7; 65])?;
    for key in [ZSigningKey::MlDsa65(&ml), ZSigningKey::P521(&ec)] {
        let long = key.address(&view)?;
        let signer = long.identity();
        let message = b"vote message";
        let sig = IdentitySignature::sign_vote(key, long.kem_binding(), message)?;
        assert_eq!(sig.to_string().parse::<IdentitySignature>()?, sig);
        assert!(sig.verify_vote(signer, message));
        assert!(!sig.verify_vote(signer, b"other"));
        assert!(!sig.verify_vote(key.address(&rotated)?.identity(), message));
        assert!(sig.verify_builtin(signer, message).is_err());
        let mut bytes = sig.to_bytes_le()?;
        let offset = if sig.is_ml_dsa_65() { 1953 } else { 68 };
        bytes[offset + 1] ^= 1;
        let changed = IdentitySignature::from_bytes_le(&bytes)?;
        assert!(!changed.verify_vote(changed.identity(), message));
        for scheme in [0, 3, 127, 128, 255] {
            bytes[0] = scheme;
            assert!(IdentitySignature::from_bytes_le(&bytes).is_err());
        }
        let public = IdentitySignature::sign_vote(key, KemBinding::NONE, message)?;
        assert_ne!(public.identity(), signer);
        assert!(public.verify_vote(public.identity(), message));
    }
    Ok(())
}

#[test]
fn independent_serial_keys_and_public_tags() -> Result<()> {
    use snarkvm_console_account::{IdentitySignature, KemBinding, MlDsa65SigningKey, ZSigningKey};
    let ml = MlDsa65SigningKey::from_seed(&[42; 32]);
    let signer = ZSigningKey::MlDsa65(&ml);
    let base = ZViewKey::from_seed(&[3; 64]);
    assert_eq!(
        hex::encode(base.serial_commitment()?),
        "87caf72bacf874903c89beef6435ce7a21eb99fdcb4c727a9e8c8263e912a0548122487fc0f60365ff92b32a4d52c290a229956ebc347f72342c5dcaf2b834bc"
    );
    assert_ne!(base.serial_commitment()?, ZViewKey::from_legacy_seed(&[3; 64]).serial_commitment()?);
    let other = ZViewKey::from_seed(&[3; 64]).with_serial_key(&[4; 64]);
    assert_eq!(base.public_key(), other.public_key());
    assert_ne!(base.serial_commitment()?, other.serial_commitment()?);
    assert_ne!(signer.address(&base)?.identity(), signer.address(&other)?.identity());
    assert_eq!(KemBinding::public_only([0; 64]), KemBinding::NONE);
    let tag = KemBinding::public_only([9; 64]);
    assert_ne!(tag, KemBinding::NONE);
    assert_eq!(KemBinding::from_bytes_le(tag.as_bytes())?, tag);
    let a = IdentitySignature::sign_builtin(signer, tag, b"message")?;
    let b = IdentitySignature::sign_builtin(signer, KemBinding::NONE, b"message")?;
    assert_ne!(a.identity(), b.identity());
    assert_eq!(
        a.identity().to_string(),
        "aleo1qyexxtwuqlz9qx5z805fqjyd8enqug27q2zlskpvnvnmhnaq0ngmhuhdm4ahaj3y3xylv6dcjy70yxfs45pvvh0stzl62qn3k2ccg6qxgh73k7"
    );
    assert_eq!(
        signer.address(&other)?.identity().to_string(),
        "aleo1qxtpld7vfs0tcncsxe6rcr7k38ssxk47m8cla6py3wfhkyv7ynzt99qml4s8wg0p68um8dzcs666qn73e7s59lcx9ucdv698z2dmleyecs07vh"
    );
    let mut altered = a.to_bytes_le()?;
    altered[1953..2017].copy_from_slice(KemBinding::NONE.as_bytes());
    let switched = IdentitySignature::from_bytes_le(&altered)?;
    assert!(switched.verify_builtin(b.identity(), b"message").is_err());
    Ok(())
}
