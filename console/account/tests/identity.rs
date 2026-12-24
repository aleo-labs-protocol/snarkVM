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
    IdentitySignature,
    IdentitySigningKey,
    MlDsa65SigningKey,
    P521SigningKey,
    ReceiveHash,
    Result,
    ShortIdentity,
    ToBytes,
    bech32,
    p521_builtin_public_key,
};
use snarkvm_console_network::MainnetV0;

const PUBLIC_KEY: &[u8; 1952] = include_bytes!("fixtures/ml-dsa-65-case-26.pk");
const ADDRESS: &str = "aleo1q9vzc85az4wu2uc3jlfjq4aaleyfzhw7kphk9uapxd6y5ek55x8aw4zy3ur6j40ydvts55fq92hqlfwqjg0kww5wf24r9s0zxm8nhjuqvakz88";

#[test]
fn external_signer_and_contexts() -> Result<()> {
    use snarkvm_console_network::{Blake2b512, ECDSAP521Sha512, MLDSA65};
    let ml = MlDsa65SigningKey::from_seed(&[19; 32]);
    let mut scalar = [0; 66];
    scalar[65] = 4;
    let p521 = P521SigningKey::from_slice(&scalar)?;
    let tag = ReceiveHash::public_only([9; 64]);
    let message = b"public message";
    for (key, scheme, len) in [(IdentitySigningKey::MlDsa65(&ml), 1, 1952), (IdentitySigningKey::P521(&p521), 2, 67)] {
        let identity = ShortIdentity::from_signer(key, tag);
        let other = ShortIdentity::from_signer(key, ReceiveHash::ZERO_TAG);
        for (signature, domain) in [
            (IdentitySignature::sign_builtin(key, tag, message)?, b"Aleo_Sig_BuiltIn"),
            (IdentitySignature::sign_execution(key, tag, message)?, b"Aleo_Sig_PubCall"),
            (IdentitySignature::sign_vote(key, tag, message)?, b"Aleo_Sig_VoteMsg"),
        ] {
            let bytes = signature.as_bytes();
            let public = &bytes[1..1 + len];
            let raw = &bytes[1 + len + 64..];
            let digest = Blake2b512::hash(&[identity.as_bytes().as_slice(), message].concat(), domain);
            assert_eq!(digest, identity.signing_digest(domain, message));
            assert_ne!(digest, other.signing_digest(domain, message));
            assert!(if scheme == 1 {
                MLDSA65::verify(raw, public, &digest, &[])
            } else {
                ECDSAP521Sha512::verify(raw, public, &digest)
            });
            let imported = IdentitySignature::from_parts(scheme, public, tag, raw)?;
            assert_eq!(imported, signature);
            assert_eq!(imported.identity(), identity);
            assert!(IdentitySignature::from_parts(scheme, &public[1..], tag, raw).is_err());
            assert!(IdentitySignature::from_parts(scheme, public, tag, &raw[1..]).is_err());
            assert!(IdentitySignature::from_parts(128, public, tag, raw).is_err());
            assert!(IdentitySignature::from_parts(scheme, &[public, &[0]].concat(), tag, &raw[1..]).is_err());
            let text = imported.to_string();
            assert_eq!(text.parse::<IdentitySignature>()?, imported);
            assert!(text.to_uppercase().parse::<IdentitySignature>().is_err());
            assert!(imported.verify_builtin(other, message).is_err());
            assert_eq!(imported.verify_builtin(identity, message).is_ok(), domain == b"Aleo_Sig_BuiltIn");
            assert_eq!(imported.verify_execution(identity, message).is_ok(), domain == b"Aleo_Sig_PubCall");
            assert_eq!(imported.verify_vote(identity, message), domain == b"Aleo_Sig_VoteMsg");
        }
    }
    Ok(())
}

#[test]
fn receiving_commitment_covers_the_entire_key() {
    let mut ek = [42; 1184];
    let nk_pub = [7; 64];
    let hash = ReceiveHash::from_receiving_keys(&ek, nk_pub);
    assert_eq!(
        hex::encode(hash.as_bytes()),
        "0015981bde4ae3a880b009e69c2c21a6e88173a9b9a06d84b564f8ab87fe0749d42de027212ef878392da413319353be6589882ea689ef8ed4eb0988156f6d95"
    );
    ek[1183] ^= 1;
    assert_ne!(ReceiveHash::from_receiving_keys(&ek, nk_pub), hash);
    ek[1183] ^= 1;
    assert_ne!(ReceiveHash::from_receiving_keys(&ek, [6; 64]), hash);
    assert_eq!(ReceiveHash::public_only([0; 64]), ReceiveHash::ZERO_TAG);
}

fn verify_external(address: ShortIdentity, scheme: u8, public: &[u8], body: &[u8], raw: &[u8]) -> Result<()> {
    IdentitySignature::from_parts(scheme, public, ReceiveHash::ZERO_TAG, raw)?.verify_builtin(address, body)
}

#[test]
fn nist_keygen_group_2_case_26() -> Result<()> {
    let seed = <[u8; 32]>::try_from(hex::decode("89FA68C4FB91EF4B99881FEEC9C101B9B58387D20AC49067FCD0948EE63ABDF7")?)
        .map_err(|_| snarkvm_console_account::anyhow!("Invalid NIST seed length"))?;
    let key = MlDsa65SigningKey::from_seed(&seed);
    assert_eq!(&key.public_key(), PUBLIC_KEY);
    let address = ShortIdentity::from_ml_dsa_65_public_key(PUBLIC_KEY)?;
    assert_eq!(address.to_string(), ADDRESS);
    assert_eq!(
        hex::encode(address.as_bytes()),
        "01582c1e9d155dc5731197d32057bdfe48915ddeb06f62f3a133744a66d4a18fd754448f07a955e46b170a51202aae0fa5c0921f673a8e4aaa32c1e236cf3bcb80"
    );
    assert_eq!(ADDRESS.parse::<ShortIdentity>()?, address);
    assert!(ADDRESS.to_ascii_uppercase().parse::<ShortIdentity>().is_err());
    assert!(ADDRESS.parse::<Address<MainnetV0>>().is_err());
    assert!("aleo1wvgwnqvy46qq0zemj0k6sfp3zv0mp77rw97khvwuhac05yuwscxqmfyhwf".parse::<ShortIdentity>().is_err());
    assert!(ShortIdentity::from_ml_dsa_65_public_key(&PUBLIC_KEY[..1951]).is_err());
    assert!(ShortIdentity::from_ml_dsa_65_public_key(&[0; 1953]).is_err());
    Ok(())
}

#[test]
fn ml_dsa_65_builtin_call_authorization() -> Result<()> {
    let key = MlDsa65SigningKey::from_seed(&[42; 32]);
    let public_key = key.public_key();
    let address = ShortIdentity::from_ml_dsa_65_public_key(&public_key)?;
    let body = b"t-address ML-DSA-65 account fixture 0";
    let signed = IdentitySignature::sign_builtin(IdentitySigningKey::MlDsa65(&key), ReceiveHash::ZERO_TAG, body)?;
    let signature: [u8; 3309] = signed.as_bytes()[1 + 1952 + 64..].try_into()?;
    // SHA-256 of the deterministic signature from @noble/post-quantum 0.8.0 over the personalized built-in digest.
    assert_eq!(
        hex::encode(Sha256::digest(signature)),
        "810c707ef826c8ccb04fc638dd1b180707c24b34131d7eac2f75d9bb56882327"
    );
    verify_external(address, 1, &public_key, body, &signature)?;

    let other_key = MlDsa65SigningKey::from_seed(&[43; 32]).public_key();
    let other_address = ShortIdentity::from_ml_dsa_65_public_key(&other_key)?;
    assert!(verify_external(other_address, 1, &public_key, body, &signature).is_err());
    assert!(verify_external(address, 1, &other_key, body, &signature).is_err());
    assert!(verify_external(address, 1, &public_key, b"another body", &signature).is_err());
    assert!(verify_external(address, 1, &public_key[1..], body, &signature).is_err());
    assert!(verify_external(address, 1, &public_key, body, &signature[1..]).is_err());

    let mut malformed = signature;
    malformed[3308] = u8::MAX;
    assert!(verify_external(address, 1, &public_key, body, &malformed).is_err());

    let mut extended = signature.to_vec();
    extended.push(0);
    assert!(verify_external(address, 1, &public_key, body, &extended).is_err());

    let p521_address: ShortIdentity = P521_ADDRESS.parse()?;
    assert!(verify_external(p521_address, 1, &public_key, body, &signature).is_err());
    Ok(())
}

#[test]
fn standalone_bytes_and_framed_reads() -> Result<()> {
    let address: ShortIdentity = ADDRESS.parse()?;
    let raw = address.to_bytes_le()?;
    assert_eq!(raw.len(), 65);
    assert_eq!(raw[0], 1);
    assert_eq!(ShortIdentity::from_bytes_le(&raw)?, address);
    assert!(ShortIdentity::from_bytes_le(&raw[..64]).is_err());
    let mut framed = raw.clone();
    framed.push(0xa5);
    assert!(ShortIdentity::from_bytes_le(&framed).is_err());
    let mut stream = framed.as_slice();
    assert_eq!(ShortIdentity::read_le(&mut stream)?, address);
    assert_eq!(stream, [0xa5]);
    for version in [0, 2, 127, 128, 255] {
        let mut invalid = raw.clone();
        invalid[0] = version;
        assert!(ShortIdentity::from_bytes_le(&invalid).is_err());
    }
    Ok(())
}

#[test]
fn invalid_text_is_rejected() -> Result<()> {
    let bytes = ADDRESS.parse::<ShortIdentity>()?.to_bytes_le()?;
    let hrp = bech32::Hrp::parse("aleo")?;
    let mut reserved_scheme = bytes.clone();
    reserved_scheme[0] = 0x03;
    for invalid in [
        "aleot1q9d0xeneuar4fmugelgq6q4064amnnv8wr4qfychepjlx0xvchrn6m0tjrx".to_owned(),
        ADDRESS.replacen('q', "Q", 1),
        format!("{}q", &ADDRESS[..ADDRESS.len() - 1]),
        bech32::encode::<bech32::Bech32>(hrp, &bytes)?,
        bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse("aleoz")?, &bytes)?,
        bech32::encode::<bech32::Bech32m>(hrp, &bytes[..64])?,
        bech32::encode::<bech32::Bech32m>(hrp, &reserved_scheme)?,
    ] {
        assert!(invalid.parse::<ShortIdentity>().is_err(), "{invalid}");
    }
    Ok(())
}

#[test]
fn serde_uses_the_canonical_text_and_fixed_binary_forms() -> Result<()> {
    let address: ShortIdentity = ADDRESS.parse()?;
    assert_eq!(serde_json::to_value(address)?, ADDRESS);
    assert_eq!(serde_json::from_value::<ShortIdentity>(serde_json::json!(ADDRESS))?, address);
    assert_eq!(bincode::serialize(&address)?, address.to_bytes_le()?);
    assert_eq!(bincode::deserialize::<ShortIdentity>(&address.to_bytes_le()?)?, address);
    Ok(())
}

// The public point is the SEC 2 P-521 generator. The RFC 6979 signature was
// generated with noble-curves over the personalized built-in digest.
const P521_KEY_HEX: &str = "0200c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66";
const P521_ADDRESS: &str = "aleo1q89cwssq5keungla03v63ec7c9rp0fkxmfn0042x0j2umvyurt535s08795yfzjtv4zjfav6yu2nheu04eel52pvtager40tmgffjfwymnm54y";
const CALL_BODY: &[u8] = b"t-address P-521 account fixture 0";
const P521_SIG_HEX: &str = concat!(
    "00ccefa89dbd6aee967f40ff5e5f670a0da596eced07ba47cdb5ca51f58180599297602f77f3a666985de385623bde75666dcb7752be96db09dc52fe666c80b37a1f",
    "00072033e65fbc1f26d39a3d0589dd97d01f3fad9de7ad1fbf43dad0aabe0583f2dfac1e211c1333c6939a58f639adfffcb851b8e0ec47e530cbf98111b72e6f4e5b",
);

#[test]
fn p521_interoperability() -> Result<()> {
    let public_key = hex::decode(P521_KEY_HEX)?;
    let address = ShortIdentity::from_p521_public_key(&public_key)?;
    assert_eq!(
        hex::encode(address.as_bytes()),
        "01cb874200a5b3c9a3fd7c59a8e71ec14617a6c6da66f7d5467c95cdb09c1ae91a41e7f168448a4b654524f59a27153be78fae73fa282c5f5191d5ebda129925c4"
    );
    assert_eq!(address.to_string(), P521_ADDRESS);
    assert_eq!(P521_ADDRESS.parse::<ShortIdentity>()?, address);
    assert_eq!(ShortIdentity::from_bytes_le(address.as_bytes())?, address);
    assert_eq!(serde_json::from_value::<ShortIdentity>(serde_json::json!(P521_ADDRESS))?, address);
    assert_eq!(bincode::serialize(&address)?, address.as_bytes().as_slice());

    let mut scalar = [0u8; 66];
    scalar[65] = 1;
    let key = P521SigningKey::from_slice(&scalar)?;
    assert_eq!(p521_builtin_public_key(&key).as_slice(), public_key);
    let signature = IdentitySignature::sign_builtin(IdentitySigningKey::P521(&key), ReceiveHash::ZERO_TAG, CALL_BODY)?;
    let signed = &signature.as_bytes()[1 + 67 + 64..];
    assert_eq!(hex::encode(signed), P521_SIG_HEX);
    verify_external(address, 2, &public_key, CALL_BODY, signed)?;
    Ok(())
}

#[test]
fn p521_requires_canonical_compressed_points() -> Result<()> {
    let public_key = hex::decode(P521_KEY_HEX)?;
    let mut out_of_field = [0xff; 67];
    out_of_field[0] = 2;
    // x = 3 is in the base field but has no point on P-521.
    let mut off_curve = [0; 67];
    off_curve[0] = 2;
    off_curve[66] = 3;
    let mut bad_prefix = public_key.clone();
    bad_prefix[0] = 4;
    assert!(ShortIdentity::from_p521_public_key(&public_key[..66]).is_err());
    assert!(ShortIdentity::from_p521_public_key(&bad_prefix).is_err());
    assert!(ShortIdentity::from_p521_public_key(&out_of_field).is_err());
    assert!(ShortIdentity::from_p521_public_key(&off_curve).is_err());
    assert!(ShortIdentity::from_p521_public_key(&[0]).is_err());
    let key = p521::ecdsa::VerifyingKey::from_sec1_bytes(&public_key)?;
    assert!(ShortIdentity::from_p521_public_key(key.to_sec1_point(false).as_bytes()).is_err());
    Ok(())
}

#[test]
fn p521_signature_binds_address_scheme_and_call() -> Result<()> {
    let public_key = hex::decode(P521_KEY_HEX)?;
    let signature = hex::decode(P521_SIG_HEX)?;
    let address = P521_ADDRESS.parse::<ShortIdentity>()?;
    let mut other_key = public_key.clone();
    other_key[0] ^= 1;
    let other_address = ShortIdentity::from_p521_public_key(&other_key)?;
    assert_ne!(address, other_address);
    assert!(verify_external(other_address, 2, &public_key, CALL_BODY, &signature).is_err());
    assert!(verify_external(address, 2, &other_key, CALL_BODY, &signature).is_err());
    assert!(verify_external(address, 2, &public_key, b"different body", &signature).is_err());
    let mut wrong_scheme = *address.as_bytes();
    wrong_scheme[0] = 0;
    assert!(ShortIdentity::try_from(wrong_scheme).is_err());

    let unprefixed_sig = hex::decode(concat!(
        "006bb0722cd44e6a07693f798b2ace5a4f02889d2fa7a6636175a3c3c72058fbc841be46268975a22ac8acb85fa6dfe520e645575f69ae73343ea5ff384a6cc17481",
        "006dcbaa6531ccad229321690917d033d729b1314e3dc85f148867581c064865b4278b1d37808d4f82ee4c60a639c8995c7cf8226323c2f1b0295011491f3da815d4",
    ))?;
    assert!(verify_external(address, 2, &public_key, CALL_BODY, &unprefixed_sig).is_err());
    Ok(())
}

#[test]
fn p521_accepts_both_s_forms_and_rejects_malformed_signatures() -> Result<()> {
    let public_key = hex::decode(P521_KEY_HEX)?;
    let signature = hex::decode(P521_SIG_HEX)?;
    let address = P521_ADDRESS.parse::<ShortIdentity>()?;
    let mut high_s = signature.clone();
    high_s[66..].copy_from_slice(&hex::decode("01f8dfcc19a043e0d92c65c2fa7622682fe0c052621852e040bc252f5541fa7c0d1aa5686667abfbcfd7e5730b0f4909a917e9fce8cc41b716e2c1eea56762c915ae")?);
    let der = p521::ecdsa::Signature::from_slice(&signature)?.to_der();
    let mut trailing = signature.clone();
    trailing.push(0);
    verify_external(address, 2, &public_key, CALL_BODY, &signature)?;
    verify_external(address, 2, &public_key, CALL_BODY, &high_s)?;
    assert!(verify_external(address, 2, &public_key, b"other", &high_s).is_err());
    for malformed in [&signature[..131], &trailing, &[0; 132], &[0xff; 132], der.as_bytes()] {
        assert!(verify_external(address, 2, &public_key, CALL_BODY, malformed).is_err());
    }
    Ok(())
}

#[test]
fn malformed_ml_dsa_hint_and_norm_boundaries() -> Result<()> {
    let key = MlDsa65SigningKey::from_seed(&[7; 32]);
    let signature =
        IdentitySignature::sign_builtin(IdentitySigningKey::MlDsa65(&key), ReceiveHash::ZERO_TAG, CALL_BODY)?;
    let valid = signature.to_bytes_le()?;
    assert_eq!(IdentitySignature::from_bytes_le(&valid)?, signature);
    // ML-DSA-65 ends with 55 hint positions and six cumulative counts (FIPS 204, HintBitUnpack).
    for (positions, cuts) in [
        ([1, 3], [2, 1, 2, 2, 2, 2]),
        ([0, 0], [0, 0, 0, 0, 0, 56]),
        ([1, 0], [0, 0, 0, 0, 0, 0]),
        ([1, 1], [2, 2, 2, 2, 2, 2]),
    ] {
        let mut bad = valid.clone();
        let hints = &mut bad[IdentitySignature::ML_DSA_SIZE - 61..];
        hints.fill(0);
        hints[..2].copy_from_slice(&positions);
        hints[55..].copy_from_slice(&cuts);
        assert!(IdentitySignature::from_bytes_le(&bad).is_err());
    }
    // The first 20-bit z coefficient follows the 48-byte challenge. The packed value is gamma1 - z.
    for (packed, accepted) in [(196u8, false), (197, true)] {
        let mut candidate = valid.clone();
        let start = IdentitySignature::ML_DSA_SIZE - 3309 + 48;
        candidate[start] = packed;
        candidate[start + 1] = 0;
        candidate[start + 2] &= 0xf0;
        assert_eq!(IdentitySignature::from_bytes_le(&candidate).is_ok(), accepted);
    }
    Ok(())
}

#[test]
fn compact_vote_signature_vectors() -> Result<()> {
    // Network 1, Varuna disable, nonce 0, exclusive expiry 420. The first byte is the function tag.
    let message = hex::decode("0c010001010000000000000000a4010000")?;
    let ml = MlDsa65SigningKey::from_seed(&[19; 32]);
    let mut scalar = [0; 66];
    scalar[65] = 4;
    let p521 = P521SigningKey::from_slice(&scalar)?;
    // SHA-256 of the complete signature encoded independently with @noble/post-quantum and @noble/curves.
    for (signer, binding, expected) in [
        (
            IdentitySigningKey::MlDsa65(&ml),
            ReceiveHash::ZERO_TAG,
            "50e65ec6843cd3fda8d884ca972aa348adb8c76e3f5a0be9a13fb347cf78673d",
        ),
        (
            IdentitySigningKey::P521(&p521),
            ReceiveHash::public_only([9; 64]),
            "77fc8c829eddb10ae7e7e812026ef06c644a14a6e4bb3e1f07a4a865049f98a2",
        ),
    ] {
        let signature = IdentitySignature::sign_vote(signer, binding, &message)?;
        let address = ShortIdentity::from_signer(signer, binding);
        assert_eq!(hex::encode(Sha256::digest(signature.to_bytes_le()?)), expected);
        assert!(signature.verify_vote(address, &message));
        assert!(!signature.verify_vote(address, &message[1..]));
        assert!(!signature.verify_vote(address, &[&message[..], &[1]].concat()));
        assert!(signature.verify_builtin(address, &message).is_err());
    }
    Ok(())
}
