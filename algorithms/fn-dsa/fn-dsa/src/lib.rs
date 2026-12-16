#![no_std]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

//! # FN-DSA implementation
//!
//! This crate is really a wrapper for the [fn-dsa-kgen], [fn-dsa-sign]
//! and [fn-dsa-vrfy] crates that implement the various elements of the
//! FN-DSA signature algorithm. All the relevant types, functions and
//! constants are re-exported here. Users of this implementation only
//! need to import this crate; the division into sub-crates is meant to
//! help with specialized situations where code footprint reduction is
//! important (typically, embedded systems that only need to verify
//! signatures, but not generate keys or signatures).
//!
//! ## WARNING
//!
//! **The FN-DSA standard is currently being drafted, but no version has
//! been published yet. When published, it may differ from the exact
//! scheme implemented in this crate, in particular with regard to key
//! encodings, message pre-hashing, and domain separation. Key pairs
//! generated with this crate MAY fail to be interoperable with the final
//! FN-DSA standard. This implementation is expected to be adjusted to
//! the FN-DSA standard when published (before the 1.0 version release).**
//!
//! ## Implementation notes
//!
//! The whole code is written in pure Rust. This variant hashes with
//! Poseidon (from snarkVM) on the verification path, so it requires `std`.
//! Its dependencies are [rand_core], [zeroize], and the snarkVM console
//! crates providing Poseidon (unit tests use a few extra crates).
//!
//! On x86 (both 32-bit and 64-bit), AVX2 opcodes are automatically used
//! for faster operations if their support is detected at runtime. No
//! special compilation flag nor extra runtime check is needed for that;
//! the compiled code remains compatible with plain non-AVX2-aware CPUs.
//!
//! On 64-bit x86 (`x86_64`) and ARMv8 (`aarch64`, `arm64ec`), native
//! (hardware) floating-point support is used, since in both these cases
//! the architecture ABI mandates a strict IEEE-754 unit and can more or
//! less be assumed to operate in constant-time for non-exceptional
//! inputs. This makes signature generation much faster on these
//! platforms (on `x86_64`, this furthermore combines with AVX2
//! optimizations if available in the current CPU). On other platforms, a
//! portable emulation of floating-point operations is used (this
//! emulation makes a best effort at operating in constant-time, though
//! some recent compiler optimizations might introduce variable-time
//! operations). Key pair generation and signature verification do not
//! use floating-point operations at all.
//!
//! The key pair generation implementation is a translation of the
//! [ntrugen] code, which is faster than the originally submitted Falcon
//! code. The signature generation engine follows the steps of the
//! `sign_dyn` operations from the original [falcon] code (indeed, an
//! internal unit tests checks that the sampler returns the same values
//! for the same inputs). Achieved performance on `x86_64` is very close
//! to that offered by the C code (signature verification performance is
//! even better).
//!
//! ## Example usage
//!
//! ```ignore
//! use rand_core::OsRng;
//! use fn_dsa::{
//!     sign_key_size, vrfy_key_size, signature_size, FN_DSA_LOGN_512,
//!     KeyPairGenerator, KeyPairGeneratorStandard,
//!     SigningKey, SigningKeyStandard,
//!     VerifyingKey, VerifyingKeyStandard,
//!     DOMAIN_NONE, HASH_ID_RAW,
//! };
//! 
//! // Generate key pair.
//! let mut kg = KeyPairGeneratorStandard::default();
//! let mut sign_key = [0u8; sign_key_size(FN_DSA_LOGN_512)];
//! let mut vrfy_key = [0u8; vrfy_key_size(FN_DSA_LOGN_512)];
//! kg.keygen(FN_DSA_LOGN_512, &mut OsRng, &mut sign_key, &mut vrfy_key);
//! 
//! // Sign a message with the signing key.
//! let mut sk = SigningKeyStandard::decode(encoded_signing_key)?;
//! let mut sig = vec![0u8; signature_size(sk.get_logn())];
//! sk.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, b"message", &mut sig);
//! 
//! // Verify a signature with the verifying key.
//! match VerifyingKeyStandard::decode(encoded_verifying_key) {
//!     Some(vk) => {
//!         if vk.verify(sig, &DOMAIN_NONE, &HASH_ID_RAW, b"message") {
//!             // signature is valid
//!         } else {
//!             // signature is not valid
//!         }
//!     }
//!     _ => {
//!         // could not decode verifying key
//!     }
//! }
//! ```
//!
//! [fn-dsa-kgen]: https://crates.io/crates/fn_dsa_kgen
//! [fn-dsa-sign]: https://crates.io/crates/fn_dsa_sign
//! [fn-dsa-vrfy]: https://crates.io/crates/fn_dsa_vrfy
//! [falcon]: https://falcon-sign.info/
//! [ntrugen]: https://eprint.iacr.org/2023/290
//! [rand_core]: https://crates.io/crates/rand_core
//! [zeroize]: https://crates.io/crates/zeroize

pub use fn_dsa_comm::{
    sign_key_size, vrfy_key_size, signature_size,
    FN_DSA_LOGN_512, FN_DSA_LOGN_1024,
    HashIdentifier,
    HASH_ID_RAW,
    HASH_ID_EXTMU,
    HASH_ID_SHA256,
    HASH_ID_SHA384,
    HASH_ID_SHA512,
    HASH_ID_SHA512_256,
    HASH_ID_SHA3_256,
    HASH_ID_SHA3_384,
    HASH_ID_SHA3_512,
    HASH_ID_SHAKE128,
    HASH_ID_SHAKE256,
    DomainContext,
    DOMAIN_NONE,
    hashed_vrfykey_from_signkey, hashed_vrfykey_from_vrfykey,
    compute_mu, compute_mu_start, MuBuilder, HASHED_VK_LEN, MU_LEN,
    CryptoRng, RngCore, RngError,
};
pub use fn_dsa_comm::shake::{SHAKE, SHAKE128, SHAKE256, SHA3_224, SHA3_256, SHA3_384, SHA3_512};
pub use fn_dsa_kgen::{KeyPairGenerator, KeyPairGeneratorStandard, KeyPairGeneratorWeak, KeyPairGenerator512, KeyPairGenerator1024};
pub use fn_dsa_sign::{SigningKey, SigningKeyStandard, SigningKeyWeak, SigningKey512, SigningKey1024};
pub use fn_dsa_vrfy::{VerifyingKey, VerifyingKeyStandard, VerifyingKeyWeak, VerifyingKey512, VerifyingKey1024};

#[cfg(test)]
mod tests {
    use super::*;

    // We use fake RNGs for tests.
    // FakeRng1 is just SHAKE256 initialized with an explicit seed.
    // FakeRng2 just responds with hardcoded bytes.
    struct FakeRng1(SHAKE256);
    impl FakeRng1 {
        fn new(seed: &[u8]) -> Self {
            let mut sh = SHAKE256::new();
            sh.inject(seed);
            sh.flip();
            Self(sh)
        }
    }
    impl CryptoRng for FakeRng1 {}
    impl RngCore for FakeRng1 {
        fn next_u32(&mut self) -> u32 { unimplemented!(); }
        fn next_u64(&mut self) -> u64 { unimplemented!(); }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            self.0.extract(dest);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    struct FakeRng2<'a> { rnd: &'a [u8], ptr: usize, }
    impl<'a> FakeRng2<'a> {
        fn new(seed: &'a [u8]) -> Self {
            Self { rnd: seed, ptr: 0, }
        }
    }
    impl CryptoRng for FakeRng2<'_> {}
    impl RngCore for FakeRng2<'_> {
        fn next_u32(&mut self) -> u32 { unimplemented!(); }
        fn next_u64(&mut self) -> u64 { unimplemented!(); }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let dlen = dest.len();
            dest.copy_from_slice(&self.rnd[self.ptr..self.ptr + dlen]);
            self.ptr += dlen;
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    fn self_test_inner<KG: KeyPairGenerator,
        SK: SigningKey, VK: VerifyingKey>(logn: u32)
    {
        let mut kg = KG::default();
        let mut sk_buf = [0u8; sign_key_size(10)];
        let mut vk_buf = [0u8; vrfy_key_size(10)];
        let mut vk2_buf = [0u8; vrfy_key_size(10)];
        let mut sig_buf = [0u8; signature_size(10)];
        let sk_e = &mut sk_buf[..sign_key_size(logn)];
        let vk_e = &mut vk_buf[..vrfy_key_size(logn)];
        let vk2_e = &mut vk2_buf[..vrfy_key_size(logn)];
        let sig = &mut sig_buf[..signature_size(logn)];
        for t in 0..((11 - logn) as u8) {
            // We use a reproducible source of random bytes.
            let mut rng = FakeRng1::new(&[logn as u8, t]);

            // Generate key pair.
            kg.keygen(logn, &mut rng, sk_e, vk_e);

            // Decode private key and check that it matches the public key.
            let mut sk = SK::decode(sk_e).unwrap();
            assert!(sk.get_logn() == logn);
            sk.to_verifying_key(vk2_e);
            assert!(vk_e == vk2_e);

            // Sign a test message.
            sk.sign(&mut rng,
                &DOMAIN_NONE, &HASH_ID_RAW, &b"test1"[..], sig).unwrap();

            // Verify the signature. Check that modifying the context,
            // message or signature results in a verification failure.
            let vk = VK::decode(&vk_e).unwrap();
            assert!(vk.verify(sig,
                &DOMAIN_NONE, &HASH_ID_RAW, &b"test1"[..]));
            assert!(!vk.verify(sig,
                &DOMAIN_NONE, &HASH_ID_RAW, &b"test2"[..]));
            assert!(!vk.verify(sig,
                &DomainContext(b"other"), &HASH_ID_RAW, &b"test1"[..]));
            sig[sig.len() >> 1] ^= 0x40;
            assert!(!vk.verify(sig,
                &DOMAIN_NONE, &HASH_ID_RAW, &b"test1"[..]));
        }
    }

    #[test]
    fn self_test() {
        for logn in 9..10 {
            self_test_inner::<KeyPairGeneratorStandard,
                SigningKeyStandard, VerifyingKeyStandard>(logn);
        }
        for logn in 2..8 {
            self_test_inner::<KeyPairGeneratorWeak,
                SigningKeyWeak, VerifyingKeyWeak>(logn);
        }
    }

    // Test vectors:
    // KAT[logn - 2] contains 10 vectors for n = 2^logn
    // For test vector KAT_n[j]:
    //    Let seed = logn || j
    //    (logn over one byte, j over 4 bytes, little-endian)
    //    SHAKE256(seed) generates seed_kgen (32 bytes) and seed_sign (40 bytes)
    //    A key pair (sk, vk) is generated with seed_kgen.
    //    A message is signed with seed_sign:
    //        domain context: "domain" (6 bytes)
    //        message: "message" (7 bytes)
    //        if j is odd, message is pre-hashed with SHA3-256; raw otherwise
    //    KAT[logn - 2][j] is SHA3-256(sk || vk || sig)

    const KAT: [[&str; 10]; 9] = [
        [
            "160e3fb9fe1c1b043a951566d777cb2a06b093053f6734d77a99b7728e867ffd",
            "e1601494c67c6ac73afc687e62f3d1eaf6330c209e8f5b6abd940e987f905198",
            "a9cbe47213e506f2f07393e8506269dc799105b3a77779b95a8b0e68bd90bf3c",
            "75fee47606998282abd00939507ebb36ba13dba19c4d21066b897f0ddcb35f81",
            "744282f8fb1bc97d7382d3877e47b18718c0af0224be59d8167850ab7d4a54b3",
            "37bdf197af0b1b100dde779ba7171d7b378daf608ddfa27845b480285fa6b79b",
            "ed349dbaa75a065eff3b11d852bcaa961fa0feb90c78d309e167c72ce40b01da",
            "e2c905e759ea42e597d20b404efcaee8853b986a6504e8f98d29407409a42d3d",
            "e107bbc029221c8783f32d0d9599c495d81eee43a032dc3654b4e84029818f28",
            "9736ea0de61e75a2edabd072f1e08d0f46eeae265b146f3224533a2d04f32e29",
        ], [
            "8a66106f79fbae148dd1b58cb22b9ec99cb0d16d487fcc3e5b0d2820fd1c5b68",
            "b375b1df0a89088ea9c7c0fe55402614830fe9559da9406858b872e85e385ed7",
            "ed0d72213565d5dfb4c71a91a3766284bc6871773cbca0d96c190098865d10e4",
            "95ea804ce84a3366351d4ef065f083afdb9e7fee3be36855f7aa80e5adae0ee1",
            "4fae2826a73fa618ad2ac612024e129f9206b28411e26a9068fe70bab0166391",
            "45440b982fd9da298b035c184cb236e511e2f83f3fde299dca390298b9ba8411",
            "647844f5099eca3af968df68e6c0ed235e52ec5d7e42c175c7ae394d1071c570",
            "42f58ca6d16ab585bceca4aa817d4f576cb6101065ca9a580ccb8fcbe18bf97d",
            "19920867ecf332868525f4e5c12847c5ea1f76fd17e81e083f77027d2f66f983",
            "e2db0bbf80ea150311e118c9fd737e3b63b86c165253c1abfbf0c4259cf3bb73",
        ], [
            "114155507c0bd9b29455a961344b3b27c9a7430663db2494a7985895eea94931",
            "4062eb7d658b96b956093d20f24df9b18f7f67cf2a493166171433d18caba864",
            "625777e3784f8f439102fdfeec4068c47d68e95b783ecb36b5cfcbc2617737cf",
            "05ee295086b3a68a9bb2edb74f4773d7e51e261e2a5727edf7150c5f1381633b",
            "5d2d39b06633d9374181e181821814f2ccaab7e0f309010e759f6de4eba39aea",
            "2fee2af36e88f8a0bfca705b45f940354234833fe3845c0b6d7e221cc0515070",
            "eb477c113412b562a05f96011a26d38fc7049518e6772be778d2045c133b8386",
            "b4bc9a0cf8ad248a4a5a7d6ff2244c7ffa93f9ccc2072bd0157bb9fda7c9bbe0",
            "b30649e935bed6a7735563d466ac03d3d2e001b298fa2a991fa2b9ac26e51078",
            "92d7c0dded6ab162e380fe3be42abe46a1447468e98d5b996145a27dabf325ae",
        ], [
            "903882e8a0e292505de4e9b1a9a96586a612518d6ba0146c3f68ae447648f58c",
            "aa8564a8239d8c22c36d591bfdff43c6a31d5534f58924902549372cfdabc8dd",
            "a1fa8824f0ff1c77598cca3372fe3d97510d2320bf342e253784f93b7f54825f",
            "a727a86555d89f7f9050ccedcd786d5d3902320af10d3a4c887fbea09c561e71",
            "7b07f3ae2d833091eb6391143d45139ed8774282e90a44bd007bba96b63230c6",
            "22552bd94692f97e36f1e71089e947ae1aafe243dc7ee3f28705e400738ae4ec",
            "db622387c8989a69408f9bf5b037fadca02d3bbd56d2dc5d81eaa740f706ba80",
            "ac3c7ce780449d4dbb5e0c889b9615b21e049bf817a6528f1bda234d37c32a17",
            "bd40b066efdf9180e53581324021f75b66454fa263ec22f4bb44dcafc7483942",
            "c966df916af1e82249b846397a8d7954f4c0ee031fcf5269576f8bb9ecdd4463",
        ], [
            "41d650e37e41e3c9b9308eed0790bc8c396395c12d02d7eca335ebbbdd146baa",
            "2a4527a0cfb680af3ac18618f876795f5cb88da4c38e3b1bfe92d9530d09bfa5",
            "fee758e0b6368a036cb6bccae06e29dae29c29b2f0bb7c18c38bcb2df4eb3f5f",
            "2dc0dfeb12f1f10c9a1fc03cb80a1e88b351f221ab8d2cea3181356f5fbe6a08",
            "a8a285762527e766cf88025004173140ee7afeffeb37402fa87125477dd972de",
            "9890fd8637bcacd5cfc1a3bbe88686d7ea3720b68d07ad8dbbc364ce13f9ca05",
            "8b15cfd31b0fc4f9c0ec758afadd2449e222284cf1bddca371db5361eb31b916",
            "8189b847503bd32cbd839a77f5b995a9d925d0da296d50b74b4bee98cf3b04ca",
            "2e4f1e22d2856e97018c63c288abf3c1c96b67195db5bf2de4660c9349fc6348",
            "cd85c95a26f350206e5ddbe22f8fc2c4ac141b07bd2f1cffed03d7cf61936404",
        ], [
            "9361e33f898fb7701964234f9d271b678c0610f4fe51e03f383713bc7ca0e7a8",
            "3e1212e485e9839d76dc609eb0d6d8a95511d0a60d006e5af0d5f2bab903ab45",
            "598151abb1ab108be5c8598c76c074c06707f09048d0e55178463b7f01d65468",
            "bf99b47fec24e3d36d1de3346b6fb745c5dddd7d2eb611b19edef56d6341b983",
            "00998d03a3e25deda2b0bfddb2b06a5386eff5f80730863d922a358d165cba92",
            "ec6625a6fb798dafdfe508b4872b0bbb9f6d31a6de2595889169907a786367b4",
            "8880b9ff80aa65b5f384d30fcbdc3b85d3494028054455e760834d94085b2431",
            "3e7cff14a8477a0fead047de7f2b0d8b829a9c01b9f5532dffd75d5c53fc3621",
            "4c75b05eaedd64e8ff022a11ad1248ab9cef908fa9a7879bf1e78291f6522d19",
            "9d2953c2a37a1421c2928f6d5da627f6df5c7715fc8efd690107d6bb422b4eeb",
        ], [
            "b7f46398d7709a4bbf34f3d16a9eff8ab5fe5fdfb4068e0db1d5d13da541697c",
            "a788e6577eee16b95025b3d8f4cc65c29a82b65d17016e0e6df588bbefab210e",
            "3357a8dc6b3db248f66ae13a397cdb0411bbb5cfd888925447aec6094aecde52",
            "e8acc8adac7ab9c55f9ae46f81bc15949c636679ccd6c207904ecb1a24f1d2c7",
            "448413b6cd90ac7b5a27976c2cb71157d4aa8d5908ee9828b7edcaa976859222",
            "4dac4e67945af34b5798d3591d0fafcea7d7d44e4c2247ab7c4add7eb97b9931",
            "38676b8ae5de58087685f05276d17f622efe206dd0a21322d379f717fb77c41b",
            "23ec435eaaeeec85bf0e4c30926fa23023150375f60963c33f54d45f6766f480",
            "644adf45a742518d9128b26304a106aba8e748bdce81fbb13755d816c4f41eb7",
            "0ddad72265b2467fde125604ac91ecf47c1513416d0bfcb13a10b6a20ec378b2",
        ], [
            "b9ad1c2a90f1f56f672b0b43eedf747cb6eae6cb5d8ea5835509fc877d7d3d0b",
            "8fd180fb65082a6d6b593f322810a32f98d3e91d690b09471727e769446abd17",
            "a6adafee1fed7eefff2fe02bcdf75d3b8995e86b473ebf366451c2c6a0d37be6",
            "2c8a17305375565f81e80b979fd8cecc3097f2c61782f0f73b70030646433cc6",
            "dd935ea6b143c85fd0c39268aacfc84479873416372e0b4454f9c6ec3ad1643c",
            "c72d598a8dca103af93ebfcc1c5ed34cb7b0e37b808b63755a2c67cb45fc83e6",
            "bd4ff3e8aa446a9937bf4a1e552f5abb0a1ba0abcc3270781b38a1a43ad3b747",
            "e875e25e6d2bf6d66202fb235fc4385f9b46a5ed808ab5e26e0a92f82ae44e23",
            "fdde37a1ed4c1b64f4c06b0017539e288c06fe694629dafb26b0be3f1251299c",
            "1019a678e797569cb82956217adc17b762fe1bfc8416340566bb97d6864699b4",
        ], [
            "bf9d7e9b951e96637d298137c751f7ca86ded357bd0708483ed18cafd10f4165",
            "38bbea9f9685e31de2ef59698889c69423b1a5c0bf6392e2ba85bbf5ff8b16df",
            "a36cd1038c0c829fac5e185f3ea4ee4162c28a131a08570521787b6e5764e437",
            "930f61af7ceaef0027db9806532a61167d84f666c5125aeb76352b071dfc1e91",
            "7a4a59ae5fe6c75702747be01634c758cacfeb0967856780578f6be862e93223",
            "aec8d0414dba723e440cfa4543f9f3b209134d6e4948e11e55fff3daf21bf062",
            "ca85cd825a2daba01be2dcdbfafbb64e5ea321fc01fad316441897122b1e9f75",
            "0373c134a7f985f05ab7529264aae1ee26b81b93a2af8e6855029b80edee2a62",
            "a6d24a3ea1bc1d63ff6d7b6dc29a866986f18bfeeb44054d15e9d834d25e58f5",
            "2f4e052569351f7557a5fd37bb3db46dee1f6203889a58cb5ac7d61cecb1f640",
        ],
    ];

    fn inner_kat<KG: KeyPairGenerator, SK: SigningKey, VK: VerifyingKey>(
        logn: u32, j: u32) -> [u8; 32]
    {
        let mut seed_kgen = [0u8; 32];
        let mut seed_sign = [0u8; 40];
        let seed = [logn as u8,
            j as u8, (j >> 8) as u8, (j >> 16) as u8, (j >> 24) as u8];
        let mut sh = SHAKE256::new();
        sh.inject(&seed);
        sh.flip();
        sh.extract(&mut seed_kgen);
        sh.extract(&mut seed_sign);
        let mut rng_kgen = FakeRng2::new(&seed_kgen);
        let mut rng_sign = FakeRng2::new(&seed_sign);

        let mut sk_buf = [0u8; sign_key_size(10)];
        let mut vk_buf = [0u8; vrfy_key_size(10)];
        let mut sig_buf = [0u8; signature_size(10)];
        let sk = &mut sk_buf[..sign_key_size(logn)];
        let vk = &mut vk_buf[..vrfy_key_size(logn)];
        let sig = &mut sig_buf[..signature_size(logn)];

        KG::default().keygen(logn, &mut rng_kgen, sk, vk);
        let mut s = SK::decode(sk).unwrap();
        let v = VK::decode(vk).unwrap();
        let dom = DomainContext(b"domain");
        if (j & 1) == 0 {
            s.sign(&mut rng_sign, &dom, &HASH_ID_RAW, b"message", sig);
            assert!(v.verify(sig, &dom, &HASH_ID_RAW, b"message"));
        } else {
            let mut sh = SHA3_256::new();
            sh.update(&b"message"[..]);
            let hv = sh.digest();
            s.sign(&mut rng_sign, &dom, &HASH_ID_SHA3_256, &hv, sig);
            assert!(v.verify(sig, &dom, &HASH_ID_SHA3_256, &hv));
        }
        let mut sh = SHA3_256::new();
        sh.update(sk);
        sh.update(vk);
        sh.update(sig);
        sh.digest()
    }

    #[test]
    fn test_kat() {
        for i in 0..KAT.len() {
            let logn = (i as u32) + 2;
            for j in 0..KAT[i].len() {
                let r = if logn <= 8 {
                    inner_kat::<KeyPairGeneratorWeak,
                        SigningKeyWeak,
                        VerifyingKeyWeak>(logn, j as u32)
                } else {
                    inner_kat::<KeyPairGeneratorStandard,
                        SigningKeyStandard,
                        VerifyingKeyStandard>(logn, j as u32)
                };
                assert!(r[..] == hex::decode(KAT[i][j]).unwrap());
            }
        }
    }
}
