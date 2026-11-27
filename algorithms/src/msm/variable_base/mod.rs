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

pub mod batched;
pub mod standard;

#[cfg(target_arch = "x86_64")]
pub mod prefetch;

use snarkvm_curves::{bls12_377::G1Affine, traits::AffineCurve};
use snarkvm_fields::PrimeField;

use core::any::TypeId;

pub struct VariableBase;

impl VariableBase {
    /// Returns the sum of `bases[i] * scalars[i]` over `0..scalars.len()`.
    ///
    /// Panics if `scalars.len() > bases.len()`. Each scalar must be below
    /// `2^G::ScalarField::size_in_bits()`. See `batched::msm` for bases outside
    /// the prime-order subgroup.
    pub fn msm<G: AffineCurve>(bases: &[G], scalars: &[<G::ScalarField as PrimeField>::BigInteger]) -> G::Projective {
        assert!(scalars.len() <= bases.len());
        debug_assert!(
            scalars.iter().all(|s| batched::scalar_fits_in_bits(s, G::ScalarField::size_in_bits())),
            "MSM scalars must be below 2^size_in_bits()",
        );
        #[cfg(all(feature = "cuda", target_arch = "x86_64"))]
        // TODO SNP: where to set the threshold
        if TypeId::of::<G>() == TypeId::of::<G1Affine>() && scalars.len() > 1024 {
            let result = snarkvm_algorithms_cuda::msm::<G, G::Projective, <G::ScalarField as PrimeField>::BigInteger>(
                bases, scalars,
            );
            return crate::cuda_must_succeed!(result, "MSM");
        }
        Self::msm_on_cpu(bases, scalars)
    }

    /// Variable base MSM on the CPU, in every build.
    fn msm_on_cpu<G: AffineCurve>(
        bases: &[G],
        scalars: &[<G::ScalarField as PrimeField>::BigInteger],
    ) -> G::Projective {
        // For BLS12-377, we perform variable base MSM using a batched addition
        // technique.
        if TypeId::of::<G>() == TypeId::of::<G1Affine>() {
            batched::msm(bases, scalars)
        }
        // For all other curves, we perform variable base MSM using Pippenger's algorithm.
        else {
            standard::msm(bases, scalars)
        }
    }

    /// Multi-scalar multiplications over field elements, several at once.
    ///
    /// Returns the sum of `base * scalar` over each of `msms`, in their
    /// order. Every MSM runs on the CPU, also in a `cuda` build. On
    /// BLS12-377 G1, the MSMs below the bucket method's cutoff share parallel
    /// jobs, which use `AffineCurve::msm_lanes` where the CPU has lanes. Every
    /// other MSM takes the method that [`Self::msm`] picks for its size on
    /// the CPU. See `batched::msm` for bases outside the prime-order subgroup.
    ///
    /// Hazard: do not send these MSMs to a CUDA device. Proof verification
    /// calls this function, both in `VM::check_transaction` and in finalize's
    /// `snark.verify`, and the VM catches a panic there as a failed check. A
    /// device error panics, so a validator with a failing device would abort
    /// or reject a valid transaction and commit a block that differs from its
    /// peers' blocks.
    pub fn msm_many<G: AffineCurve>(msms: &[&[(G, G::ScalarField)]]) -> Vec<G::Projective> {
        let msm = |terms: &[(G, G::ScalarField)]| {
            let (bases, scalars): (Vec<_>, Vec<_>) =
                terms.iter().map(|(base, scalar)| (*base, scalar.to_bigint())).unzip();
            Self::msm_on_cpu(&bases, &scalars)
        };
        if TypeId::of::<G>() != TypeId::of::<G1Affine>() {
            return msms.iter().map(|terms| msm(terms)).collect();
        }
        let is_small = |terms: &[(G, G::ScalarField)]| terms.len() < batched::BUCKET_MIN_BASES;
        let small: Vec<_> = msms.iter().copied().filter(|terms| is_small(terms)).collect();
        let mut small_sums = batched::msm_small_many(&small).into_iter();
        msms.iter()
            .map(|terms| {
                if is_small(terms) {
                    // `msm_small_many` returns one sum per MSM of `small`, which holds every
                    // small MSM in order.
                    small_sums.next().unwrap()
                } else {
                    msm(terms)
                }
            })
            .collect()
    }

    #[cfg(test)]
    fn msm_naive<G: AffineCurve>(bases: &[G], scalars: &[<G::ScalarField as PrimeField>::BigInteger]) -> G::Projective {
        use itertools::Itertools;
        use snarkvm_utilities::BitIteratorBE;

        bases.iter().zip_eq(scalars).map(|(base, scalar)| base.mul_bits(BitIteratorBE::new(*scalar))).sum()
    }

    #[cfg(test)]
    fn msm_naive_parallel<G: AffineCurve>(
        bases: &[G],
        scalars: &[<G::ScalarField as PrimeField>::BigInteger],
    ) -> G::Projective {
        use rayon::prelude::*;
        use snarkvm_utilities::BitIteratorBE;

        bases.par_iter().zip_eq(scalars).map(|(base, scalar)| base.mul_bits(BitIteratorBE::new(*scalar))).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_curves::bls12_377::{Fr, G1Affine};
    use snarkvm_fields::PrimeField;
    use snarkvm_utilities::rand::TestRng;

    #[cfg(all(feature = "cuda", target_arch = "x86_64"))]
    use snarkvm_curves::ProjectiveCurve;

    fn create_scalar_bases<G: AffineCurve<ScalarField = F>, F: PrimeField>(
        rng: &mut TestRng,
        size: usize,
    ) -> (Vec<G>, Vec<F::BigInteger>) {
        let bases = (0..size).map(|_| G::rand(rng)).collect::<Vec<_>>();
        let scalars = (0..size).map(|_| F::rand(rng).to_bigint()).collect::<Vec<_>>();
        (bases, scalars)
    }

    #[test]
    fn test_msm() {
        use snarkvm_curves::ProjectiveCurve;

        let mut rng = TestRng::default();
        for msm_size in [1, 5, 10, 14, 15, 25, 31, 32, 33, 50, 100, 500, 1000] {
            let (bases, scalars) = create_scalar_bases::<G1Affine, Fr>(&mut rng, msm_size);

            let naive_a = VariableBase::msm_naive(bases.as_slice(), scalars.as_slice()).to_affine();
            let naive_b = VariableBase::msm_naive_parallel(bases.as_slice(), scalars.as_slice()).to_affine();
            assert_eq!(naive_a, naive_b, "MSM size: {msm_size}");

            let candidate = standard::msm(bases.as_slice(), scalars.as_slice()).to_affine();
            assert_eq!(naive_a, candidate, "MSM size: {msm_size}");

            let candidate = batched::msm(bases.as_slice(), scalars.as_slice()).to_affine();
            assert_eq!(naive_a, candidate, "MSM size: {msm_size}");
        }
    }

    /// Every size below the bucket method's cutoff, with the scalars a signed
    /// recoding mishandles first (zero, one, minus one, powers of two, the top
    /// of the field) mixed among random ones, a base at infinity, and a base
    /// that repeats.
    #[test]
    fn test_msm_small_edge_cases() {
        use snarkvm_curves::ProjectiveCurve;
        use snarkvm_fields::{Field, FieldParameters, One, Zero};
        use snarkvm_utilities::BigInteger;

        let two = Fr::from(2u64);
        let special = [
            Fr::zero(),
            Fr::one(),
            -Fr::one(),
            two,
            -two,
            Fr::from(15u64),
            Fr::from(17u64),
            Fr::from(u64::MAX),
            two.pow([63]),
            two.pow([64]),
            two.pow([128]),
            two.pow([252]),
            two.pow([252]) - Fr::one(),
            -two.pow([252]),
        ];

        let mut rng = TestRng::default();
        assert!(batched::msm::<G1Affine>(&[], &[]).is_zero());
        for msm_size in 1..32 {
            let (mut bases, mut scalars) = create_scalar_bases::<G1Affine, Fr>(&mut rng, msm_size);
            for (i, scalar) in scalars.iter_mut().enumerate().step_by(2) {
                *scalar = special[(i / 2 + msm_size) % special.len()].to_bigint();
            }
            if msm_size > 2 {
                bases[1] = G1Affine::zero();
                bases[2] = bases[0];
            }

            let naive = VariableBase::msm_naive(bases.as_slice(), scalars.as_slice()).to_affine();
            let candidate = batched::msm(bases.as_slice(), scalars.as_slice()).to_affine();
            assert_eq!(naive, candidate, "MSM size: {msm_size}");

            let all_special = special.iter().cycle().take(msm_size).map(|s| s.to_bigint()).collect::<Vec<_>>();
            let naive = VariableBase::msm_naive(bases.as_slice(), all_special.as_slice()).to_affine();
            let candidate = batched::msm(bases.as_slice(), all_special.as_slice()).to_affine();
            assert_eq!(naive, candidate, "MSM size: {msm_size}, special scalars");

            // A scalar at or above the modulus, below 2^253.
            let mut above = scalars.clone();
            let mut big = <Fr as PrimeField>::Parameters::MODULUS;
            big.add_nocarry(&(msm_size as u64).into());
            above[msm_size / 2] = big;
            let naive = VariableBase::msm_naive(bases.as_slice(), above.as_slice()).to_affine();
            let candidate = batched::msm(bases.as_slice(), above.as_slice()).to_affine();
            assert_eq!(naive, candidate, "MSM size: {msm_size}, a scalar above the modulus");
        }
    }

    /// One base, at infinity or not, under the scalars of each one-base path:
    /// zero, one, reduced scalars, and unreduced scalars below `2^253`.
    #[test]
    fn test_msm_one_base() {
        use snarkvm_curves::ProjectiveCurve;
        use snarkvm_fields::{One, Zero};
        use snarkvm_utilities::{BigInteger, BigInteger256, Uniform};

        let mut rng = TestRng::default();
        let reduced = [Fr::zero(), Fr::one(), -Fr::one(), Fr::rand(&mut rng)].map(|s| s.to_bigint());

        let modulus = Fr::modulus();
        let mut modulus_plus_one = modulus;
        modulus_plus_one.add_nocarry(&BigInteger256::from(1u64));
        let mut modulus_plus_random = modulus;
        let mut offset = Fr::rand(&mut rng).to_bigint();
        offset.0[3] &= (1 << 58) - 1;
        modulus_plus_random.add_nocarry(&offset);
        let top = BigInteger256::new([u64::MAX, u64::MAX, u64::MAX, (1 << 61) - 1]);
        let unreduced = [modulus, modulus_plus_one, modulus_plus_random, top];
        assert!(unreduced.iter().all(|s| Fr::from_bigint(*s).is_none()));

        for base in [G1Affine::rand(&mut rng), G1Affine::zero()] {
            for scalar in reduced.iter().chain(&unreduced) {
                let naive = VariableBase::msm_naive(&[base], &[*scalar]).to_affine();
                let candidate = batched::msm(&[base], &[*scalar]).to_affine();
                assert_eq!(naive, candidate, "base: {base}, scalar: {scalar}");
            }
        }
    }

    /// Zero and unit scalars mixed with others, on more bases than scalars,
    /// give the naive sum over the first bases.
    #[test]
    fn test_msm_small_zero_and_unit_scalars() {
        use snarkvm_curves::ProjectiveCurve;
        use snarkvm_fields::{One, Zero};
        use snarkvm_utilities::Uniform;

        let mut rng = TestRng::default();
        let (bases, _) = create_scalar_bases::<G1Affine, Fr>(&mut rng, 6);
        let [zero, one, a, b] = [Fr::zero(), Fr::one(), Fr::rand(&mut rng), Fr::rand(&mut rng)].map(|s| s.to_bigint());
        for scalars in [
            vec![zero, zero],
            vec![one, one, one],
            vec![zero, a],
            vec![one, zero, a, b],
            vec![a, one, zero, b, one],
            vec![a, b],
        ] {
            let naive = VariableBase::msm_naive(&bases[..scalars.len()], &scalars).to_affine();
            assert_eq!(batched::msm(&bases, &scalars).to_affine(), naive, "scalars: {scalars:?}");
        }
    }

    /// `msm_many` over MSMs of mixed sizes, with an empty MSM, a base at
    /// infinity and a zero scalar among them, gives each MSM's `msm`.
    #[test]
    fn test_msm_many() {
        use itertools::Itertools;
        use snarkvm_curves::ProjectiveCurve;
        use snarkvm_fields::Zero;
        use snarkvm_utilities::Uniform;

        let mut rng = TestRng::default();
        let mut msms: Vec<Vec<(G1Affine, Fr)>> = [0, 1, 2, 5, 31, 32, 64]
            .into_iter()
            .map(|n| (0..n).map(|_| (G1Affine::rand(&mut rng), Fr::rand(&mut rng))).collect())
            .collect();
        msms[3][2].0 = G1Affine::zero();
        msms[5][7].1 = Fr::zero();
        let slices: Vec<&[_]> = msms.iter().map(Vec::as_slice).collect();
        let sums = VariableBase::msm_many(&slices);
        assert_eq!(sums.len(), msms.len());
        for (msm, sum) in msms.iter().zip_eq(&sums) {
            let (bases, scalars): (Vec<_>, Vec<_>) =
                msm.iter().map(|(base, scalar)| (*base, scalar.to_bigint())).unzip();
            assert_eq!(sum.to_affine(), VariableBase::msm(&bases, &scalars).to_affine(), "{} bases", msm.len());
        }
    }

    /// `msm_small_many` gives each MSM's naive sum in pools of any size, which
    /// split the MSMs into different jobs: large MSMs, one-term MSMs, empty
    /// MSMs, and a run of zero scalars that leaves whole jobs to the scalar
    /// path, since the lanes take no job without two nonzero terms.
    #[test]
    fn test_msm_small_many_in_pools() {
        use itertools::Itertools;
        use snarkvm_curves::ProjectiveCurve;
        use snarkvm_fields::{One, Zero};
        use snarkvm_utilities::Uniform;

        let mut rng = TestRng::default();
        let mut msms: Vec<Vec<(G1Affine, Fr)>> = [0, 1, 300, 2, 1, 0, 100, 31, 64, 5]
            .into_iter()
            .map(|n| (0..n).map(|_| (G1Affine::rand(&mut rng), Fr::rand(&mut rng))).collect())
            .collect();
        for (_, scalar) in &mut msms[2][1..299] {
            *scalar = Fr::zero();
        }
        msms[6][5].0 = G1Affine::zero();
        msms[6][6].1 = Fr::one();
        msms[7][0].1 = -Fr::one();
        let slices: Vec<&[_]> = msms.iter().map(Vec::as_slice).collect();
        let naive: Vec<_> = msms
            .iter()
            .map(|msm| {
                let (bases, scalars): (Vec<_>, Vec<_>) =
                    msm.iter().map(|(base, scalar)| (*base, scalar.to_bigint())).unzip();
                VariableBase::msm_naive(&bases, &scalars).to_affine()
            })
            .collect();
        for threads in [1, 2, 3, 7, 16] {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
            let sums = pool.install(|| batched::msm_small_many(&slices));
            for ((msm, sum), naive) in msms.iter().zip_eq(&sums).zip_eq(&naive) {
                assert_eq!(sum.to_affine(), *naive, "{threads} threads, {} bases", msm.len());
            }
        }
    }

    /// `msm` and `batched::msm` on more bases than scalars sum over the
    /// first bases, one per scalar, below and above the bucket method's
    /// cutoff; `msm_many` of those pairs gives the same sum.
    #[test]
    fn test_msm_more_bases_than_scalars() {
        use snarkvm_curves::ProjectiveCurve;

        let mut rng = TestRng::default();
        for (num_bases, num_scalars) in [(5, 2), (40, 3), (40, 33)] {
            let (bases, _) = create_scalar_bases::<G1Affine, Fr>(&mut rng, num_bases);
            let (_, scalars) = create_scalar_bases::<G1Affine, Fr>(&mut rng, num_scalars);
            let naive = VariableBase::msm_naive(&bases[..num_scalars], &scalars).to_affine();
            let case = format!("{num_bases} bases, {num_scalars} scalars");
            assert_eq!(VariableBase::msm(&bases, &scalars).to_affine(), naive, "{case}");
            assert_eq!(batched::msm(&bases, &scalars).to_affine(), naive, "{case}");
            // `create_scalar_bases` draws each scalar below the modulus.
            let pairs: Vec<_> =
                bases.iter().zip(&scalars).map(|(base, scalar)| (*base, Fr::from_bigint(*scalar).unwrap())).collect();
            assert_eq!(VariableBase::msm_many(&[pairs.as_slice()])[0].to_affine(), naive, "{case}");
        }
    }

    #[test]
    #[should_panic]
    fn test_msm_panics_when_more_scalars_than_bases() {
        let mut rng = TestRng::default();
        let (bases, _) = create_scalar_bases::<G1Affine, Fr>(&mut rng, 4);
        let (_, scalars) = create_scalar_bases::<G1Affine, Fr>(&mut rng, 5);
        let _ = VariableBase::msm(&bases, &scalars);
    }

    #[test]
    #[should_panic]
    fn test_msm_edwards_panics_when_more_scalars_than_bases() {
        use snarkvm_curves::edwards_bls12::{EdwardsAffine, Fr as EdwardsFr};

        let mut rng = TestRng::default();
        let (bases, _) = create_scalar_bases::<EdwardsAffine, EdwardsFr>(&mut rng, 4);
        let (_, scalars) = create_scalar_bases::<EdwardsAffine, EdwardsFr>(&mut rng, 5);
        let _ = VariableBase::msm(&bases, &scalars);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MSM scalars must be below 2^size_in_bits()")]
    fn test_msm_debug_panics_on_scalar_at_size_in_bits() {
        use snarkvm_utilities::{BigInteger256, Uniform};

        let mut rng = TestRng::default();
        let bases = [G1Affine::rand(&mut rng)];
        let scalars = [BigInteger256::new([0, 0, 0, 1u64 << 61])];
        let _ = VariableBase::msm(&bases, &scalars);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MSM scalars must be below 2^size_in_bits()")]
    fn test_msm_edwards_debug_panics_on_scalar_at_size_in_bits() {
        use snarkvm_curves::edwards_bls12::EdwardsAffine;
        use snarkvm_utilities::{BigInteger256, Uniform};

        let mut rng = TestRng::default();
        let bases = [EdwardsAffine::rand(&mut rng)];
        // `edwards_bls12::Fr::size_in_bits()` is 251 (`64 * 3 + 59`).
        let scalars = [BigInteger256::new([0, 0, 0, 1u64 << 59])];
        let _ = VariableBase::msm(&bases, &scalars);
    }

    /// Bases at infinity must survive the trip to the device.
    ///
    /// The device slot is wider than the host point, so a copy that misplaces
    /// the infinity flag turns the identity into an ordinary point. Random
    /// bases are never at infinity.
    #[cfg(all(feature = "cuda", target_arch = "x86_64"))]
    #[test]
    fn test_msm_cuda_with_bases_at_infinity() {
        use snarkvm_fields::Zero;

        let mut rng = TestRng::default();
        for i in 11..15 {
            let (mut bases, scalars) = create_scalar_bases::<G1Affine, Fr>(&mut rng, 1 << i);
            for base in bases.iter_mut().step_by(7) {
                *base = G1Affine::zero();
            }
            let rust = standard::msm(bases.as_slice(), scalars.as_slice());
            let cuda = VariableBase::msm::<G1Affine>(bases.as_slice(), scalars.as_slice());
            assert_eq!(rust.to_affine(), cuda.to_affine(), "size {}", 1 << i);
        }
    }

    #[cfg(all(feature = "cuda", target_arch = "x86_64"))]
    #[test]
    fn test_msm_cuda() {
        let mut rng = TestRng::default();
        for i in 2..17 {
            let (bases, scalars) = create_scalar_bases::<G1Affine, Fr>(&mut rng, 1 << i);
            let rust = standard::msm(bases.as_slice(), scalars.as_slice());
            let cuda = VariableBase::msm::<G1Affine>(bases.as_slice(), scalars.as_slice());
            assert_eq!(rust.to_affine(), cuda.to_affine());
        }
    }

    /// An MSM of no points returns zero with every coordinate written.
    #[cfg(all(feature = "cuda", target_arch = "x86_64"))]
    #[test]
    fn test_msm_cuda_of_no_points_is_zero() {
        use snarkvm_curves::bls12_377::G1Projective;
        use snarkvm_fields::Zero;
        use snarkvm_utilities::BigInteger256;

        let sum = snarkvm_algorithms_cuda::msm::<G1Affine, G1Projective, BigInteger256>(&[], &[])
            .unwrap_or_else(|e| panic!("{e}"));
        // `==` reads only `z` of a zero point, while `Debug` prints every coordinate.
        assert_eq!(format!("{sum:?}"), format!("{:?}", G1Projective::zero()));
    }

    /// An MSM that sums to zero returns zero with every coordinate written,
    /// whether every term is zero or the terms cancel.
    #[cfg(all(feature = "cuda", target_arch = "x86_64"))]
    #[test]
    fn test_msm_cuda_summing_to_zero_is_zero() {
        use snarkvm_curves::bls12_377::G1Projective;
        use snarkvm_fields::Zero;
        use snarkvm_utilities::BigInteger256;

        let g = G1Affine::prime_subgroup_generator();
        for i in 11..15 {
            let n = 1 << i;
            let cancelling: Vec<_> = (0..n).map(|j| if j % 2 == 0 { g } else { -g }).collect();
            for (bases, scalar) in [(vec![g; n], 0), (cancelling, 1)] {
                let scalars = vec![BigInteger256::from(scalar); n];
                let sum = snarkvm_algorithms_cuda::msm::<G1Affine, G1Projective, BigInteger256>(&bases, &scalars)
                    .unwrap_or_else(|e| panic!("{e}"));
                // `==` reads only `z` of a zero point, while `Debug` prints every coordinate.
                assert_eq!(format!("{sum:?}"), format!("{:?}", G1Projective::zero()), "size {n}, scalar {scalar}");
            }
        }
    }

    /// blst's routines run the ADX code only if its CPUID constructor is in the
    /// link.
    #[cfg(all(feature = "cuda", target_arch = "x86_64"))]
    #[test]
    fn blst_runs_adx_on_a_cpu_with_it() {
        let adx = snarkvm_algorithms_cuda::blst_platform_cap() & 1 != 0;
        assert_eq!(adx, std::is_x86_feature_detected!("adx"));
    }
}
