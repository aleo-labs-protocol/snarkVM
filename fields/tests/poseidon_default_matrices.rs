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

//! Checks of the MDS matrices of the default Poseidon parameters.
//!
//! The reference parameter generator of the Poseidon designers, `generate_parameters_grain.sage` in
//! <https://extgit.iaik.tugraz.at/krypto/hadeshash>, draws candidate Cauchy matrices from the Grain LFSR
//! and redraws a candidate that fails one of its checks. `default_poseidon_parameters` runs none of those
//! checks: it takes the candidate that `skip_matrices` selects. These tests run the checks on the matrices
//! that `default_poseidon_parameters` returns, for every field and rate.
//!
//! `algorithm_1`, `algorithm_2` and `algorithm_3` port the functions of the same names in that script,
//! which are its tests for the subspace trails of Grassi, Rechberger and Schofnegger, "Proving Resistance
//! Against Infinitely Long Subspace Trails: How to Choose the Linear Layer" (ToSC 2021(2)). They follow
//! the script, not the pseudocode of the paper: `algorithm_1` of the script looks at eigenspaces where
//! Algorithm 1 of the paper decomposes the space by the minimal polynomial, and `algorithm_3` of the
//! script is `algorithm_2` on powers of the matrix. `inactive_dimensions` decides the property that
//! Algorithm 1 of the paper decides. The ports agree with a Python port of the script on about 2000
//! matrices, most of them weak. They were not compared with the script itself, which needs Sage.
//!
//! As in the script and in the Poseidon sponges, a matrix acts on a column vector,
//! `new_state[i] = sum_j matrix[i][j] * state[j]`, and a partial round applies its one S-box to the state
//! element 0.

use snarkvm_curves::{
    bls12_377::{Fq, Fr},
    edwards_bls12::Fr as EdwardsFr,
};
use snarkvm_fields::{PoseidonDefaultParameters, PoseidonGrainLFSR, PrimeField};
use snarkvm_utilities::BigInteger;

use itertools::{Itertools, iproduct};

type Matrix<F> = Vec<Vec<F>>;

/// The number of square submatrices of a matrix of width 3, 4, ..., 9.
const NUM_MINORS: [usize; 7] = [19, 69, 251, 923, 3431, 12869, 48619];

/// Returns the MDS matrix of the default Poseidon parameters of `F` for the rates 2, 3, ..., 8, each with
/// the name of the field and the rate, for the messages of the assertions.
fn default_matrices<F: PrimeField>() -> Vec<(String, Matrix<F>)> {
    let matrices = [
        F::default_poseidon_parameters::<2>().unwrap().mds,
        F::default_poseidon_parameters::<3>().unwrap().mds,
        F::default_poseidon_parameters::<4>().unwrap().mds,
        F::default_poseidon_parameters::<5>().unwrap().mds,
        F::default_poseidon_parameters::<6>().unwrap().mds,
        F::default_poseidon_parameters::<7>().unwrap().mds,
        F::default_poseidon_parameters::<8>().unwrap().mds,
    ];
    let named = |(rate, matrix): (usize, Matrix<F>)| {
        assert_eq!(matrix.len(), rate + 1);
        assert!(matrix.iter().all(|row| row.len() == rate + 1));
        (format!("{} at rate {rate}", std::any::type_name::<F>()), matrix)
    };
    (2..=8).zip_eq(matrices).map(named).collect()
}

/// Returns the matrix with the given small entries.
fn matrix_from<F: PrimeField, const N: usize>(rows: [[u64; N]; N]) -> Matrix<F> {
    rows.iter().map(|row| row.iter().map(|x| F::from(*x)).collect()).collect()
}

/// Returns the Cauchy matrix `1 / (xs[i] + ys[j])`. No `xs[i] + ys[j]` may be zero.
fn cauchy_matrix<F: PrimeField>(xs: &[F], ys: &[F]) -> Matrix<F> {
    xs.iter().map(|x| ys.iter().map(|y| (*x + y).inverse().unwrap()).collect()).collect()
}

/// Returns a quadratic non-residue of `F`.
fn non_residue<F: PrimeField>() -> F {
    // By Euler's criterion, `a` is a non-residue if and only if `a^((p - 1) / 2) = -1`. Half of the nonzero
    // elements are non-residues, so the search ends.
    (2u64..).map(F::from).find(|a| a.pow(F::modulus_minus_one_div_two()) == -F::one()).unwrap()
}

/// Returns the identity matrix of width `n`.
fn identity<F: PrimeField>(n: usize) -> Matrix<F> {
    (0..n).map(|i| (0..n).map(|j| if i == j { F::one() } else { F::zero() }).collect()).collect()
}

/// Returns `matrix * vector`.
fn mat_vec<F: PrimeField>(matrix: &[Vec<F>], vector: &[F]) -> Vec<F> {
    matrix.iter().map(|row| row.iter().zip_eq(vector).map(|(a, b)| *a * b).sum()).collect()
}

/// Returns `a * b`.
fn mat_mul<F: PrimeField>(a: &[Vec<F>], b: &[Vec<F>]) -> Matrix<F> {
    let column = |j: usize| b.iter().map(move |b_row| b_row[j]);
    a.iter()
        .map(|row| (0..b[0].len()).map(|j| row.iter().zip_eq(column(j)).map(|(x, y)| *x * y).sum()).collect())
        .collect()
}

/// Returns `[matrix^1, matrix^2, ..., matrix^count]`.
fn powers<F: PrimeField>(matrix: &[Vec<F>], count: usize) -> Vec<Matrix<F>> {
    std::iter::successors(Some(matrix.to_vec()), |power| Some(mat_mul(power, matrix))).take(count).collect()
}

/// Returns `true` if `matrix` is a multiple of the identity matrix.
fn is_scalar<F: PrimeField>(matrix: &[Vec<F>]) -> bool {
    let n = matrix.len();
    iproduct!(0..n, 0..n).all(|(i, j)| matrix[i][j] == if i == j { matrix[0][0] } else { F::zero() })
}

/// Returns the reduced row echelon form of `rows` without its zero rows, and its pivot columns.
/// Each row has `n` elements.
fn row_reduce<F: PrimeField>(mut rows: Matrix<F>, n: usize) -> (Matrix<F>, Vec<usize>) {
    let mut pivots = Vec::with_capacity(n);
    for column in 0..n {
        let rank = pivots.len();
        let Some(pivot) = (rank..rows.len()).find(|&row| !rows[row][column].is_zero()) else { continue };
        rows.swap(rank, pivot);
        // The pivot is not zero, so it has an inverse.
        let scale = rows[rank][column].inverse().unwrap();
        rows[rank].iter_mut().for_each(|x| *x *= scale);
        let pivot_row = rows[rank].clone();
        for row in (0..rows.len()).filter(|&row| row != rank) {
            let factor = rows[row][column];
            for (x, y) in rows[row].iter_mut().zip_eq(&pivot_row) {
                *x -= factor * y;
            }
        }
        pivots.push(column);
    }
    rows.truncate(pivots.len());
    (rows, pivots)
}

/// Returns the basis in reduced row echelon form of the subspace of `F^n` that `vectors` span.
/// Two subspaces are equal if and only if these bases are equal.
fn span<F: PrimeField>(vectors: Matrix<F>, n: usize) -> Matrix<F> {
    row_reduce(vectors, n).0
}

/// Returns the rank of the matrix with the given rows of `n` elements.
fn rank<F: PrimeField>(rows: Matrix<F>, n: usize) -> usize {
    row_reduce(rows, n).1.len()
}

/// Returns a basis of the subspace of the vectors `v` of `F^n` such that `rows * v = 0`.
fn kernel<F: PrimeField>(rows: &[Vec<F>], n: usize) -> Matrix<F> {
    let (reduced, pivots) = row_reduce(rows.to_vec(), n);
    let free_columns = (0..n).filter(|column| !pivots.contains(column));
    free_columns
        .map(|free| {
            let mut vector = vec![F::zero(); n];
            vector[free] = F::one();
            for (row, pivot) in reduced.iter().zip_eq(&pivots) {
                vector[*pivot] = -row[free];
            }
            vector
        })
        .collect()
}

/// Returns the intersection of the subspaces of `F^n` that `u` and `w` span, as `span` returns it.
fn intersection<F: PrimeField>(u: &[Vec<F>], w: &[Vec<F>], n: usize) -> Matrix<F> {
    // A vector is in the intersection if and only if every linear form that vanishes on `u` or on `w`
    // vanishes on it.
    let forms = [kernel(u, n), kernel(w, n)].concat();
    span(kernel(&forms, n), n)
}

/// Returns the image under `matrix` of the subspace that `subspace` spans, as `span` returns it.
fn image<F: PrimeField>(matrix: &[Vec<F>], subspace: &[Vec<F>]) -> Matrix<F> {
    span(subspace.iter().map(|vector| mat_vec(matrix, vector)).collect(), matrix.len())
}

/// Returns the determinant of `matrix`.
fn determinant<F: PrimeField>(mut matrix: Matrix<F>) -> F {
    let mut determinant = F::one();
    for column in 0..matrix.len() {
        let Some(pivot) = (column..matrix.len()).find(|&row| !matrix[row][column].is_zero()) else {
            return F::zero();
        };
        if pivot != column {
            matrix.swap(column, pivot);
            determinant = -determinant;
        }
        let (pivot_rows, lower_rows) = matrix.split_at_mut(column + 1);
        let pivot_row = &pivot_rows[column];
        determinant *= pivot_row[column];
        // The pivot is not zero, so it has an inverse.
        let pivot_inverse = pivot_row[column].inverse().unwrap();
        for row in lower_rows {
            let factor = row[column] * pivot_inverse;
            for (x, y) in row[column..].iter_mut().zip_eq(&pivot_row[column..]) {
                *x -= factor * y;
            }
        }
    }
    determinant
}

// A polynomial is the vector of its coefficients, from the constant coefficient up, and its last
// coefficient is not zero. The zero polynomial is the empty vector.

/// Removes the zero coefficients at the end of `coefficients`.
fn trim<F: PrimeField>(mut coefficients: Vec<F>) -> Vec<F> {
    while coefficients.last().is_some_and(|coefficient| coefficient.is_zero()) {
        coefficients.pop();
    }
    coefficients
}

/// Returns `a * b`.
fn poly_mul<F: PrimeField>(a: &[F], b: &[F]) -> Vec<F> {
    if a.is_empty() || b.is_empty() {
        return vec![];
    }
    let mut product = vec![F::zero(); a.len() + b.len() - 1];
    for ((i, x), (j, y)) in iproduct!(a.iter().enumerate(), b.iter().enumerate()) {
        product[i + j] += *x * y;
    }
    product
}

/// Returns the quotient and the remainder of the division of `a` by `b`, which is not zero.
fn poly_div_rem<F: PrimeField>(mut a: Vec<F>, b: &[F]) -> (Vec<F>, Vec<F>) {
    // The last coefficient of a nonzero polynomial is not zero, so it has an inverse.
    let lead_inverse = b[b.len() - 1].inverse().unwrap();
    let mut quotient = vec![F::zero(); (a.len() + 1).saturating_sub(b.len())];
    for i in (0..quotient.len()).rev() {
        quotient[i] = a[i + b.len() - 1] * lead_inverse;
        for (x, y) in a[i..i + b.len()].iter_mut().zip_eq(b) {
            *x -= quotient[i] * y;
        }
    }
    a.truncate(b.len() - 1);
    (quotient, trim(a))
}

/// Returns the monic greatest common divisor of `a` and `b`, which are not both zero.
fn poly_gcd<F: PrimeField>(mut a: Vec<F>, mut b: Vec<F>) -> Vec<F> {
    while !b.is_empty() {
        let remainder = poly_div_rem(a, &b).1;
        a = std::mem::replace(&mut b, remainder);
    }
    // The last coefficient of a nonzero polynomial is not zero, so it has an inverse.
    let lead_inverse = a[a.len() - 1].inverse().unwrap();
    a.iter().map(|coefficient| *coefficient * lead_inverse).collect()
}

/// Returns `base^exponent` modulo `modulus`, whose degree is greater than the degree of `base`.
fn poly_pow_mod<F: PrimeField>(base: &[F], exponent: F::BigInteger, modulus: &[F]) -> Vec<F> {
    let mut power = vec![F::one()];
    for i in (0..exponent.num_bits() as usize).rev() {
        power = poly_div_rem(poly_mul(&power, &power), modulus).1;
        if exponent.get_bit(i) {
            power = poly_div_rem(poly_mul(&power, base), modulus).1;
        }
    }
    power
}

/// Returns the characteristic polynomial `det(x * I - matrix)`.
fn characteristic_polynomial<F: PrimeField>(matrix: &[Vec<F>]) -> Vec<F> {
    // This is the Faddeev-LeVerrier algorithm.
    let n = matrix.len();
    let mut coefficients = vec![F::zero(); n + 1];
    coefficients[n] = F::one();
    let mut auxiliary = identity::<F>(n);
    for k in 1..=n {
        let mut product = mat_mul(matrix, &auxiliary);
        let trace = (0..n).map(|i| product[i][i]).sum::<F>();
        // `k` is at most the width of the matrix, which is less than the characteristic, so it has an inverse.
        coefficients[n - k] = -trace * F::from(k as u64).inverse().unwrap();
        (0..n).for_each(|i| product[i][i] += coefficients[n - k]);
        auxiliary = product;
    }
    coefficients
}

/// Returns the distinct roots in `F` of `polynomial`, whose degree is at least 2.
fn roots<F: PrimeField>(polynomial: &[F]) -> Vec<F> {
    // `x^p - x` is the product of `x - a` over every `a` in `F`, so its greatest common divisor with
    // `polynomial` is the product of `x - a` over the distinct roots `a` of `polynomial`.
    let x = [F::zero(), F::one()];
    let mut x_to_p_minus_x = poly_pow_mod(&x, F::modulus(), polynomial);
    x_to_p_minus_x.resize(x_to_p_minus_x.len().max(2), F::zero());
    x_to_p_minus_x[1] -= F::one();
    let mut factors = vec![poly_gcd(polynomial.to_vec(), trim(x_to_p_minus_x))];

    let mut roots = Vec::with_capacity(factors[0].len() - 1);
    let mut shift = F::zero();
    while let Some(factor) = factors.pop() {
        match factor.len() {
            1 => {}
            2 => roots.push(-factor[0]),
            _ => {
                // `(x + shift)^((p - 1) / 2) - 1` vanishes at `a` if and only if `a + shift` is a nonzero
                // square, which is the case for about half of the roots.
                let mut split = poly_pow_mod(&[shift, F::one()], F::modulus_minus_one_div_two(), &factor);
                split.resize(split.len().max(1), F::zero());
                split[0] -= F::one();
                let divisor = poly_gcd(factor.clone(), trim(split));
                shift += F::one();
                if divisor.len() == 1 || divisor.len() == factor.len() {
                    factors.push(factor);
                } else {
                    factors.push(poly_div_rem(factor, &divisor).0);
                    factors.push(divisor);
                }
            }
        }
    }
    roots
}

/// Returns `true` if `matrix[i][j] = 1 / (x_i + y_j)` for some pairwise distinct `x_i` and some pairwise
/// distinct `y_j`. Every square submatrix of such a matrix is a Cauchy matrix, whose determinant is not
/// zero.
fn is_cauchy<F: PrimeField>(matrix: &[Vec<F>]) -> bool {
    let t = matrix.len();
    // An element that is zero is not an inverse.
    let Some(sums) = matrix.iter().map(|row| row.iter().map(|x| x.inverse()).collect()).collect::<Option<Matrix<F>>>()
    else {
        return false;
    };
    // If `sums[i][j] = x_i + y_j`, then `x_i = sums[i][0] - y_0` and `y_j = sums[0][j] - x_0`, so the `x_i`
    // are pairwise distinct when the `sums[i][0]` are, and the `y_j` when the `sums[0][j]` are. Conversely,
    // if the sum below is zero for every `i` and `j`, then `x_i = sums[i][0]` and
    // `y_j = sums[0][j] - sums[0][0]` are such elements.
    let is_sum = iproduct!(0..t, 0..t).all(|(i, j)| (sums[i][j] - sums[i][0] - sums[0][j] + sums[0][0]).is_zero());
    let xs_are_distinct = sums.iter().map(|row| row[0]).all_unique();
    let ys_are_distinct = sums[0].iter().all_unique();
    is_sum && xs_are_distinct && ys_are_distinct
}

/// Returns the number of square submatrices of `matrix`, and the number of those that are singular.
/// A matrix is MDS if and only if none is singular.
fn count_minors<F: PrimeField>(matrix: &[Vec<F>]) -> (usize, usize) {
    let t = matrix.len();
    let (mut num_minors, mut num_singular) = (0, 0);
    for size in 1..=t {
        for (rows, columns) in iproduct!((0..t).combinations(size), (0..t).combinations(size)) {
            let submatrix = rows.iter().map(|i| columns.iter().map(|j| matrix[*i][*j]).collect()).collect();
            num_minors += 1;
            num_singular += determinant::<F>(submatrix).is_zero() as usize;
        }
    }
    (num_minors, num_singular)
}

/// Returns, for `l = 1, 2, ..., t`, the dimension of the subspace of the `v` such that `(matrix^k * v)[0]`
/// is zero for every `k < l`. These are the differences between two states that reach the S-box of none of
/// `l` consecutive partial rounds. The dimension for `l` is at least `t - l`. The dimension for `t` is zero
/// if and only if no nonzero subspace of `{v : v[0] = 0}` is invariant under `matrix`, that is, if and only
/// if there is no infinitely long invariant subspace trail without active S-boxes.
fn inactive_dimensions<F: PrimeField>(matrix: &[Vec<F>]) -> Vec<usize> {
    let t = matrix.len();
    let powers = [vec![identity(t)], powers(matrix, t - 1)].concat();
    (1..=t).map(|l| t - rank(powers[..l].iter().map(|power| power[0].clone()).collect(), t)).collect()
}

/// A reason for which `algorithm_1` rejects a matrix. `algorithm_1` of the script returns the code.
#[derive(Debug, PartialEq, Eq)]
enum Weakness {
    /// Code 1: a power of the matrix is a multiple of the identity matrix.
    ScalarPower,
    /// Code 2: a power of the matrix has an eigenvector in the inactive subspace of that many rounds.
    InactiveEigenvector,
    /// Code 3: a power of the matrix maps the inactive subspace of some number of rounds to itself.
    InvariantInactiveSubspace,
}

/// Ports `generate_vectorspace` of the script: returns the subspace of the `v` such that `v[0]` and
/// `(matrix^k * v)[0]` for `1 <= k < num_rounds` are zero, as `span` returns it. `powers[k - 1]` is
/// `matrix^k`, and `num_rounds` is at least 1.
fn inactive_subspace<F: PrimeField>(powers: &[Matrix<F>], num_rounds: usize) -> Matrix<F> {
    let t = powers[0].len();
    let rows = powers[..num_rounds - 1].iter().map(|power| power[0][1..].to_vec()).collect::<Vec<_>>();
    span(kernel(&rows, t - 1).into_iter().map(|vector| [vec![F::zero()], vector].concat()).collect(), t)
}

/// Ports `algorithm_1` of the script: looks for subspace trails without active S-boxes through the
/// partial rounds.
fn algorithm_1<F: PrimeField>(matrix: &[Vec<F>]) -> Result<(), Weakness> {
    let t = matrix.len();
    let powers = powers(matrix, t - 1);
    for i in 1..t {
        let power = &powers[i - 1];
        if is_scalar(power) {
            return Err(Weakness::ScalarPower);
        }

        // The script only looks at the eigenvalues in the field.
        let subspace = inactive_subspace(&powers, i);
        let mut eigenvectors = Vec::new();
        for eigenvalue in roots(&characteristic_polynomial(power)) {
            let mut shifted = power.clone();
            (0..t).for_each(|k| shifted[k][k] -= eigenvalue);
            eigenvectors.extend(intersection(&subspace, &kernel(&shifted, t), t));
        }
        // The script also requires that the eigenvectors do not span the whole space. They are in the
        // inactive subspace, so they never do.
        if !span(eigenvectors, t).is_empty() {
            return Err(Weakness::InactiveEigenvector);
        }

        if powers[..i].iter().any(|power| image(power, &subspace) == subspace) {
            return Err(Weakness::InvariantInactiveSubspace);
        }
    }
    Ok(())
}

/// Ports `algorithm_2` of the script, which is Algorithm 2 of the paper: returns `false` if there is an
/// infinitely long invariant subspace trail with active S-boxes, that is, if the vectors
/// `matrix^k * e_0` do not span the whole space.
fn algorithm_2<F: PrimeField>(matrix: &[Vec<F>]) -> bool {
    let t = matrix.len();
    // With one S-box, the only set of active S-boxes is `{0}`. The script intersects the subspace with
    // the span of `e_0` and of the unit vectors of the positions without S-box, which is the whole space.
    let full_space = identity::<F>(t);
    let mut vector = full_space[0].clone();
    let mut subspace = vec![vector.clone()];
    loop {
        let dimension = subspace.len();
        vector = mat_vec(matrix, &vector);
        subspace.push(vector.clone());
        subspace = span(subspace, t);
        if subspace.len() == t || intersection(&subspace, &full_space, t) != subspace {
            return true;
        }
        if subspace.len() <= dimension {
            return false;
        }
    }
}

/// Ports `algorithm_3` of the script: looks for infinitely long iterative subspace trails with active
/// S-boxes, by running `algorithm_2` on `matrix^r` for `2 <= r <= 4 * t`. Returns the first `r` that
/// `algorithm_2` rejects as the error.
fn algorithm_3<F: PrimeField>(matrix: &[Vec<F>]) -> Result<(), usize> {
    let powers = powers(matrix, 4 * matrix.len());
    match (2..).zip(&powers[1..]).find(|(_, power)| !algorithm_2(power)) {
        Some((r, _)) => Err(r),
        None => Ok(()),
    }
}

/// Returns `true` if the script accepts the candidate matrix `1 / (xs[i] + ys[j])`.
fn reference_accepts<F: PrimeField>(xs: &[F], ys: &[F]) -> bool {
    if !xs.iter().chain(ys).all_unique() || iproduct!(xs, ys).any(|(x, y)| (*x + y).is_zero()) {
        return false;
    }
    let matrix = cauchy_matrix(xs, ys);
    algorithm_1(&matrix).is_ok() && algorithm_2(&matrix) && algorithm_3(&matrix).is_ok()
}

/// A matrix with the eigenvector `e_1`, which spans an invariant subspace in `{v : v[0] = 0}`.
fn matrix_with_inactive_eigenvector<F: PrimeField>() -> Matrix<F> {
    matrix_from([[1, 0, 1], [1, 2, 1], [2, 0, 3]])
}

/// A matrix under which `{v : v[0] = 0}` is invariant and contains no eigenvector.
fn matrix_with_invariant_inactive_subspace<F: PrimeField>() -> Matrix<F> {
    let mut matrix = matrix_from([[1, 0, 0], [1, 0, 0], [1, 1, 0]]);
    matrix[1][2] = non_residue();
    matrix
}

/// A matrix with the eigenvector `e_0`, and without invariant subspace in `{v : v[0] = 0}`.
fn matrix_with_active_eigenvector<F: PrimeField>() -> Matrix<F> {
    let mut matrix = matrix_from([[1, 1, 1], [0, 0, 0], [0, 1, 0]]);
    matrix[1][2] = non_residue();
    matrix
}

/// The companion matrix of `x^3 - 5`, whose cube is 5 times the identity matrix.
fn matrix_with_scalar_cube<F: PrimeField>() -> Matrix<F> {
    matrix_from([[0, 0, 5], [1, 0, 0], [0, 1, 0]])
}

/// A matrix without eigenvalue in the field, whose square is a multiple of the identity matrix.
fn matrix_with_scalar_square<F: PrimeField>() -> Matrix<F> {
    let mut matrix = matrix_from([[0, 0, 0, 0], [1, 0, 0, 0], [0, 0, 0, 0], [0, 0, 1, 0]]);
    matrix[0][1] = non_residue();
    matrix[2][3] = non_residue();
    matrix
}

fn check_default_matrices_are_cauchy<F: PrimeField>() {
    for (name, matrix) in default_matrices::<F>() {
        assert!(is_cauchy(&matrix), "{name}");
    }
}

fn check_default_matrices_are_mds<F: PrimeField>() {
    for ((name, matrix), num_minors) in default_matrices::<F>().into_iter().zip_eq(NUM_MINORS) {
        assert_eq!(count_minors(&matrix), (num_minors, 0), "{name}");
    }
}

fn check_default_matrices_pass_subspace_trail_algorithms<F: PrimeField>() {
    for (name, matrix) in default_matrices::<F>() {
        assert_eq!(algorithm_1(&matrix), Ok(()), "{name}");
        assert!(algorithm_2(&matrix), "{name}");
        assert_eq!(algorithm_3(&matrix), Ok(()), "{name}");
    }
}

fn check_default_matrices_have_minimal_inactive_dimensions<F: PrimeField>() {
    for (name, matrix) in default_matrices::<F>() {
        let t = matrix.len();
        assert_eq!(inactive_dimensions(&matrix), (0..t).rev().collect::<Vec<_>>(), "{name}");
    }
}

/// Checks that the script rejects the first `skip_matrices` candidate matrices of the Grain LFSR, and
/// accepts the next one, which is the default matrix.
fn check_skip_matrices<F: PrimeField>() {
    for (entry, (name, matrix)) in F::Parameters::PARAMS_OPT_FOR_CONSTRAINTS.iter().zip_eq(default_matrices::<F>()) {
        let t = matrix.len();
        assert_eq!(entry.rate + 1, t);
        let (full_rounds, partial_rounds) = (entry.full_rounds as u64, entry.partial_rounds as u64);
        let mut lfsr = PoseidonGrainLFSR::new(false, F::size_in_bits() as u64, t as u64, full_rounds, partial_rounds);
        // The round constants come before the matrices.
        for _ in 0..entry.full_rounds + entry.partial_rounds {
            lfsr.get_field_elements_rejection_sampling::<F>(t).unwrap();
        }
        for _ in 0..entry.skip_matrices {
            let candidate = lfsr.get_field_elements_mod_p::<F>(2 * t).unwrap();
            assert!(!reference_accepts(&candidate[..t], &candidate[t..]), "{name}");
        }
        let candidate = lfsr.get_field_elements_mod_p::<F>(2 * t).unwrap();
        assert!(reference_accepts(&candidate[..t], &candidate[t..]), "{name}");
        assert_eq!(cauchy_matrix(&candidate[..t], &candidate[t..]), matrix, "{name}");
    }
}

fn check_helpers<F: PrimeField>() {
    // The polynomial (x - 2) * (x - 3)^2 * (x - 5) * (x - 7) * (x - 11) * (x^2 - non_residue).
    let linear_factor = |root: u64| vec![-F::from(root), F::one()];
    let irreducible_factor = vec![-non_residue::<F>(), F::zero(), F::one()];
    let polynomial =
        [2, 3, 3, 5, 7, 11].into_iter().map(linear_factor).fold(irreducible_factor, |a, b| poly_mul(&a, &b));
    let expected_roots = [2u64, 3, 5, 7, 11].into_iter().map(F::from);
    assert_eq!(
        roots(&polynomial).into_iter().sorted().collect::<Vec<_>>(),
        expected_roots.sorted().collect::<Vec<_>>()
    );

    // The companion matrix of that polynomial, of which it is the characteristic polynomial.
    let n = polynomial.len() - 1;
    let mut companion = vec![vec![F::zero(); n]; n];
    (1..n).for_each(|i| companion[i][i - 1] = F::one());
    (0..n).for_each(|i| companion[i][n - 1] = -polynomial[i]);
    assert_eq!(characteristic_polynomial(&companion), polynomial);
    assert_eq!(determinant(companion.clone()), polynomial[0]);
    assert_eq!(rank(companion, n), n);

    // The planes `{v : v[0] = 0}` and `{v : v[1] = v[2]}` meet in the line that `(0, 1, 1)` spans.
    let u = matrix_from::<F, 3>([[0, 1, 0], [0, 1, 2], [0, 0, 0]]);
    let w = matrix_from::<F, 3>([[1, 1, 1], [3, 1, 1], [1, 2, 2]]);
    assert_eq!(rank(u.clone(), 3), 2);
    assert_eq!(rank(w.clone(), 3), 2);
    assert_eq!(intersection(&u, &w, 3), [[F::zero(), F::one(), F::one()]]);
}

fn check_cauchy_check_rejects<F: PrimeField>() {
    let (xs, ys) = ([1u64, 2, 3].map(F::from), [10u64, 20, 30].map(F::from));
    assert!(is_cauchy(&cauchy_matrix(&xs, &ys)));

    // A matrix that is not of the form `1 / (x_i + y_j)`.
    let mut matrix = cauchy_matrix(&xs, &ys);
    matrix[1][2] += F::one();
    assert!(!is_cauchy(&matrix));
    // A matrix with an element that is zero.
    matrix[1][2] = F::zero();
    assert!(!is_cauchy(&matrix));
    // Two `x_i` that are equal.
    assert!(!is_cauchy(&cauchy_matrix(&[xs[0], xs[1], xs[0]], &ys)));
    // Two `y_j` that are equal.
    assert!(!is_cauchy(&cauchy_matrix(&xs, &[ys[0], ys[1], ys[1]])));
}

fn check_mds_check_rejects<F: PrimeField>() {
    let (xs, ys) = ([1u64, 2, 3].map(F::from), [10u64, 20, 30].map(F::from));
    assert_eq!(count_minors(&cauchy_matrix(&xs, &ys)), (19, 0));

    // A matrix with one element that is zero.
    assert_eq!(count_minors(&matrix_from::<F, 3>([[1, 1, 1], [1, 2, 3], [1, 0, 5]])), (19, 1));
    // A matrix whose only singular submatrix is on the rows 0 and 1 and on the columns 0 and 1.
    assert_eq!(count_minors(&matrix_from::<F, 3>([[1, 2, 1], [2, 4, 1], [1, 3, 5]])), (19, 1));
    // A matrix whose only singular submatrix is the matrix itself.
    assert_eq!(count_minors(&matrix_from::<F, 3>([[1, 1, 2], [1, 2, 5], [2, 3, 7]])), (19, 1));
    // The Cauchy matrix with two `x_i` that are equal, which has two rows that are equal.
    assert_eq!(count_minors(&cauchy_matrix(&[xs[0], xs[1], xs[0]], &ys)).1, 4);
}

fn check_subspace_trail_algorithms_reject<F: PrimeField>() {
    let matrix = matrix_with_inactive_eigenvector::<F>();
    assert_eq!(algorithm_1(&matrix), Err(Weakness::InactiveEigenvector));
    assert!(algorithm_2(&matrix));
    assert_eq!(algorithm_3(&matrix), Ok(()));
    assert_eq!(inactive_dimensions(&matrix), [2, 1, 1]);

    let matrix = matrix_with_invariant_inactive_subspace::<F>();
    assert_eq!(algorithm_1(&matrix), Err(Weakness::InvariantInactiveSubspace));
    assert!(algorithm_2(&matrix));
    assert_eq!(algorithm_3(&matrix), Err(2));
    assert_eq!(inactive_dimensions(&matrix), [2, 2, 2]);

    let matrix = matrix_with_active_eigenvector::<F>();
    assert_eq!(algorithm_1(&matrix), Ok(()));
    assert!(!algorithm_2(&matrix));
    assert_eq!(algorithm_3(&matrix), Err(2));
    assert_eq!(inactive_dimensions(&matrix), [2, 1, 0]);

    let matrix = matrix_with_scalar_cube::<F>();
    assert_eq!(algorithm_1(&matrix), Ok(()));
    assert!(algorithm_2(&matrix));
    assert_eq!(algorithm_3(&matrix), Err(3));
    assert_eq!(inactive_dimensions(&matrix), [2, 1, 0]);

    let matrix = matrix_with_scalar_square::<F>();
    assert_eq!(algorithm_1(&matrix), Err(Weakness::ScalarPower));
    assert!(!algorithm_2(&matrix));
    assert_eq!(algorithm_3(&matrix), Err(2));
    assert_eq!(inactive_dimensions(&matrix), [3, 2, 2, 2]);
}

fn check_reference_rejects<F: PrimeField>() {
    let (xs, ys) = ([1u64, 2, 3].map(F::from), [10u64, 20, 30].map(F::from));
    // An `x_i` that is equal to a `y_j`.
    assert!(!reference_accepts(&xs, &[ys[0], xs[1], ys[2]]));
    // An `x_i + y_j` that is zero.
    assert!(!reference_accepts(&xs, &[ys[0], -xs[1], ys[2]]));
}

#[test]
fn test_default_matrices_are_cauchy() {
    check_default_matrices_are_cauchy::<Fr>();
    check_default_matrices_are_cauchy::<Fq>();
    check_default_matrices_are_cauchy::<EdwardsFr>();
}

#[test]
fn test_default_matrices_are_mds() {
    check_default_matrices_are_mds::<Fr>();
    check_default_matrices_are_mds::<Fq>();
    check_default_matrices_are_mds::<EdwardsFr>();
}

#[test]
fn test_default_matrices_pass_subspace_trail_algorithms() {
    check_default_matrices_pass_subspace_trail_algorithms::<Fr>();
    check_default_matrices_pass_subspace_trail_algorithms::<Fq>();
    check_default_matrices_pass_subspace_trail_algorithms::<EdwardsFr>();
}

#[test]
fn test_default_matrices_have_minimal_inactive_dimensions() {
    check_default_matrices_have_minimal_inactive_dimensions::<Fr>();
    check_default_matrices_have_minimal_inactive_dimensions::<Fq>();
    check_default_matrices_have_minimal_inactive_dimensions::<EdwardsFr>();
}

#[test]
fn test_skip_matrices() {
    check_skip_matrices::<Fr>();
    check_skip_matrices::<Fq>();
    check_skip_matrices::<EdwardsFr>();
}

#[test]
fn test_helpers() {
    check_helpers::<Fr>();
    check_helpers::<Fq>();
    check_helpers::<EdwardsFr>();
}

#[test]
fn test_cauchy_check_rejects() {
    check_cauchy_check_rejects::<Fr>();
    check_cauchy_check_rejects::<Fq>();
    check_cauchy_check_rejects::<EdwardsFr>();
}

#[test]
fn test_mds_check_rejects() {
    check_mds_check_rejects::<Fr>();
    check_mds_check_rejects::<Fq>();
    check_mds_check_rejects::<EdwardsFr>();
}

#[test]
fn test_subspace_trail_algorithms_reject() {
    check_subspace_trail_algorithms_reject::<Fr>();
    check_subspace_trail_algorithms_reject::<Fq>();
    check_subspace_trail_algorithms_reject::<EdwardsFr>();
}

#[test]
fn test_reference_rejects() {
    check_reference_rejects::<Fr>();
    check_reference_rejects::<Fq>();
    check_reference_rejects::<EdwardsFr>();
}
