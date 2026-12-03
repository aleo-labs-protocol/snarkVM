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

#[allow(unused_imports)]
use blst::*;

use core::ffi::c_void;
use snarkvm_curves::bls12_377::{Fr, G1Affine, G1Projective};
use snarkvm_utilities::BigInteger256;
use std::any::TypeId;
sppark::cuda_error!();

#[repr(C)]
pub enum NTTInputOutputOrder {
    NN = 0,
    NR = 1,
    RN = 2,
    RR = 3,
}

#[repr(C)]
pub enum NTTDirection {
    Forward = 0,
    Inverse = 1,
}

#[repr(C)]
pub enum NTTType {
    Standard = 0,
    Coset = 1,
}

unsafe extern "C" {
    fn snarkvm_cuda_device_count() -> usize;

    fn snarkvm_cuda_max_lg_domain_size() -> u32;

    fn snarkvm_cuda_pool_elements() -> usize;

    fn snarkvm_cuda_device_memory(free: *mut usize, total: *mut usize) -> bool;

    #[allow(clippy::too_many_arguments)]
    fn snarkvm_lineval_interpolate_mul(
        out: *mut core::ffi::c_void,
        evals: *const core::ffi::c_void,
        ncols: usize,
        assignment: *const core::ffi::c_void,
        assignment_len: usize,
        lg_domain_size: u32,
        lg_mul_domain: u32,
    ) -> cuda::Error;

    fn snarkvm_mul_coset(
        out: *mut core::ffi::c_void,
        a: *const core::ffi::c_void,
        a_len: usize,
        b: *const core::ffi::c_void,
        b_len: usize,
        lg_domain_size: u32,
    ) -> cuda::Error;

    #[allow(clippy::too_many_arguments)]
    fn snarkvm_fourth_round_chain(
        a_out: *mut core::ffi::c_void,
        b_out: *mut core::ffi::c_void,
        g_out: *mut core::ffi::c_void,
        lhs_out: *mut core::ffi::c_void,
        f0_out: *mut core::ffi::c_void,
        row: *const core::ffi::c_void,
        col: *const core::ffi::c_void,
        rcv: *const core::ffi::c_void,
        d_evals: *const core::ffi::c_void,
        len: usize,
        lg_domain_size: u32,
        lg_mul_domain: u32,
        q_len: usize,
        alpha: *const core::ffi::c_void,
        beta: *const core::ffi::c_void,
        coeff: *const core::ffi::c_void,
        b_scale: *const core::ffi::c_void,
        a_scale: *const core::ffi::c_void,
        selector_mult: *const core::ffi::c_void,
        keep: *const *mut c_void,
        kept_lens: *mut usize,
    ) -> cuda::Error;

    fn snarkvm_fourth_round_polys(
        a_out: *mut core::ffi::c_void,
        b_out: *mut core::ffi::c_void,
        f_out: *mut core::ffi::c_void,
        row: *const core::ffi::c_void,
        col: *const core::ffi::c_void,
        rcv: *const core::ffi::c_void,
        len: usize,
        lg_domain_size: u32,
        alpha: *const core::ffi::c_void,
        beta: *const core::ffi::c_void,
        coeff: *const core::ffi::c_void,
        b_scale: *const core::ffi::c_void,
        a_scale: *const core::ffi::c_void,
    ) -> cuda::Error;

    fn snarkvm_ntt(
        inout: *mut core::ffi::c_void,
        lg_domain_size: u32,
        ntt_order: NTTInputOutputOrder,
        ntt_direction: NTTDirection,
        ntt_type: NTTType,
    ) -> cuda::Error;

    fn snarkvm_polymul(
        out: *mut core::ffi::c_void,
        pcount: usize,
        polynomials: *const core::ffi::c_void,
        plens: *const core::ffi::c_void,
        ecount: usize,
        evaluations: *const core::ffi::c_void,
        elens: *const core::ffi::c_void,
        lg_domain_size: u32,
    ) -> cuda::Error;

    fn snarkvm_blst_platform_cap() -> core::ffi::c_int;
    fn snarkvm_accumulate_open(
        out: *mut core::ffi::c_void,
        out_len: usize,
        nterms: usize,
        polys: *const *const core::ffi::c_void,
        lens: *const usize,
        coeffs: *const core::ffi::c_void,
        z: *const core::ffi::c_void,
        bases: *const core::ffi::c_void,
        nbases: usize,
        ffi_affine_size: usize,
        d_bases: *const core::ffi::c_void,
        d_offset: usize,
        d_polys: *const *const c_void,
    ) -> cuda::Error;

    fn snarkvm_msm(
        out: *mut c_void,
        points_with_infinity: *const c_void,
        npoints: usize,
        scalars: *const c_void,
        ffi_affine_sz: usize,
        mont: bool,
        d_bases: *const c_void,
        d_offset: usize,
        d_scalars: *const c_void,
    ) -> cuda::Error;

    fn snarkvm_bases_status() -> cuda::Error;

    fn snarkvm_bases_alloc(d_out: *mut *mut c_void, bytes_out: *mut usize, npoints: usize) -> cuda::Error;

    fn snarkvm_bases_upload_at(
        d: *mut c_void,
        offset: usize,
        points: *const c_void,
        npoints: usize,
        ffi_affine_sz: usize,
    ) -> cuda::Error;

    fn snarkvm_cuda_window_points() -> usize;

    fn snarkvm_resident_upload(
        d_out: *mut *mut c_void,
        srcs: *const *const c_void,
        count: usize,
        bytes: usize,
    ) -> cuda::Error;

    fn snarkvm_resident_download(out: *mut c_void, d: *const c_void, bytes: usize) -> cuda::Error;

    fn snarkvm_resident_reserve(out: *mut *mut c_void, n: usize, bytes: usize) -> cuda::Error;

    fn snarkvm_device_evaluate(out: *mut c_void, d: *const c_void, len: usize, z: *const c_void) -> cuda::Error;

    fn snarkvm_device_combine(
        keep: *mut *mut c_void,
        trimmed: *mut usize,
        nterms: usize,
        d_polys: *const *const c_void,
        lens: *const usize,
        coeffs: *const c_void,
        out_len: usize,
    ) -> cuda::Error;

    fn snarkvm_bases_release(d: *mut c_void);
}

///////////////////////////////////////////////////////////////////////////////
// Rust functions
///////////////////////////////////////////////////////////////////////////////

// The C++ reads `fr_t` as 32 bytes, an affine point as 104 bytes, and writes
// `point_t` as 144 bytes. `snarkvm-curves` asserts the offset of `infinity`.
const _: () = assert!(
    size_of::<Fr>() == 32
        && size_of::<BigInteger256>() == 32
        && size_of::<G1Affine>() == 104
        && size_of::<G1Projective>() == 144
);

/// Bytes of `fr_t`, which the C++ reads every field-element buffer as.
const FR_BYTES: usize = size_of::<Fr>();

/// Panics unless `T` is `Expected`. The FFI takes `c_void` pointers and the C++
/// is compiled for BLS12-377, so another type of the same width, such as
/// another curve's scalar field, would be computed with the wrong modulus.
#[track_caller]
fn assert_type<T: 'static, Expected: 'static>() {
    assert!(
        TypeId::of::<T>() == TypeId::of::<Expected>(),
        "the C++ reads this as {}, got {}",
        std::any::type_name::<Expected>(),
        std::any::type_name::<T>()
    );
}

/// Panics unless a domain of `2^lg` is within sppark's NTT bound, which sppark
/// checks only with an `assert` that a release build drops.
#[track_caller]
fn assert_ntt_domain(lg: u32) {
    let max = unsafe { snarkvm_cuda_max_lg_domain_size() };
    assert!(lg <= max, "a domain of 2^{lg} exceeds the NTT's limit of 2^{max}");
}

/// Whether the build found nvcc and compiled the kernels. Without nvcc this
/// crate still builds, so a workspace build, clippy and rust-analyzer need no
/// nvcc, but nothing it declares links.
pub const HAVE_NVCC: bool = cfg!(have_nvcc);

/// How many CUDA devices the runtime reports. Zero means none, or that the
/// runtime could not be queried at all. sppark uses only those of compute
/// capability 7.0 or later that support cooperative launch.
pub fn device_count() -> usize {
    unsafe { snarkvm_cuda_device_count() }
}

/// Whether copies can be kept on the device: sppark uses exactly one GPU, and
/// the device is set up. This sets the device up if it is not, and a failed
/// setup is never retried.
pub fn resident_supported() -> bool {
    // SAFETY: no arguments.
    unsafe { snarkvm_bases_status() }.code == 0
}

/// Free and total memory in bytes of the first device sppark uses, which holds
/// the resident copies, or `None` if there is no such device or the runtime
/// cannot say.
pub fn device_memory() -> Option<(usize, usize)> {
    let (mut free, mut total) = (0, 0);
    // SAFETY: writes two `usize`s.
    unsafe { snarkvm_cuda_device_memory(&mut free, &mut total) }.then_some((free, total))
}

/// The largest domain over which `PolyMultiplier::multiply` fits the pool, as
/// an element count. Zero means there is no usable pool.
///
/// Compare `CircuitInfo::num_constraints`, rounded up to a power of two, and
/// refuse above it. The bound is conservative, and passing it does not promise
/// the proof fits: the prover's multiplies, [`mul_coset`] and the fourth
/// round's chain, allocate from the async mempool without consulting the pool.
///
/// `snarkvm_t::PolyMul` admits a domain up to a quarter of
/// [`pool_elements()`], and `PolyMultiplier::multiply` asks for `2n` to
/// multiply two polynomials over a domain of `n`, so the bound is `pool / 8`.
/// The factor depends on the prover: a multiply of three polynomials would make
/// it `pool / 16`. The contract test in `fft::domain` checks it.
///
/// This builds the pool if it is not built, and a failed build is never
/// retried, so calling it before the device is ready latches the failure for
/// the life of the process. [`device_count()`] has no such side effect.
pub fn max_domain() -> usize {
    unsafe { snarkvm_cuda_pool_elements() / 8 }
}

/// Elements the pool reserves per device per stream slot.
///
/// `snarkvm_t::NTT` refuses a domain above it and `snarkvm_t::PolyMul` above a
/// quarter of it. It is for diagnostics, not a refusal criterion: use
/// [`max_domain()`] for that. Zero, and the construction side effect, are as
/// for [`max_domain()`].
pub fn pool_elements() -> usize {
    unsafe { snarkvm_cuda_pool_elements() }
}

/// Interpolate `evals` over the variable domain and multiply by `assignment`,
/// without the interpolated polynomial leaving the device.
///
/// The result is the product over the multiply's domain, untrimmed: the caller
/// trims it.
#[allow(clippy::too_many_arguments)]
pub fn lineval_interpolate_mul<T: 'static>(
    out: &mut [T],
    evals: &[T],
    assignment: &[T],
    lg_domain_size: u32,
    lg_mul_domain: u32,
) -> Result<(), cuda::Error> {
    assert_type::<T, Fr>();
    assert_ntt_domain(lg_domain_size);
    assert_ntt_domain(lg_mul_domain);
    assert!(lg_domain_size > 0, "the interpolation faults on a one-element domain");
    let domain = 1usize << lg_domain_size;
    let mul_domain = 1usize << lg_mul_domain;
    assert_eq!(evals.len(), domain, "the evaluations must fill the variable domain exactly");
    assert!(assignment.len() <= domain, "the assignment does not fit the variable domain");
    assert!(mul_domain >= 2 * domain, "the product does not fit its domain");
    assert_eq!(out.len(), mul_domain, "the output is the multiply's domain");
    let err = unsafe {
        snarkvm_lineval_interpolate_mul(
            out.as_mut_ptr() as *mut core::ffi::c_void,
            evals.as_ptr() as *const core::ffi::c_void,
            evals.len(),
            assignment.as_ptr() as *const core::ffi::c_void,
            assignment.len(),
            lg_domain_size,
            lg_mul_domain,
        )
    };
    if err.code != 0 { Err(err) } else { Ok(()) }
}

/// The product of two polynomials on the coset with the device NTT's shift `g`:
/// for `a * b = L + X^n H`, `out` receives the `n` coefficients of `L + g^n H`.
///
/// It allocates from the async mempool, not the pool.
///
/// # Errors
///
/// `cudaErrorInvalidValue` for a domain of one element, or above sppark's
/// `MAX_LG_DOMAIN_SIZE`.
pub fn mul_coset<T: 'static>(out: &mut [T], a: &[T], b: &[T], lg_domain_size: u32) -> Result<(), cuda::Error> {
    assert_type::<T, Fr>();
    let domain = 1usize << lg_domain_size;
    assert_eq!(out.len(), domain, "the output is one coefficient per domain element");
    assert!(a.len() <= domain && b.len() <= domain, "an operand does not fit its domain");
    // SAFETY: `out` holds the `domain` elements the kernel writes, and the kernel
    // reads `a` and `b` only up to their lengths.
    let err = unsafe {
        snarkvm_mul_coset(
            out.as_mut_ptr() as *mut core::ffi::c_void,
            a.as_ptr() as *const core::ffi::c_void,
            a.len(),
            b.as_ptr() as *const core::ffi::c_void,
            b.len(),
            lg_domain_size,
        )
    };
    if err.code != 0 { Err(err) } else { Ok(()) }
}

/// The fourth round's chain, from the evaluations to the selector's output,
/// without the polynomials leaving the device.
///
/// Where [`fourth_round_polys`] returns `a`, `b` and `f`, this continues
/// through the shift into `g`, the `b*f` multiply, the subtraction, and the
/// vanishing divide or, with `lg_mul_domain == lg_domain_size`, the coset's
/// constant, with the selector's scaling.
///
/// # Contracts
///
/// - `selector_mult` is `src_domain.size_as_field_element *
///   target_domain.size_inv`, without the combiner, which the fifth round
///   applies, and with `lg_mul_domain == lg_domain_size` also `1 / (g^n - 1)`.
///   A wrong value is not detected.
/// - `q_len` is an upper bound on the quotient's length for `h = a_poly - b*f`.
///   Pass `domain - 1`, which always holds since `deg(b*f) <= 2 * domain - 2`.
///   With `lg_mul_domain == lg_domain_size` it must be below `domain`. A bound
///   that is too small is refused with `cudaErrorAssert`.
///
/// On one GPU, if the resident pool can hold them, the device keeps `a`, `b`,
/// `g` and `lhs`, returned as `Ok([a, b, g, lhs])` at their trimmed lengths.
/// Otherwise they come back as `Err` with `domain`, `domain`, `domain - 1` and
/// `q_len` untrimmed coefficients. Build `g` through something that trims, or
/// `check_degrees_and_bounds` rejects it against `g_m`'s degree bound.
///
/// # Errors
///
/// `cudaErrorAssert` means the vanishing polynomial did not divide `h` exactly:
/// a non-zero remainder, or a quotient with terms above `q_len`. With
/// `lg_mul_domain == lg_domain_size` the chain multiplies on the device's coset
/// and does not divide, so `selector_mult` must also carry `1 / (g^n - 1)`, and
/// only the terms above `q_len` are checked.
/// `cudaErrorInvalidValue` means a shape was invalid.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn fourth_round_chain<T: 'static>(
    q_len: usize,
    f0_out: &mut T,
    row: &[T],
    col: &[T],
    rcv: &[T],
    lg_domain_size: u32,
    lg_mul_domain: u32,
    alpha: &T,
    beta: &T,
    coeff: &T,
    b_scale: &T,
    a_scale: &T,
    selector_mult: &T,
) -> Result<Result<[DevicePoly; 4], [Vec<T>; 4]>, cuda::Error> {
    assert_type::<T, Fr>();
    assert_ntt_domain(lg_domain_size);
    assert_ntt_domain(lg_mul_domain);
    let len = row.len();
    assert_eq!(col.len(), len, "row and col are evaluations over the same domain");
    assert_eq!(rcv.len(), len, "row_col_val is over the same domain");
    let domain = 1usize << lg_domain_size;
    let mul_domain = 1usize << lg_mul_domain;
    assert!(len <= domain, "evaluations do not fit the domain they interpolate over");
    let half = mul_domain == domain;
    assert!(half || mul_domain >= 2 * domain, "the product does not fit its domain");
    assert!(q_len <= domain, "the single-step branch needs q_len <= domain");
    assert!(!half || q_len < domain, "the half-size check needs a term above q_len");
    assert!(half || q_len + domain <= mul_domain);
    let sizes = [domain, domain, domain - 1, q_len];
    let host = || sizes.map(Vec::<T>::with_capacity);
    if len == 0 {
        // SAFETY: `T` is `Fr`, whose zero is all zero bytes.
        unsafe { (f0_out as *mut T).write_bytes(0, 1) };
        let mut outs = host();
        for (out, n) in outs.iter_mut().zip(sizes) {
            // SAFETY: each output has capacity for `n` elements, all set to
            // the zero `Fr`, which is all zero bytes.
            unsafe {
                out.as_mut_ptr().write_bytes(0, n);
                out.set_len(n);
            }
        }
        return Ok(Err(outs));
    }
    // Below the early return: an empty input never reaches the transform.
    assert!(lg_domain_size > 0, "the interpolations fault on a one-element domain");
    let hit = resident_evals::lookup([row, col, rcv]);
    let kept = device_poly::reserve(domain);
    let mut outs = if kept.is_some() { Default::default() } else { host() };
    let keep = kept.as_ref().map(|k| k.each_ref().map(|b| b.ptr as *mut c_void));
    let mut kept_lens = [0usize; 4];
    let [a, b, g, lhs] = outs.each_mut().map(|out| out.as_mut_ptr() as *mut c_void);
    let err = unsafe {
        snarkvm_fourth_round_chain(
            a,
            b,
            g,
            lhs,
            f0_out as *mut _ as *mut core::ffi::c_void,
            row.as_ptr() as *const core::ffi::c_void,
            col.as_ptr() as *const core::ffi::c_void,
            rcv.as_ptr() as *const core::ffi::c_void,
            hit.ptr(),
            len,
            lg_domain_size,
            lg_mul_domain,
            q_len,
            alpha as *const _ as *const core::ffi::c_void,
            beta as *const _ as *const core::ffi::c_void,
            coeff as *const _ as *const core::ffi::c_void,
            b_scale as *const _ as *const core::ffi::c_void,
            a_scale as *const _ as *const core::ffi::c_void,
            selector_mult as *const _ as *const core::ffi::c_void,
            keep.as_ref().map_or(std::ptr::null(), |k| k.as_ptr()),
            kept_lens.as_mut_ptr(),
        )
    };
    if err.code != 0 {
        return Err(err);
    }
    if let Some(kept) = kept {
        return Ok(Ok(device_poly::adopt(kept, kept_lens, sizes)));
    }
    for (out, n) in outs.iter_mut().zip(sizes) {
        // SAFETY: with nothing kept, the C++ wrote all `n` of each output.
        unsafe { out.set_len(n) };
        device_poly::count_download(n * FR_BYTES);
    }
    Ok(Err(outs))
}

/// The fourth round's `a`, `b` and `f` polynomials on K for one
/// `(circuit, matrix)`, interpolated on the device.
///
/// Outputs are domain-sized, not `len`-sized: the interpolation runs over the
/// whole domain, as `interpolate_with_pc` does after resizing with zeros.
///
/// Only tests call this. It is the first half of [`fourth_round_chain`], whose
/// vanishing division refuses inputs that are not a valid round-four state, so
/// tests that drive the first half with arbitrary inputs need it on its own.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn fourth_round_polys<T: 'static>(
    a_out: &mut [T],
    b_out: &mut [T],
    f_out: &mut [T],
    row: &[T],
    col: &[T],
    rcv: &[T],
    lg_domain_size: u32,
    alpha: &T,
    beta: &T,
    coeff: &T,
    b_scale: &T,
    a_scale: &T,
) -> Result<(), cuda::Error> {
    assert_type::<T, Fr>();
    assert_ntt_domain(lg_domain_size);
    let len = row.len();
    assert_eq!(col.len(), len, "row and col are evaluations over the same domain");
    assert_eq!(rcv.len(), len, "row_col_val is over the same domain");
    let domain = 1usize << lg_domain_size;
    assert!(len <= domain, "evaluations do not fit the domain they interpolate over");
    assert_eq!(a_out.len(), domain, "outputs are domain-sized, not len-sized");
    assert_eq!(b_out.len(), domain);
    assert_eq!(f_out.len(), domain);
    if len == 0 {
        return Ok(());
    }
    // Below the early return: an empty input never reaches the transform.
    assert!(lg_domain_size > 0, "the interpolations fault on a one-element domain");
    let err = unsafe {
        snarkvm_fourth_round_polys(
            a_out.as_mut_ptr() as *mut core::ffi::c_void,
            b_out.as_mut_ptr() as *mut core::ffi::c_void,
            f_out.as_mut_ptr() as *mut core::ffi::c_void,
            row.as_ptr() as *const core::ffi::c_void,
            col.as_ptr() as *const core::ffi::c_void,
            rcv.as_ptr() as *const core::ffi::c_void,
            len,
            lg_domain_size,
            alpha as *const _ as *const core::ffi::c_void,
            beta as *const _ as *const core::ffi::c_void,
            coeff as *const _ as *const core::ffi::c_void,
            b_scale as *const _ as *const core::ffi::c_void,
            a_scale as *const _ as *const core::ffi::c_void,
        )
    };
    if err.code != 0 { Err(err) } else { Ok(()) }
}

/// Compute an in-place NTT on the input data.
///
/// A domain larger than the device pool is refused with
/// `cudaErrorNotSupported`, whose message names the domain and the limit.
#[allow(non_snake_case)]
pub fn NTT<T: 'static>(
    domain_size: usize,
    inout: &mut [T],
    ntt_order: NTTInputOutputOrder,
    ntt_direction: NTTDirection,
    ntt_type: NTTType,
) -> Result<(), cuda::Error> {
    assert_type::<T, Fr>();
    // Zero passes the power-of-two test, and `trailing_zeros()` is then 64,
    // which the C++ shifts by.
    if domain_size == 0 || (domain_size & (domain_size - 1)) != 0 {
        panic!("domain_size must be a non-zero power of 2, got {domain_size}");
    }
    // The C++ reads and writes `domain_size` elements through this pointer.
    assert_eq!(inout.len(), domain_size, "the buffer must be exactly the domain the NTT runs over");
    let lg_domain_size = domain_size.trailing_zeros();

    let err = unsafe {
        snarkvm_ntt(inout.as_mut_ptr() as *mut core::ffi::c_void, lg_domain_size, ntt_order, ntt_direction, ntt_type)
    };

    if err.code != 0 {
        return Err(err);
    }
    Ok(())
}

/// Whether [`polymul`] can multiply this many operands over a domain of this
/// size. Two or more operands over a one-element domain reach
/// `Polynomial::Mul`, which launches `1 << 31` threads for it.
pub fn polymul_supports(domain_size: usize, operands: usize) -> bool {
    domain_size > 1 || operands < 2
}

/// Compute a polynomial multiply
pub fn polymul<T: std::clone::Clone + 'static>(
    domain: usize,
    polynomials: &[&[T]],
    evaluations: &[&[T]],
    zero: &T,
) -> Result<Vec<T>, cuda::Error> {
    assert_type::<T, Fr>();
    let initial_domain_size = domain;
    if initial_domain_size == 0 || (initial_domain_size & (initial_domain_size - 1)) != 0 {
        panic!("domain_size must be a non-zero power of 2, got {initial_domain_size}");
    }
    assert!(
        polymul_supports(initial_domain_size, polynomials.len() + evaluations.len()),
        "Polynomial::Mul cannot multiply {} operands over a one-element domain",
        polynomials.len() + evaluations.len()
    );
    // The C++ copies each polynomial into a domain-sized buffer, and reads
    // each evaluation as a full domain.
    assert!(
        polynomials.iter().all(|p| p.len() <= initial_domain_size),
        "a polynomial is longer than the domain of {initial_domain_size}"
    );
    assert!(
        evaluations.iter().all(|e| e.len() == initial_domain_size),
        "an evaluation does not fill the domain of {initial_domain_size}"
    );

    let lg_domain_size = initial_domain_size.trailing_zeros();

    let mut pptrs = Vec::with_capacity(polynomials.len());
    let mut plens = Vec::with_capacity(polynomials.len());
    for polynomial in polynomials {
        pptrs.push(polynomial.as_ptr() as *const core::ffi::c_void);
        plens.push(polynomial.len());
    }
    let mut eptrs = Vec::with_capacity(evaluations.len());
    let mut elens = Vec::with_capacity(evaluations.len());
    for evaluation in evaluations {
        eptrs.push(evaluation.as_ptr() as *const core::ffi::c_void);
        elens.push(evaluation.len());
    }

    let mut out = vec![zero.clone(); initial_domain_size];
    let err = unsafe {
        snarkvm_polymul(
            out.as_mut_ptr() as *mut core::ffi::c_void,
            pptrs.len(),
            pptrs.as_ptr() as *const core::ffi::c_void,
            plens.as_ptr() as *const core::ffi::c_void,
            eptrs.len(),
            eptrs.as_ptr() as *const core::ffi::c_void,
            elens.as_ptr() as *const core::ffi::c_void,
            lg_domain_size,
        )
    };

    if err.code != 0 {
        return Err(err);
    }
    Ok(out)
}

/// The opening's chain in one call: accumulate `Σ coeffs[j] · polys[j]`, divide
/// the result by `X - z`, and commit to the quotient, without the polynomial
/// leaving the device.
///
/// Returns the same curve point as
/// `VariableBase::msm_field(&bases[..out_len - 1], &quotient.coeffs)`
/// where `quotient` is `combined.divide_by_monic_linear(z).0`;
/// `accumulate_open_matches_the_host_sequence` checks it.
///
/// A device-only term passes no host coefficients and is read from the device
/// at its own length.
///
/// # Panics
///
/// If `out_len < 2`, any term is longer than `out_len`, or `bases` is shorter
/// than `out_len - 1`.
pub fn accumulate_open<Affine: 'static, Projective: 'static, F>(
    out_len: usize,
    terms: &[(F, &[F], &DeviceCopy)],
    z: &F,
    bases: &[Affine],
) -> Result<Projective, cuda::Error>
where
    F: Copy + 'static,
{
    assert_type::<Affine, G1Affine>();
    assert_type::<Projective, G1Projective>();
    assert_type::<F, Fr>();
    assert!(out_len >= 2, "a quotient needs at least two coefficients");
    assert!(bases.len() >= out_len - 1, "{} bases for a quotient of {}", bases.len(), out_len - 1);

    let hit = resident::lookup(&bases[..out_len - 1]);
    let mut polys: Vec<*const core::ffi::c_void> = Vec::with_capacity(terms.len());
    let mut lens: Vec<usize> = Vec::with_capacity(terms.len());
    let mut coeffs: Vec<F> = Vec::with_capacity(terms.len());
    let mut d_polys: Vec<*const c_void> = Vec::with_capacity(terms.len());
    for (coeff, poly, device) in terms {
        let (host, len, d) = device.term(poly);
        assert!(len <= out_len, "term of {len} exceeds the output of {out_len}");
        polys.push(host);
        lens.push(len);
        coeffs.push(*coeff);
        d_polys.push(d);
    }

    // Assumed initialised only after the call succeeds, as in `msm`.
    let mut ret = std::mem::MaybeUninit::<Projective>::uninit();
    let err = unsafe {
        snarkvm_accumulate_open(
            ret.as_mut_ptr() as *mut core::ffi::c_void,
            out_len,
            terms.len(),
            polys.as_ptr(),
            lens.as_ptr(),
            coeffs.as_ptr() as *const core::ffi::c_void,
            z as *const _ as *const core::ffi::c_void,
            bases as *const _ as *const core::ffi::c_void,
            bases.len(),
            std::mem::size_of::<Affine>(),
            hit.ptr(),
            hit.offset(),
            d_polys.as_ptr(),
        )
    };
    if err.code != 0 {
        return Err(err);
    }
    // SAFETY: the C++ writes `*out` on every success path, the same guarantee
    // `msm` relies on.
    Ok(unsafe { ret.assume_init() })
}

/// Compute a multi-scalar multiplication.
///
/// `Fr` scalars are in Montgomery form, and the GPU kernel that extracts
/// Pippenger digits reduces them. `BigInteger256` scalars were reduced on the
/// CPU.
pub fn msm<Affine: 'static, Projective: 'static, Scalar: 'static>(
    points: &[Affine],
    scalars: &[Scalar],
) -> Result<Projective, cuda::Error> {
    assert_type::<Affine, G1Affine>();
    assert_type::<Projective, G1Projective>();
    let mont = TypeId::of::<Scalar>() == TypeId::of::<Fr>();
    assert!(
        mont || TypeId::of::<Scalar>() == TypeId::of::<BigInteger256>(),
        "the C++ reads these scalars as Fr or BigInteger256, got {}",
        std::any::type_name::<Scalar>()
    );

    msm_inner(points, scalars.as_ptr() as *const c_void, scalars.len(), mont, std::ptr::null())
}

/// [`msm`] with `Fr` scalars that are only on the device.
pub fn msm_device<Affine: 'static, Projective: 'static>(
    points: &[Affine],
    scalars: &DevicePoly,
) -> Result<Projective, cuda::Error> {
    assert_type::<Affine, G1Affine>();
    assert_type::<Projective, G1Projective>();
    msm_inner(points, std::ptr::null(), scalars.len(), true, scalars.read())
}

fn msm_inner<Affine: 'static, Projective: 'static>(
    points: &[Affine],
    scalars: *const c_void,
    npoints: usize,
    mont: bool,
    d_scalars: *const c_void,
) -> Result<Projective, cuda::Error> {
    if npoints > points.len() {
        panic!("length mismatch {} points < {} scalars", points.len(), npoints)
    }
    let hit = resident::lookup(&points[..npoints]);
    let mut ret = std::mem::MaybeUninit::<Projective>::uninit();
    let err = unsafe {
        snarkvm_msm(
            ret.as_mut_ptr() as *mut c_void,
            points as *const _ as *const c_void,
            npoints,
            scalars,
            std::mem::size_of::<Affine>(),
            mont,
            hit.ptr(),
            hit.offset(),
            d_scalars,
        )
    };
    if err.code != 0 {
        return Err(err);
    }
    // SAFETY: the C++ writes `*out` whenever it returns success.
    Ok(unsafe { ret.assume_init() })
}

/// The CPU features blst's routines run with. Bit 0 is ADX.
#[doc(hidden)]
pub fn blst_platform_cap() -> i32 {
    unsafe { snarkvm_blst_platform_cap() }
}

pub mod device_poly;
pub use device_poly::{DeviceCopy, DevicePoly};

pub mod resident;

pub mod resident_evals;

/// Argument guards that a caller can trip.
///
/// The device-failure paths — `cudaSetDevice` throwing, the pool allocation
/// failing — cannot be provoked from a test, so nothing here covers them.
#[cfg(all(test, have_nvcc))]
mod argument_guards {
    use super::Fr;

    /// An empty input returns zeroes at the lengths the host path returns,
    /// without the device.
    #[test]
    fn fourth_round_chain_of_nothing_is_zeroes_at_the_host_lengths() {
        let z = Fr::default();
        let mut f0 = Fr::from(7u128);
        let out = super::fourth_round_chain(7, &mut f0, &[], &[], &[], 4, 5, &z, &z, &z, &z, &z, &z)
            .map_err(|e| e.code)
            .expect("an empty input reaches no device")
            .expect_err("an empty input keeps nothing");
        assert_eq!(out.each_ref().map(Vec::len), [16, 16, 15, 7]);
        assert!(out.iter().flatten().all(|x| *x == z));
        assert!(f0 == z, "f(0) of nothing is zero");
    }

    /// Zero passes the power-of-two test, so it has a check of its own.
    #[test]
    #[should_panic(expected = "non-zero power of 2")]
    fn ntt_refuses_a_zero_domain() {
        let mut v: Vec<Fr> = Vec::new();
        let _ = super::NTT(
            0,
            &mut v,
            super::NTTInputOutputOrder::NN,
            super::NTTDirection::Forward,
            super::NTTType::Standard,
        );
    }

    #[test]
    #[should_panic(expected = "non-zero power of 2")]
    fn polymul_refuses_a_zero_domain() {
        let one = [Fr::default()];
        let polys: Vec<&[Fr]> = vec![&one, &one];
        let _ = super::polymul(0, &polys, &[], &Fr::default());
    }

    /// The C++ transforms `domain_size` elements through this pointer and has
    /// no length to check, so a short buffer is an overrun.
    #[test]
    #[should_panic(expected = "exactly the domain")]
    fn ntt_refuses_a_buffer_shorter_than_its_domain() {
        let mut v = vec![Fr::default(); 2];
        let _ = super::NTT(
            4,
            &mut v,
            super::NTTInputOutputOrder::NN,
            super::NTTDirection::Forward,
            super::NTTType::Standard,
        );
    }

    /// The staging buffer is sliced at `domain_size` strides and the
    /// single-polynomial path memcpys the input's own length into an output
    /// allocated at `domain_size`, so an over-long input overruns either way.
    #[test]
    #[should_panic(expected = "longer than the domain")]
    fn polymul_refuses_an_input_longer_than_the_domain() {
        let long = vec![Fr::default(); 8];
        let polys: Vec<&[Fr]> = vec![&long];
        let _ = super::polymul(4, &polys, &[], &Fr::default());
    }

    #[test]
    #[should_panic(expected = "does not fill the domain")]
    fn polymul_refuses_an_evaluation_that_is_not_the_domain() {
        let long = vec![Fr::default(); 8];
        let evals: Vec<&[Fr]> = vec![&long];
        let _ = super::polymul(4, &[], &evals, &Fr::default());
    }

    #[test]
    #[should_panic(expected = "does not fill the domain")]
    fn polymul_refuses_an_evaluation_shorter_than_the_domain() {
        let short = vec![Fr::default(); 2];
        let evals: Vec<&[Fr]> = vec![&short];
        let _ = super::polymul(4, &[], &evals, &Fr::default());
    }

    /// Another curve's scalar field has `fr_t`'s width, so only the type check
    /// stops the C++ computing with the wrong modulus.
    #[test]
    #[should_panic(expected = "the C++ reads this as")]
    fn ntt_refuses_another_fields_elements() {
        let mut v = vec![snarkvm_curves::edwards_bls12::Fr::default(); 4];
        let _ = super::NTT(
            4,
            &mut v,
            super::NTTInputOutputOrder::NN,
            super::NTTDirection::Forward,
            super::NTTType::Standard,
        );
    }

    /// A scalar the width of `fr_t` that is neither `Fr` nor `BigInteger256`
    /// is read as a different integer.
    #[test]
    #[should_panic(expected = "the C++ reads these scalars as Fr or BigInteger256")]
    fn msm_refuses_scalars_of_another_type() {
        let _ = super::msm::<super::G1Affine, super::G1Projective, snarkvm_curves::edwards_bls12::Fr>(&[], &[]);
    }

    #[test]
    #[should_panic(expected = "0 points < 1 scalars")]
    fn msm_refuses_more_scalars_than_points() {
        let scalars = [super::BigInteger256::default()];
        let _ = super::msm::<super::G1Affine, super::G1Projective, super::BigInteger256>(&[], &scalars);
    }

    /// The shape `polymul_supports` refuses.
    #[test]
    #[should_panic(expected = "over a one-element domain")]
    fn polymul_refuses_a_one_element_domain() {
        let one = [Fr::default()];
        let polys: Vec<&[Fr]> = vec![&one, &one];
        let _ = super::polymul(1, &polys, &[], &Fr::default());
    }

    #[test]
    #[should_panic(expected = "one-element domain")]
    fn lineval_refuses_a_one_element_domain() {
        let mut out = vec![Fr::default(); 2];
        let one = [Fr::default()];
        let _ = super::lineval_interpolate_mul(&mut out, &one, &one, 0, 1);
    }

    #[test]
    #[should_panic(expected = "one-element domain")]
    fn fourth_round_chain_refuses_a_one_element_domain() {
        let one = [Fr::default()];
        let mut f0 = Fr::default();
        let z = Fr::default();
        let _ = super::fourth_round_chain(1, &mut f0, &one, &one, &one, 0, 1, &z, &z, &z, &z, &z, &z);
    }

    #[test]
    #[should_panic(expected = "one-element domain")]
    fn fourth_round_polys_refuses_a_one_element_domain() {
        let one = [Fr::default()];
        let (mut a, mut b, mut f) = (vec![Fr::default(); 1], vec![Fr::default(); 1], vec![Fr::default(); 1]);
        let z = Fr::default();
        let _ = super::fourth_round_polys(&mut a, &mut b, &mut f, &one, &one, &one, 0, &z, &z, &z, &z, &z);
    }

    fn above_the_bound() -> u32 {
        unsafe { super::snarkvm_cuda_max_lg_domain_size() + 1 }
    }

    #[test]
    #[should_panic(expected = "exceeds the NTT's limit")]
    fn lineval_refuses_a_domain_above_the_ntt_bound() {
        let mut out = vec![Fr::default(); 4];
        let evals = [Fr::default(); 2];
        let _ = super::lineval_interpolate_mul(&mut out, &evals, &evals[..1], above_the_bound(), 2);
    }

    /// In a release build a shift by 64 wraps to a one-element domain.
    #[test]
    #[should_panic(expected = "exceeds the NTT's limit")]
    fn lineval_refuses_a_domain_exponent_of_64() {
        let mut out = vec![Fr::default(); 4];
        let evals = [Fr::default(); 2];
        let _ = super::lineval_interpolate_mul(&mut out, &evals, &evals[..1], 64, 2);
    }

    #[test]
    #[should_panic(expected = "exceeds the NTT's limit")]
    fn lineval_refuses_a_multiply_domain_above_the_ntt_bound() {
        let mut out = vec![Fr::default(); 4];
        let evals = [Fr::default(); 2];
        let _ = super::lineval_interpolate_mul(&mut out, &evals, &evals[..1], 1, above_the_bound());
    }

    #[test]
    #[should_panic(expected = "exceeds the NTT's limit")]
    fn lineval_refuses_a_multiply_domain_exponent_of_64() {
        let mut out = vec![Fr::default(); 4];
        let evals = [Fr::default(); 2];
        let _ = super::lineval_interpolate_mul(&mut out, &evals, &evals[..1], 1, 64);
    }

    #[test]
    #[should_panic(expected = "exceeds the NTT's limit")]
    fn fourth_round_chain_refuses_a_domain_above_the_ntt_bound() {
        let one = [Fr::default()];
        let mut f0 = Fr::default();
        let (z, lg) = (Fr::default(), above_the_bound());
        let _ = super::fourth_round_chain(1, &mut f0, &one, &one, &one, lg, 2, &z, &z, &z, &z, &z, &z);
    }

    #[test]
    #[should_panic(expected = "exceeds the NTT's limit")]
    fn fourth_round_chain_refuses_a_domain_exponent_of_64() {
        let one = [Fr::default()];
        let mut f0 = Fr::default();
        let z = Fr::default();
        let _ = super::fourth_round_chain(1, &mut f0, &one, &one, &one, 64, 2, &z, &z, &z, &z, &z, &z);
    }

    /// An empty input returns early, but not before the bound is checked.
    #[test]
    #[should_panic(expected = "exceeds the NTT's limit")]
    fn fourth_round_chain_refuses_a_multiply_domain_above_the_ntt_bound() {
        let none: [Fr; 0] = [];
        let mut f0 = Fr::default();
        let (z, lg) = (Fr::default(), above_the_bound());
        let _ = super::fourth_round_chain(1, &mut f0, &none, &none, &none, 1, lg, &z, &z, &z, &z, &z, &z);
    }

    #[test]
    #[should_panic(expected = "exceeds the NTT's limit")]
    fn fourth_round_chain_refuses_a_multiply_domain_exponent_of_64() {
        let none: [Fr; 0] = [];
        let mut f0 = Fr::default();
        let z = Fr::default();
        let _ = super::fourth_round_chain(1, &mut f0, &none, &none, &none, 1, 64, &z, &z, &z, &z, &z, &z);
    }

    #[test]
    #[should_panic(expected = "exceeds the NTT's limit")]
    fn fourth_round_polys_refuses_a_domain_above_the_ntt_bound() {
        let one = [Fr::default()];
        let (mut a, mut b, mut f) = (vec![Fr::default(); 2], vec![Fr::default(); 2], vec![Fr::default(); 2]);
        let (z, lg) = (Fr::default(), above_the_bound());
        let _ = super::fourth_round_polys(&mut a, &mut b, &mut f, &one, &one, &one, lg, &z, &z, &z, &z, &z);
    }

    #[test]
    #[should_panic(expected = "exceeds the NTT's limit")]
    fn fourth_round_polys_refuses_a_domain_exponent_of_64() {
        let one = [Fr::default()];
        let (mut a, mut b, mut f) = (vec![Fr::default(); 2], vec![Fr::default(); 2], vec![Fr::default(); 2]);
        let z = Fr::default();
        let _ = super::fourth_round_polys(&mut a, &mut b, &mut f, &one, &one, &one, 64, &z, &z, &z, &z, &z);
    }
}

/// Calls that reach the device.
#[cfg(all(test, have_nvcc))]
mod device_calls {
    use super::Fr;
    use core::ffi::c_void;

    /// The error of a failed runtime call stays as the thread's last error,
    /// where the next call's launch checks would read it.
    #[test]
    fn a_failed_upload_does_not_fail_the_next_call_on_its_thread() {
        if !super::resident_supported() {
            return;
        }
        let evals = [Fr::default(); 16];
        let mut out = vec![Fr::default(); 32];
        let mut lineval = || super::lineval_interpolate_mul(&mut out, &evals, &evals[..1], 4, 5).map_err(|e| e.code);
        lineval().expect("the first call runs");
        let srcs = [evals.as_ptr() as *const c_void];
        let mut d: *mut c_void = std::ptr::null_mut();
        // SAFETY: the allocation of 2^40 bytes fails before `srcs` is read.
        let err = unsafe { super::snarkvm_resident_upload(&mut d, srcs.as_ptr(), 1, 1 << 40) };
        assert_ne!(err.code, 0, "an upload of 2^40 bytes succeeded");
        lineval().expect("the call after a failed upload runs");
    }
}
