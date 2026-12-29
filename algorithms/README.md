# snarkvm-algorithms

[![Crates.io](https://img.shields.io/crates/v/snarkvm-algorithms.svg?color=neon)](https://crates.io/crates/snarkvm-algorithms)
[![Authors](https://img.shields.io/badge/authors-Aleo-orange.svg)](https://aleo.org)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE.md)

## MSM tuning

Two environment variables set where a BLS12-377 G1 MSM (multi-scalar
multiplication) of `VariableBase::msm` runs. Each is read once, at the first
call of `VariableBase::bucket_min_bases` or `VariableBase::cuda_min_bases`, or
at the first MSM that needs it. For bases in the prime-order subgroup, neither
changes the result. For other bases, see `batched::msm`.

| Variable | Default | Effect |
|---|---|---|
| `SNARKVM_MSM_BUCKET_MIN_BASES` | 4096 with the IFMA lanes, 64 without | On the CPU, an MSM of at least this many bases takes the bucket method. A smaller one takes the IFMA lanes, or Straus's method without them. |
| `SNARKVM_MSM_CUDA_MIN_BASES` | 4096 | In a `cuda` build on x86_64, an MSM of at least this many bases runs on the GPU. A smaller one runs on the CPU. |

An unset or empty variable, or a value that is not a decimal number, gives the
default. `VariableBase::bucket_min_bases` and `VariableBase::cuda_min_bases`
return each value and its source, so that a node can log it or refuse an
invalid value.

The best values depend on the CPU, the GPU and the workload. Measure your own
workload before you change them:

```bash
export SNARKVM_MSM_CUDA_MIN_BASES=8192
<your-snarkVM-command>
```
