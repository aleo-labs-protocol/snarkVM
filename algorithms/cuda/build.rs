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

use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    // Set below once the kernels compile. `HAVE_NVCC` and the tests that call
    // the kernels read it.
    println!("cargo:rustc-check-cfg=cfg(have_nvcc)");
    // One `rerun-if-changed` replaces cargo's default of watching every file
    // in the package, so every source compiled below must be listed here.
    println!("cargo:rerun-if-changed=src/lib.c");
    println!("cargo:rerun-if-changed=cuda");
    println!("cargo:rerun-if-env-changed=CXXFLAGS");
    println!("cargo:rerun-if-env-changed=NVCC");
    println!("cargo:rerun-if-env-changed=CUDA_ARCH");
    // nvcc reads these two itself, so cc-rs does not declare them.
    println!("cargo:rerun-if-env-changed=NVCC_APPEND_FLAGS");
    println!("cargo:rerun-if-env-changed=NVCC_PREPEND_FLAGS");

    let curve = "FEATURE_BLS12_377";

    // Set CC environment variable to choose an alternative C compiler.
    // Optimization level depends on whether or not --release is passed
    // or implied.
    let mut cc = cc::Build::new();

    let c_src_dir = PathBuf::from("src");
    let files = vec![c_src_dir.join("lib.c")];
    cc.flag_if_supported("-mno-avx") // avoid costly transitions
        .flag_if_supported("-fno-builtin")
        .flag_if_supported("-Wno-unused-command-line-argument");
    if !cfg!(debug_assertions) {
        cc.opt_level(2);
    }
    if let Some(include) = env::var_os("DEP_BLST_C_SRC") {
        cc.include(include);
    }
    cc.files(&files).compile("blst_msm");

    if cfg!(target_os = "windows") && !cfg!(target_env = "msvc") {
        return;
    }
    // Detect if there is CUDA compiler and engage "cuda" feature accordingly
    let nvcc = match env::var("NVCC") {
        Ok(var) => which::which(var),
        Err(_) => which::which("nvcc"),
    };

    if nvcc.is_ok() {
        let mut nvcc = cc::Build::new();
        nvcc.cuda(true);
        // cc-rs prefers `NVCC_<target>` and `HOST_NVCC` to `NVCC`.
        check_nvcc_version(nvcc.get_compiler().path());
        // Host debug info only. cc-rs adds device debug (-G) when the profile has
        // debug on, and -G stops `xyzz_t::add` being inlined into `accumulate`.
        // nvlink then rejects the cross-module call: `accumulate` is
        // `__launch_bounds__`-capped at 168 registers while `add` is compiled
        // under -maxrregcount=255.
        nvcc.debug(false);
        nvcc.flag("-g");
        // Ampere (sm_86) by default. Its SASS also runs on Ada (sm_89), and
        // Hopper (sm_90) JIT-compiles its embedded PTX. CUDA_ARCH overrides it;
        // an empty value takes the default. A binary built for a newer arch than
        // the GPU fails every kernel launch.
        let arch = match env::var("CUDA_ARCH") {
            Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => "sm_86".to_string(),
        };
        nvcc.flag(format!("-arch={arch}"));
        nvcc.flag("-maxrregcount=255");
        nvcc.flag("-Xcompiler").flag("-Wno-unused-function");
        nvcc.flag("-Xcompiler").flag("-Wno-subobject-linkage");
        nvcc.define("TAKE_RESPONSIBILITY_FOR_ERROR_MESSAGE", None);
        nvcc.define(curve, None);
        // `__ADX__` renames the symbols in blst's `vect.h`, so this crate and
        // blst must agree on it. Both build in blst's portable mode, whose
        // routines pick the ADX code at run time from CPUID.
        nvcc.define("__BLST_PORTABLE__", None);
        if let Some(include) = env::var_os("DEP_BLST_C_SRC") {
            nvcc.include(include);
        }
        if let Some(include) = env::var_os("DEP_SPPARK_ROOT") {
            nvcc.include(include);
        }
        // Stabilize nvcc's generated symbol names and embedded temporary names
        // in the per-file compiles. One `cc::Build` compiles all its files with
        // one argv, so the seed is shared. cc-rs passes the same flags to the
        // device link, where the process id still varies:
        // `normalise_nvcc_temp_names` removes it.
        nvcc.flag("-frandom-seed").flag("snarkvm-algorithms-cuda");
        nvcc.flag("--objdir-as-tempdir");

        // Separate translation units: ptxas optimises per module, so a kernel
        // added beside the NTT and MSM kernels perturbs their register
        // allocation.
        nvcc.file("cuda/snarkvm_api.cu")
            .file("cuda/batchinv.cu")
            .file("cuda/div.cu")
            .compile("snarkvm_algorithms_cuda");

        normalise_nvcc_temp_names(&PathBuf::from(env::var("OUT_DIR").expect("cargo sets OUT_DIR")));

        println!("cargo:rustc-cfg=have_nvcc");
    } else {
        println!(
            "cargo:warning=nvcc not found: the CUDA kernels are not built. Put nvcc on PATH or set NVCC to its path."
        );
    }
}

/// Panics unless the nvcc at `nvcc` is 12.9 or newer, the first release with
/// `-frandom-seed`.
fn check_nvcc_version(nvcc: &Path) {
    let version_output = Command::new(nvcc)
        .arg("--version")
        .output()
        .unwrap_or_else(|e| panic!("querying the nvcc version at {}: {e}", nvcc.display()));
    if !version_output.status.success() {
        panic!(
            "nvcc at {} failed to report its version ({}): {}",
            nvcc.display(),
            version_output.status,
            String::from_utf8_lossy(&version_output.stderr).trim()
        );
    }
    let version_text = String::from_utf8_lossy(&version_output.stdout);
    let version = version_text
        .lines()
        .find_map(|line| line.split_once("release ").map(|(_, release)| release))
        .and_then(|release| release.split(',').next())
        .and_then(|release| {
            let (major, minor) = release.trim().split_once('.')?;
            Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?))
        })
        .unwrap_or_else(|| {
            panic!("could not determine the nvcc version at {} from:\n{}", nvcc.display(), version_text.trim())
        });
    if version < (12, 9) {
        panic!(
            "the CUDA kernels need nvcc 12.9 or newer for `-frandom-seed`, but {} reports {}.{}.\n\
             Install CUDA Toolkit 12.9 or newer and set NVCC to its nvcc.",
            nvcc.display(),
            version.0,
            version.1
        );
    }
}

/// Normalizes temporary names embedded by nvcc's device-link step.
///
/// nvcc includes its process ID in generated names such as
/// `tmpxft_<pid>_...reg.c` and writes those names into the device-link object,
/// making the object differ between builds. `--objdir-as-tempdir` applies only
/// to compilation, not device linking, so the eight hexadecimal PID bytes are
/// replaced with zeros. The equal-length replacement preserves object and
/// archive offsets.
fn normalise_nvcc_temp_names(dir: &Path) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("reading directory {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("reading an entry in {}: {e}", dir.display()));
        let path = entry.path();
        let file_type = entry.file_type().unwrap_or_else(|e| panic!("reading the type of {}: {e}", path.display()));
        if file_type.is_dir() {
            normalise_nvcc_temp_names(&path);
        } else if matches!(path.extension().and_then(|e| e.to_str()), Some("o") | Some("a")) {
            let mut bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
            if rewrite_pids(&mut bytes) > 0 {
                std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("rewriting {}: {e}", path.display()));
            }
        }
    }
}

/// Replaces eight hexadecimal pid bytes after `tmpxft_` with zeros in place.
fn rewrite_pids(bytes: &mut [u8]) -> usize {
    const NEEDLE: &[u8] = b"tmpxft_";
    const WIDTH: usize = 8;

    let mut count = 0;
    let mut i = 0;
    while i + NEEDLE.len() + WIDTH <= bytes.len() {
        if &bytes[i..i + NEEDLE.len()] != NEEDLE {
            i += 1;
            continue;
        }
        let start = i + NEEDLE.len();
        let digits = &bytes[start..start + WIDTH];
        if digits.iter().all(u8::is_ascii_hexdigit) {
            bytes[start..start + WIDTH].fill(b'0');
            count += 1;
            i = start + WIDTH;
        } else {
            i += 1;
        }
    }
    count
}
