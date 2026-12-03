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

#![allow(clippy::module_inception)]
#![forbid(unsafe_code)]

#[cfg(feature = "wasm")]
#[macro_use]
extern crate alloc;

#[macro_use]
extern crate lazy_static;
#[macro_use]
extern crate thiserror;

#[macro_use]
pub mod macros;

pub mod errors;
pub use errors::*;

pub mod mainnet;

pub mod testnet;

/// The built-in protocol controls program.
pub const PROTOCOL_CONTROLS_PROGRAM_SOURCE: &str = include_str!("aleo_protocol_controls/aleo_protocol_controls.aleo");
/// The checksum of the protocol controls program associated with its circuit keys.
pub const PROTOCOL_CONTROLS_PROGRAM_CHECKSUM: &str = include_str!("aleo_protocol_controls/program.checksum");
/// The Leo source of the protocol controls program.
pub const PROTOCOL_CONTROLS_LEO_SOURCE: &str = include_str!("aleo_protocol_controls/leo/src/main.leo");

pub mod prelude {
    pub use crate::errors::*;
}
