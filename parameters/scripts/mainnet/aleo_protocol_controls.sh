#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
cargo run --release --features filesystem --example setup aleo_protocol_controls mainnet

mv submit_votes.metadata ../../src/mainnet/resources/aleo_protocol_controls/
mv submit_votes.verifier ../../src/mainnet/resources/aleo_protocol_controls/
mv program.checksum ../../src/aleo_protocol_controls/
mkdir -p "$HOME/.aleo/resources"
mv submit_votes.prover.* "$HOME/.aleo/resources/"
