#!/usr/bin/env bash
# Builds `../aleo_deployment_freeze.aleo` from `src/main.leo`.
#
# The program is built once and committed; nodes load the committed file. To rebuild it after
# changing the source, use exactly the Leo release below, so the output is reproducible:
#
#     cargo install leo-lang --version 4.4.5 --locked
#     ./build.sh
#
# Leo refuses a program name that contains "aleo", so the source is named `deployment_freeze.aleo`
# and this script renames the compiled program to `aleo_deployment_freeze.aleo`.
#
# Any change to the compiled program changes the `submit_votes` circuit, so regenerate the
# committed verifying keys afterwards (see `test_verifying_keys_match_program` in `../mod.rs`).

set -euo pipefail

LEO_VERSION=4.4.5

cd "$(dirname "$0")"

version=$(leo --version | awk '{print $2}')
if [[ "$version" != "$LEO_VERSION" ]]; then
  echo "This program is built with Leo $LEO_VERSION, but 'leo --version' is $version." >&2
  echo "Install it with: cargo install leo-lang --version $LEO_VERSION --locked" >&2
  exit 1
fi

leo build --network mainnet
compiled=build/deployment_freeze/deployment_freeze.aleo

{
  echo "// Compiled from leo/src/main.leo by leo/build.sh with Leo $LEO_VERSION. Do not edit by hand:"
  echo "// edit the Leo source, rebuild, and regenerate the verifying keys."
  echo
  sed 's/\bdeployment_freeze\.aleo\b/aleo_deployment_freeze.aleo/g' "$compiled"
} > ../aleo_deployment_freeze.aleo

rm -rf build
