#!/usr/bin/env bash
# Builds `../aleo_protocol_controls.aleo` from `src/main.leo`.
#
# The program is built once and committed; nodes load the committed file. To rebuild it after
# changing the source, use exactly the Leo release below, so the output is reproducible:
#
#     cargo install leo-lang --version 4.4.5 --locked
#     ./build.sh
#
# Leo refuses a program name that contains "aleo", so the source is named `protocol_controls.aleo`
# and this script renames the compiled program to `aleo_protocol_controls.aleo`.
#
# Any change to the compiled program changes the `submit_votes` circuit, so regenerate the
# published circuit keys afterwards with `parameters/scripts/<network>/aleo_protocol_controls.sh`.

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
compiled=build/protocol_controls/protocol_controls.aleo

{
  echo "// Compiled from leo/src/main.leo by leo/build.sh with Leo $LEO_VERSION. Do not edit by hand:"
  echo "// edit the Leo source, rebuild, and regenerate the circuit parameters."
  echo
  sed 's/protocol_controls\.aleo/aleo_protocol_controls.aleo/g' "$compiled"
} > ../aleo_protocol_controls.aleo

rm -rf build
