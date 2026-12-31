# Generates the inclusion V2 proving and verifying key.

# Inputs: network

cargo run --release --features filesystem --example inclusion mainnet v2 || exit

mv inclusion_v2.metadata ../../src/mainnet/resources/credits || exit
mv inclusion_v2.prover.* ~/.aleo/resources || exit
mv inclusion_v2.verifier ../../src/mainnet/resources/credits || exit
