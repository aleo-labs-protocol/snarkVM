# Third-party test vectors

The tests in `../tests.rs` read the files below. They are test data only.

## `wycheproof_mldsa_65_verify_test.json`

- Source: [`testvectors_v1/mldsa_65_verify_test.json`](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_65_verify_test.json), Project Wycheproof, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`.
- The file is an unmodified copy. Its SHA-256 is `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034`.
- License: Apache License, Version 2.0. See the [Wycheproof `LICENSE`](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/LICENSE).

## `acvp_mldsa_65_pure.json` and `acvp_vectors.txt`

- Source: the [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server) files `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` and `gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json`. The National Institute of Standards and Technology is the source of these vectors.
- `acvp_mldsa_65_pure.json` was extracted on 2026-12-22 from the sigVer file at commit `3adf0837732eab0f801b387692b2db2166687208`. It holds the only ML-DSA-65 sigVer test group with the external interface and pure signing, group 3. Each test keeps `tcId`, `pk`, `message`, `context`, `signature`, `testPassed` and `reason`. All other fields were removed.
- `acvp_vectors.txt` holds three vectors in hex, one field per line: sigGen group 3 test 45, and sigVer group 3 tests 40 and 44, which `acvp_mldsa_65_pure.json` also holds.

The ACVP-Server license notice follows:

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
