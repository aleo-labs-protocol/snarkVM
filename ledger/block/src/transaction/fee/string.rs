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

use super::*;

impl<N: Network> FromStr for FeeAuthorization<N> {
    type Err = Error;

    /// Initializes the authorization from a JSON-string.
    fn from_str(authorization: &str) -> Result<Self, Self::Err> {
        Ok(serde_json::from_str(authorization)?)
    }
}

impl<N: Network> Debug for FeeAuthorization<N> {
    /// Prints the authorization as a JSON-string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<N: Network> Display for FeeAuthorization<N> {
    /// Displays the authorization as a JSON-string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{}", serde_json::to_string(self).map_err::<fmt::Error, _>(ser::Error::custom)?)
    }
}

impl<N: Network> FromStr for Fee<N> {
    type Err = Error;

    /// Initializes the fee from a JSON-string.
    fn from_str(fee: &str) -> Result<Self, Self::Err> {
        Ok(serde_json::from_str(fee)?)
    }
}

impl<N: Network> Debug for Fee<N> {
    /// Prints the fee as a JSON-string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<N: Network> Display for Fee<N> {
    /// Displays the fee as a JSON-string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{}", serde_json::to_string(self).map_err::<fmt::Error, _>(ser::Error::custom)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_string() -> Result<()> {
        let rng = &mut TestRng::default();

        for expected in [
            crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng),
        ] {
            // Check the string representation of the fee.
            let candidate = expected.to_string();
            assert_eq!(expected, Fee::from_str(&candidate)?);

            // Check the string representation of the authorization.
            let candidate = expected.authorization().to_string();
            assert_eq!(*expected.authorization(), FeeAuthorization::<CurrentNetwork>::from_str(&candidate)?);
        }

        // An absent authorization is an empty object.
        assert_eq!(FeeAuthorization::<CurrentNetwork>::None.to_string(), "{}");
        assert_eq!(FeeAuthorization::<CurrentNetwork>::from_str("{}")?, FeeAuthorization::None);
        Ok(())
    }
}
