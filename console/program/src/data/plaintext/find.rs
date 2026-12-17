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

impl<N: Network> Plaintext<N> {
    /// Returns the plaintext member from the given path.
    pub fn find<A: Into<Access<N>> + Copy + Debug>(&self, path: &[A]) -> Result<Plaintext<N>> {
        self.find_ref(path).cloned()
    }

    /// Returns a reference to the plaintext member from the given path.
    pub fn find_ref<A: Into<Access<N>> + Copy + Debug>(&self, path: &[A]) -> Result<&Plaintext<N>> {
        // Ensure the path is not empty.
        ensure!(!path.is_empty(), "Attempted to find a member with an empty path.");

        match self {
            // Halts if the value is not a struct.
            Self::Literal(..) => bail!("'{self}' is not a struct"),
            // Retrieve the value of the member (from the value).
            Self::Struct(..) | Self::Array(..) => {
                // Initialize the plaintext starting from the top-level.
                let mut plaintext = self;

                // Iterate through the path to retrieve the value.
                for access in path.iter() {
                    let access = (*access).into();
                    match (plaintext, access) {
                        (Self::Struct(members, ..), Access::Member(identifier)) => {
                            match members.get(&identifier) {
                                // Retrieve the member and update `plaintext` for the next iteration.
                                Some(member) => plaintext = member,
                                // Halts if the member does not exist.
                                None => bail!("Failed to locate member '{identifier}' in '{self}'"),
                            }
                        }
                        (Self::Array(array, ..), Access::Index(index)) => {
                            match array.get(*index as usize) {
                                // Retrieve the element and update `plaintext` for the next iteration.
                                Some(element) => plaintext = element,
                                // Halts if the index is out of bounds.
                                None => bail!("Index '{index}' for '{self}' is out of bounds"),
                            }
                        }
                        _ => bail!("Invalid access `{access}` for `{plaintext}`"),
                    }
                }

                // Return the output.
                Ok(plaintext)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_console_network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_find_ref_matches_find() {
        let plaintext =
            Plaintext::<CurrentNetwork>::from_str("{ first: [ 1u8, 2u8 ], second: { inner: [ [ 3u8 ], [ 4u8 ] ] } }")
                .unwrap();
        let member = |name: &str| Access::Member(Identifier::from_str(name).unwrap());
        let index = |index: u32| Access::Index(U32::new(index));

        // Each path leads to the given plaintext, which `find_ref` borrows from inside `plaintext`.
        for (path, expected) in [
            (vec![member("first")], "[ 1u8, 2u8 ]"),
            (vec![member("first"), index(1)], "2u8"),
            (vec![member("second")], "{ inner: [ [ 3u8 ], [ 4u8 ] ] }"),
            (vec![member("second"), member("inner"), index(1)], "[ 4u8 ]"),
            (vec![member("second"), member("inner"), index(0), index(0)], "3u8"),
        ] {
            let expected = Plaintext::from_str(expected).unwrap();
            assert_eq!(plaintext.find(&path).unwrap(), expected);
            assert_eq!(plaintext.find_ref(&path).unwrap(), &expected);
        }
        let Plaintext::Struct(members, _) = &plaintext else { panic!("Expected a struct") };
        assert!(std::ptr::eq(plaintext.find_ref(&[member("first")]).unwrap(), &members[0]));

        // Each path fails with the given error.
        let literal = Plaintext::<CurrentNetwork>::from_str("1u8").unwrap();
        for (plaintext, path, expected) in [
            (&plaintext, vec![], "Attempted to find a member with an empty path.".to_string()),
            (&literal, vec![index(0)], "'1u8' is not a struct".to_string()),
            (&plaintext, vec![member("third")], format!("Failed to locate member 'third' in '{plaintext}'")),
            (&plaintext, vec![member("first"), index(2)], format!("Index '2u32' for '{plaintext}' is out of bounds")),
            (&plaintext, vec![index(0)], format!("Invalid access `[0u32]` for `{plaintext}`")),
            (&plaintext, vec![member("first"), index(0), index(0)], "Invalid access `[0u32]` for `1u8`".to_string()),
        ] {
            assert_eq!(plaintext.find(&path).unwrap_err().to_string(), expected);
            assert_eq!(plaintext.find_ref(&path).unwrap_err().to_string(), expected);
        }
    }
}
