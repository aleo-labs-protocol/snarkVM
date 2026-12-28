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

/// The `witness!` macro is a closure that takes in a list of circuits,
/// eject the value of each circuit, and uses it in the subsequent code block.
///
/// This macro requires `InjectPlaceholder` to be implemented on the return type,
/// and `Eject` to be implemented on all inputs.
///
/// When synthesis is without values, a non-constant witness holds a placeholder,
/// and the code block does not run. A constant witness always runs the code block.
///
/// A witness whose length depends on its value would change the circuit,
/// so a `Vec` witness states its length as `witness!([len] |..| ..)`.
///
/// The caller names its environment `E`:
/// ```
/// use snarkvm_circuit_environment::{Circuit, Eject, Environment, Inject, Mode};
/// # use snarkvm_circuit_environment::InjectPlaceholder;
/// # struct Foo(Mode, u8);
/// # impl Inject for Foo {
/// #     type Primitive = u8;
/// #     fn new(mode: Mode, value: u8) -> Self {
/// #         Self(mode, value)
/// #     }
/// # }
/// # impl InjectPlaceholder for Foo {
/// #     fn placeholder() -> u8 {
/// #         0
/// #     }
/// # }
/// # impl Eject for Foo {
/// #     type Primitive = u8;
/// #     fn eject_mode(&self) -> Mode {
/// #         self.0
/// #     }
/// #     fn eject_value(&self) -> u8 {
/// #         self.1
/// #     }
/// # }
/// type E = Circuit;
///
/// let (x, y) = (Foo::new(Mode::Private, 3), Foo::new(Mode::Constant, 5));
/// let z: Foo = snarkvm_circuit_environment::witness!(|x, y| x + y);
/// assert_eq!((Mode::Private, 8), (z.eject_mode(), z.eject_value()));
///
/// let bits: Vec<Foo> = snarkvm_circuit_environment::witness!([2] | x, y | vec![x, y]);
/// assert_eq!(vec![3, 5], bits.iter().map(Eject::eject_value).collect::<Vec<_>>());
/// ```
#[macro_export]
macro_rules! witness {
    ([$len:expr] | $($circuit:ident),* | $logic:expr) => {{
        // Determine the witness mode, by checking if all given circuits are constant.
        let mode = $crate::witness_mode!($( $circuit ),*);
        let len: usize = $len;

        match E::computes_values(mode) {
            true => {
                let output: Vec<_> = $crate::witness!(@logic mode, | $($circuit),* | { $logic });
                if output.len() != len {
                    E::halt(format!("The witness length {} does not match its stated length {len}", output.len()))
                }
                output
            }
            false => (0..len).map(|_| $crate::InjectPlaceholder::new_placeholder(mode)).collect::<Vec<_>>(),
        }
    }};
    (@logic $mode:ident, | $($circuit:ident),* | $block:block) => {
        E::new_witness($mode, || {
            // Reassign each circuit to its primitive type.
            $( let $crate::rename_selfs!($circuit) = $circuit.eject_value(); )*
            // Execute the code block, returning the primitive to be injected.
            $crate::rename_selfs!($block)
        })
    };
    (| $($circuit:ident),* | $block:block) => {{
        // Determine the witness mode, by checking if all given circuits are constant.
        let mode = $crate::witness_mode!($( $circuit ),*);

        match E::computes_values(mode) {
            true => $crate::witness!(@logic mode, | $($circuit),* | $block),
            false => $crate::InjectPlaceholder::new_placeholder(mode),
        }
    }};
    (| $($circuit:ident),* | $logic:expr) => {{
        $crate::witness!(| $($circuit),* | { $logic })
    }};
}

/// The `witness_mode!` macro returns the expected mode given a list of circuits.
#[macro_export]
macro_rules! witness_mode {
    ($($circuit:ident),*) => {{
        // Determine the witness mode, by checking if all given circuits are constant.
        match $( $circuit.is_constant() & )* true {
            true => $crate::Mode::Constant,
            false => $crate::Mode::Private
        }
    }}
}

#[cfg(test)]
mod tests {
    use crate::*;

    /// A dummy struct for testing `witness!`.
    pub struct Foo(Mode, u8);

    impl Inject for Foo {
        type Primitive = u8;

        fn new(mode: Mode, value: Self::Primitive) -> Self {
            Self(mode, value)
        }
    }

    impl InjectPlaceholder for Foo {
        fn placeholder() -> Self::Primitive {
            0
        }
    }

    impl Eject for Foo {
        type Primitive = u8;

        fn eject_mode(&self) -> Mode {
            self.0
        }

        fn eject_value(&self) -> Self::Primitive {
            self.1
        }
    }

    fn check_witness<E: Environment>(expected_mode: Mode, mode_a: Mode, mode_b: Mode) {
        let x = Foo::new(mode_a, 3);
        let y = Foo::new(mode_b, 5);
        let z: Foo = witness!(|x, y| { x + y });
        assert_eq!(expected_mode, z.eject_mode());
        assert_eq!(8, z.eject_value());
    }

    #[test]
    fn test_witness_constant() {
        check_witness::<Circuit>(Mode::Constant, Mode::Constant, Mode::Constant);
    }

    #[test]
    fn test_witness_private() {
        check_witness::<Circuit>(Mode::Private, Mode::Constant, Mode::Private);
    }

    #[test]
    fn test_witness_without_values() {
        type E = Circuit;

        Circuit::reset();
        Circuit::set_synthesis_mode(SynthesisMode::WithoutValues);

        // A non-constant witness holds the placeholder, and its logic does not run.
        let x = Foo::new(Mode::Constant, 3);
        let y = Foo::new(Mode::Private, 5);
        let z: Foo = witness!(|x, y| panic!("the logic of a non-constant witness ran on {x} and {y}"));
        assert_eq!((Mode::Private, 0), (z.eject_mode(), z.eject_value()));

        // A `Vec` witness holds as many placeholders as its stated length.
        let z: Vec<Foo> = witness!([3] | y | panic!("the logic of a non-constant witness ran on {y}"));
        assert_eq!(
            vec![(Mode::Private, 0); 3],
            z.iter().map(|z| (z.eject_mode(), z.eject_value())).collect::<Vec<_>>()
        );

        // A constant witness runs its logic.
        let y = Foo::new(Mode::Constant, 5);
        let z: Foo = witness!(|x, y| x + y);
        assert_eq!((Mode::Constant, 8), (z.eject_mode(), z.eject_value()));
        let z: Vec<Foo> = witness!([2] | x, y | vec![x, y]);
        assert_eq!(
            vec![(Mode::Constant, 3), (Mode::Constant, 5)],
            z.iter().map(|z| (z.eject_mode(), z.eject_value())).collect::<Vec<_>>()
        );

        Circuit::reset();
    }

    fn check_synthesis_mode_lifetime<E: Environment>() {
        E::reset();
        assert_eq!(E::synthesis_mode(), SynthesisMode::Full);

        // The mode is part of the R1CS: an eject or a reset clears it, and `inject_r1cs` restores it.
        E::set_synthesis_mode(SynthesisMode::WithoutValues);
        let r1cs = E::eject_r1cs_and_reset();
        assert_eq!(E::synthesis_mode(), SynthesisMode::Full);
        E::inject_r1cs(r1cs);
        assert_eq!(E::synthesis_mode(), SynthesisMode::WithoutValues);

        let _assignment = E::eject_assignment_and_reset();
        assert_eq!(E::synthesis_mode(), SynthesisMode::Full);

        E::set_synthesis_mode(SynthesisMode::WithoutValues);
        E::reset();
        assert_eq!(E::synthesis_mode(), SynthesisMode::Full);

        // A fresh circuit starts in `Full`, and the outer circuit keeps its mode.
        E::set_synthesis_mode(SynthesisMode::WithoutValues);
        E::with_fresh_circuit(|| assert_eq!(E::synthesis_mode(), SynthesisMode::Full));
        assert_eq!(E::synthesis_mode(), SynthesisMode::WithoutValues);
        E::reset();
    }

    #[test]
    fn test_synthesis_mode_lifetime() {
        check_synthesis_mode_lifetime::<Circuit>();
        check_synthesis_mode_lifetime::<TestnetCircuit>();
    }
}
