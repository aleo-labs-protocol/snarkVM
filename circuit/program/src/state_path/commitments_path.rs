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

use snarkvm_circuit_types::U64;

/// The depth of the Merkle tree for the record commitments.
const COMMITMENTS_DEPTH: u8 = console::COMMITMENTS_DEPTH;
/// The depth of the Merkle tree for the record commitments output by the transitions of one execution.
const LOCAL_COMMITMENTS_DEPTH: u8 = console::LOCAL_COMMITMENTS_DEPTH;

/// The Merkle path for a record commitment in the record commitments tree.
pub type CommitmentsPath<A> = MerklePath<A, COMMITMENTS_DEPTH>;

/// Returns `true` if `path` takes the record commitment `commitment` to `commitments_root` after all
/// `COMMITMENTS_DEPTH` levels when `is_global`, and to `local_commitments_root` after the first
/// `LOCAL_COMMITMENTS_DEPTH` levels otherwise.
///
/// The leaf is `commitment.to_bits_le()`, and the leaf and node hashes are those of the console `CommitmentsTree`
/// and `LocalCommitmentsTree`. A `Field` caches its bits, so a caller that also needs the bits of `commitment` pays
/// for its decomposition once, if it computes them on the same `Field` (or on a clone made after the bits were
/// computed).
///
/// # Soundness
/// A field element has 253 bits here, and `p` is the field modulus. Write `bits(x)` for the unique bits of a field
/// element `x`: the 253 bits of the integer below `p`. Write `LH(c) = BHP1024(false || bits(c))` for the leaf hash,
/// and `NH(l, r) = BHP512(true || l || r)` for the node hash of two strings of 253 bits. The console trees hash
/// unique bits: the parent of the nodes `x` and `y` is `NH(bits(x), bits(y))`.
///
/// The argument uses four properties. (1) and (2) are the collision resistance of BHP on bit strings of one length.
/// A failure of (3) or (4) is a discrete-logarithm relation between BHP bases. The BHP trees of `StatePath` rest on
/// the same four. None of them depends on whether a bit string is below `p`:
/// 1. `NH` is collision resistant: a node hash fixes the 506 bits of its two children and their order.
/// 2. `LH` is collision resistant: a leaf hash fixes its commitment.
/// 3. No leaf hash equals a node hash, for any two strings of 253 bits.
/// 4. No leaf hash and no node hash is zero.
///
/// ## The console tree
/// Write `e = NH(bits(0), bits(0))` for the empty hash. A console tree of depth `D` over `n` leaves is a complete
/// tree over `2^t >= n` leaf hashes, padded with `e` at level 0. Above it are `D - t` levels whose right child is
/// `e`.
/// ```text
///  level D           root = NH(X_{D-1}, e)
///                      /            \
///   ...            X_{D-1}           e         D - t levels: the right child is `e`
///                  /     \
///  level t       X_t      e
///               /   \
///   ...       ..     ..                        t levels: a complete tree
///            /  \   /  \
///  level 0   LH(c_0) .. LH(c_{n-1})  e .. e    2^t nodes: the leaf hashes, then padding
/// ```
/// A tree with no leaf has `t = 0`, and its node at level 0 is `e`. The drawing writes `NH(x, y)` for
/// `NH(bits(x), bits(y))`.
///
/// ## The walk
/// The walk starts at `node_0 = LH(commitment)`, with the unique bits of `commitment`. At level `j`, the index bit
/// `b_j` puts `node_j` to the left (`0`) or to the right (`1`) of the sibling `s_j`. The prover assigns two strings
/// of 253 bits, `l_j` for the left child and `r_j` for the right child, and `node_{j+1} = NH(l_j, r_j)`.
///
/// ## Node bits
/// The circuit enforces that each bit of `l_j` and `r_j` is a Boolean, and that the weighted sum of each string
/// equals its child in the field, that is, modulo `p`. It does not enforce that the strings are below `p`, which
/// `Field::to_bits_le` does at one more constraint for each bit. So the prover can assign `bits(x)` for a child `x`,
/// or the bits of the integer `x + p` when that is below `2^253`. A third string does not exist, because
/// `2p > 2^253`.
///
/// The second string does not help the prover. Suppose that `node_{j+1}` equals a node of a console tree, which is
/// `NH(bits(x), bits(y))` for its children `x` and `y`. Then `NH(l_j, r_j) = NH(bits(x), bits(y))`. By (1),
/// `l_j = bits(x)` and `r_j = bits(y)`. The sum constraints then make the left child `x` and the right child `y`. So
/// at each level whose result is a console node, the strings are the unique bits, and the children of the walk are
/// the children of the console node, in the order that `b_j` gives. A prover who assigns the bits of `x + p` gets
/// the node hash of another string, and by (1) no console node is the hash of that string. The steps below use (1)
/// in this sense.
///
/// The commitment keeps its unique bits. A caller computes the serial number of the record from the same bits, and
/// a second string would give one record a second serial number.
///
/// The Sapling circuit of Zcash makes the same choice for the nodes of its Merkle path. It takes the bits of both
/// children with `to_bits_le` and not with `to_bits_le_strict`, with the comment "We don't need to be strict,
/// because the function is collision-resistant" (`sapling-crypto/src/circuit.rs`).
///
/// ## The argument
/// If `node_D` is the root of a console tree of depth `D`, then `commitment` is the leaf of that tree at the index
/// `b_{D-1} .. b_0`:
/// - **Levels `D - 1` down to `t`.** By (1), `node_j` and `s_j` are `X_j` and `e`, in the order that `b_j` gives. If
///   `b_j = 1`, then `node_j = e = NH(bits(0), bits(0))`. For `j > 0`, `node_j = NH(l_{j-1}, r_{j-1})`, so by (1) both
///   strings are `bits(0)` and both children at level `j - 1` are zero. Then `node_{j-1} = 0`, and it is a leaf hash
///   or a node hash, which (4) excludes. For `j = 0`, `node_0` is a leaf hash, which (3) excludes. So `b_j = 0` and
///   `node_j = X_j`.
/// - **Levels `t - 1` down to `0`.** Every node of the complete tree above level 0 is `NH` of the unique bits of its
///   two children. By (1), `node_j` is the child that `b_j` names.
/// - **Level 0.** `node_0 = LH(commitment)` is the tree's node at the index. By (3) it is not the padding `e`, so the
///   index is below `n`. By (2), `commitment` is the leaf at the index. A tree with no leaf has only `e` at level 0,
///   so no walk reaches its root.
///
/// The argument needs the root to be the root of a console tree, which hashes unique bits. Both roots are public
/// inputs. The verifier builds the local tree itself, and the caller of the proof check looks for
/// `commitments_root` among the record commitments roots of the ledger.
///
/// ## Global spend
/// `is_global` selects `node_42` and `commitments_root`. For the honest prover the walk computes the nodes of
/// `MerklePath::verify` over all `COMMITMENTS_DEPTH` levels. It is not the same check: `MerklePath::verify` also
/// enforces that the bits of each child are below `p`, and this walk relies on (1) in its place. So `commitment` is
/// the leaf of the record commitments tree at the lower `COMMITMENTS_DEPTH` bits of the leaf index.
/// `commitments_leaf_index` enforces that the other bits are zero.
///
/// ## Local spend
/// `!is_global` selects `node_10` and `local_commitments_root`. The verifier computes that root: it is the root of the
/// console tree of depth `LOCAL_COMMITMENTS_DEPTH` over the record commitments of the transitions before this one.
/// ```text
///   s_41, b_41  -->  node_42      discarded: `!is_global` selects `node_10`
///      ...             ...
///   s_10, b_10  -->  node_11
///  ------------------------------------------------------------------
///   s_9,  b_9   -->  node_10  ==  [[ local_commitments_root ]]
///      ...             ...
///   s_0,  b_0   -->  node_1
///                    node_0   =   LH(commitment)
/// ```
/// `node_10` depends only on `commitment`, on `s_0 .. s_9` and `b_0 .. b_9`, and on the strings `l_0 .. l_9` and
/// `r_0 .. r_9`. So the argument of the walk, with `D = 10`, makes `commitment` a leaf of the local tree, and a
/// local tree with no leaf admits no commitment. The prover is free to choose `s_10 .. s_41` and `b_10 .. b_41`, and
/// the strings of the levels 10 to 41. They reach only `node_11 .. node_42`, which the selection discards, and the
/// leaf index, which the caller compares only for a global spend.
pub fn verify_commitments_path<A: Aleo>(
    path: &CommitmentsPath<A>,
    commitments_root: &Field<A>,
    local_commitments_root: &Field<A>,
    commitment: &Field<A>,
    is_global: &Boolean<A>,
) -> Boolean<A> {
    verify_commitments_path_with_hashes(
        path,
        commitments_root,
        local_commitments_root,
        commitment,
        is_global,
        A::hash_bhp1024,
        A::hash_bhp512,
    )
}

/// Returns `true` if `path` takes `commitment` to the root that `is_global` selects, as `verify_commitments_path`
/// does, with `hash_leaf` and `hash_node` in place of the leaf and node hashes.
///
/// Each hash receives the complete input of one hash call: the prefix bit, then the bits of the commitment for
/// `hash_leaf`, or the bits of the left and right children for `hash_node`. The bits of the commitment are unique.
/// The bits of the children are not: see `Field::to_non_unique_bits_le`.
///
/// The soundness argument of `verify_commitments_path` holds for the BHP hashes only. A caller with other hashes
/// must show the four properties that the argument names for them. Property (1) must hold for every string that
/// the walk can give `hash_node`, and not only for unique bits: a node hash must fix its two children as field
/// elements. A hash that is collision resistant on bit strings has this property. A hash that is collision
/// resistant only on the unique bits of field elements does not.
///
/// This function is public for tests of the walk with other hashes. It is not part of the API of this crate.
#[doc(hidden)]
pub fn verify_commitments_path_with_hashes<A: Aleo>(
    path: &CommitmentsPath<A>,
    commitments_root: &Field<A>,
    local_commitments_root: &Field<A>,
    commitment: &Field<A>,
    is_global: &Boolean<A>,
    hash_leaf: impl Fn(&[Boolean<A>]) -> Field<A>,
    hash_node: impl Fn(&[Boolean<A>]) -> Field<A>,
) -> Boolean<A> {
    let nodes = commitments_path_nodes(path, commitment, hash_leaf, hash_node);
    // `commitments_path_nodes` returns `COMMITMENTS_DEPTH + 1` nodes, and `LOCAL_COMMITMENTS_DEPTH < COMMITMENTS_DEPTH`.
    let (local_node, node) = (&nodes[LOCAL_COMMITMENTS_DEPTH as usize], &nodes[COMMITMENTS_DEPTH as usize]);
    // Select the node and the root it must equal.
    let candidate = Field::ternary(is_global, node, local_node);
    let root = Field::ternary(is_global, commitments_root, local_commitments_root);
    root.is_equal(&candidate)
}

/// Returns the nodes of the walk of `path` from the record commitment `commitment`: the leaf hash, then the node
/// after each of the `DEPTH` levels.
///
/// With the BHP hashes of `Aleo::verify_merkle_path_bhp` as `hash_leaf` and `hash_node`, the nodes are those of the
/// walk of `MerklePath::verify` for the honest prover. This walk does not enforce that the bits of the two children
/// are below the field modulus. `verify_commitments_path` says why that is sound for the BHP hashes.
///
/// The nodes are only for a comparison with roots that are computed outside the circuit from unique bits. A node is
/// not a function of the path and the commitment alone: a prover who assigns other bit strings gets other nodes. So
/// a circuit must not output a node of this walk, for example as the root of a tree it has changed.
fn commitments_path_nodes<A: Aleo, const DEPTH: u8>(
    path: &MerklePath<A, DEPTH>,
    commitment: &Field<A>,
    hash_leaf: impl Fn(&[Boolean<A>]) -> Field<A>,
    hash_node: impl Fn(&[Boolean<A>]) -> Field<A>,
) -> Vec<Field<A>> {
    let mut nodes = Vec::with_capacity(DEPTH as usize + 1);
    // Hash the leaf, prepended with a `false` bit.
    let mut node = hash_leaf(&[&[Boolean::constant(false)], &commitment.to_bits_le()[..]].concat());
    // The leaf index bits select the side of the current node at each level.
    let indicators = path.leaf_index().to_bits_le().into_iter().take(DEPTH as usize).map(|bit| !bit);
    for (indicator, sibling) in indicators.zip_eq(path.siblings()) {
        let left = Field::ternary(&indicator, &node, sibling);
        let right = Field::ternary(&indicator, sibling, &node);
        nodes.push(node);
        // Hash the children, prepended with a `true` bit.
        // The bits of the children are not unique: a prover can assign the bits of a child plus the field modulus.
        // The collision resistance of the node hash excludes that, as `verify_commitments_path` explains.
        let mut input = vec![Boolean::constant(true)];
        input.extend(left.to_non_unique_bits_le());
        input.extend(right.to_non_unique_bits_le());
        node = hash_node(&input);
    }
    nodes.push(node);
    nodes
}

/// Returns the leaf index of `path`, and enforces that its bits `COMMITMENTS_DEPTH..64` are zero.
///
/// The path walk reads only the lower `COMMITMENTS_DEPTH` bits of the `U64` leaf index. Without the zero check a
/// prover could set the upper bits freely, and any comparison on the leaf index would be the prover's choice. With
/// it, the returned index is the position that the walk proves, as a number below `2^COMMITMENTS_DEPTH`.
pub fn commitments_leaf_index<A: Aleo>(path: &CommitmentsPath<A>) -> U64<A> {
    let leaf_index = path.leaf_index();
    assert_upper_bits_are_zero(leaf_index);
    leaf_index.clone()
}

/// Enforces that bits `COMMITMENTS_DEPTH..64` of `leaf_index` are zero, with one constraint: their sum is zero.
/// Each bit is a Boolean, and a sum of at most 64 Booleans is below the field modulus, so the sum is zero only if
/// each bit is zero.
fn assert_upper_bits_are_zero<A: Aleo>(leaf_index: &U64<A>) {
    const _: () = assert!(COMMITMENTS_DEPTH as u32 <= u64::BITS);
    Boolean::assert_bits_are_zero(&leaf_index.to_bits_le()[COMMITMENTS_DEPTH as usize..]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Circuit;
    use console::{
        CommitmentsPath as ConsoleCommitmentsPath,
        LocalCommitmentsPath as ConsoleLocalCommitmentsPath,
        Network,
    };
    use snarkvm_utilities::{
        BigInteger,
        rand::{TestRng, Uniform},
    };

    type CurrentNetwork = <Circuit as Environment>::Network;

    const ITERATIONS: usize = 10;

    /// The last level of the local tree, and the last level of the record commitments tree.
    const LOCAL_TOP: usize = LOCAL_COMMITMENTS_DEPTH as usize - 1;
    const TOP: usize = COMMITMENTS_DEPTH as usize - 1;
    /// The first and the last level of the local tree, the first level above it, the levels on each side of the
    /// `u32` boundary, and the last level of the tree.
    const LEVELS: [usize; 6] = [0, LOCAL_TOP, LOCAL_TOP + 1, 31, 32, TOP];
    /// A leaf index with the bits of `LEVELS` set, but for the first level above the local tree, and
    /// `OTHER_CORNERS` with them unset and every other bit of the tree set.
    const CORNERS: u64 = 1 | 1 << LOCAL_TOP | 1 << 31 | 1 << 32 | 1 << TOP;
    const OTHER_CORNERS: u64 = CORNERS ^ ((1 << COMMITMENTS_DEPTH) - 1);

    /// Returns `num_leaves` random record commitments, and their leaves.
    fn sample_commitments(
        num_leaves: usize,
        rng: &mut TestRng,
    ) -> (Vec<console::Field<CurrentNetwork>>, Vec<Vec<bool>>) {
        let commitments =
            (0..num_leaves).map(|_| console::Field::rand(rng)).collect::<Vec<console::Field<CurrentNetwork>>>();
        let leaves = commitments.iter().map(|commitment| commitment.to_bits_le()).collect::<Vec<Vec<bool>>>();
        (commitments, leaves)
    }

    /// Returns a random leaf index of the record commitments tree.
    fn sample_leaf_index(rng: &mut TestRng) -> u64 {
        u64::rand(rng) >> (u64::BITS - COMMITMENTS_DEPTH as u32)
    }

    /// Returns the path of `COMMITMENTS_DEPTH` levels that has `local_path` as its first levels, then random
    /// siblings, and random leaf index bits above the local ones.
    fn sample_padded_path(
        local_path: &ConsoleLocalCommitmentsPath<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Result<ConsoleCommitmentsPath<CurrentNetwork>> {
        let upper_bits = sample_leaf_index(rng) >> LOCAL_COMMITMENTS_DEPTH << LOCAL_COMMITMENTS_DEPTH;
        let leaf_index = *local_path.leaf_index() | upper_bits;
        let mut siblings = local_path.siblings().to_vec();
        siblings.extend((LOCAL_COMMITMENTS_DEPTH..COMMITMENTS_DEPTH).map(|_| console::Field::rand(rng)));
        ConsoleCommitmentsPath::try_from((console::U64::new(leaf_index), siblings))
    }

    /// Checks `verify_commitments_path` for a record at a sampled position of a tree that is the global tree if
    /// `is_global` and the local tree otherwise. The root of the other tree is random.
    #[allow(clippy::too_many_arguments)]
    fn check_verify(
        mode: Mode,
        is_global: bool,
        is_valid_leaf: bool,
        is_valid_root: bool,
        num_constants: u64,
        num_public: u64,
        num_private: u64,
        num_constraints: u64,
    ) -> Result<()> {
        let rng = &mut TestRng::default();

        for i in 0..ITERATIONS {
            let (commitments, leaves) = sample_commitments(1 + i * 3, rng);
            let index = i % commitments.len();
            let commitment = if is_valid_leaf { commitments[index] } else { console::Field::rand(rng) };
            let (path, tree_root, is_valid) = if is_global {
                let tree = CurrentNetwork::merkle_tree_bhp::<COMMITMENTS_DEPTH>(&leaves)?;
                let path = tree.prove(index, &leaves[index])?;
                let root = if is_valid_root { *tree.root() } else { console::Field::rand(rng) };
                let is_valid = CurrentNetwork::verify_merkle_path_bhp(&path, &root, &commitment.to_bits_le());
                (path, root, is_valid)
            } else {
                let tree = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?;
                let local_path = tree.prove(index, &leaves[index])?;
                let root = if is_valid_root { *tree.root() } else { console::Field::rand(rng) };
                let is_valid = CurrentNetwork::verify_merkle_path_bhp(&local_path, &root, &commitment.to_bits_le());
                (sample_padded_path(&local_path, rng)?, root, is_valid)
            };
            assert_eq!(is_valid, is_valid_leaf && is_valid_root);
            let other_root = console::Field::rand(rng);
            let (commitments_root, local_commitments_root) =
                if is_global { (tree_root, other_root) } else { (other_root, tree_root) };

            Circuit::scope(format!("{mode} {is_global} {is_valid_leaf} {is_valid_root} {i}"), || {
                let path = CommitmentsPath::<Circuit>::new(mode, path);
                let commitments_root = Field::new(mode, commitments_root);
                let local_commitments_root = Field::new(mode, local_commitments_root);
                let commitment = Field::new(mode, commitment);
                let is_global = Boolean::new(mode, is_global);
                let candidate =
                    verify_commitments_path(&path, &commitments_root, &local_commitments_root, &commitment, &is_global);
                assert_eq!(candidate.eject_value(), is_valid);
                // The first iteration also allocates constants that later iterations reuse.
                if i > 0 {
                    assert_scope!(num_constants, num_public, num_private, num_constraints);
                }
            });
            Circuit::reset();
        }
        Ok(())
    }

    #[test]
    fn test_verify_commitments_path_constant() -> Result<()> {
        for is_global in [true, false] {
            check_verify(Mode::Constant, is_global, true, true, 68273, 0, 0, 0)?;
            check_verify(Mode::Constant, is_global, false, true, 68273, 0, 0, 0)?;
            check_verify(Mode::Constant, is_global, true, false, 68273, 0, 0, 0)?;
        }
        Ok(())
    }

    #[test]
    fn test_verify_commitments_path_public() -> Result<()> {
        for is_global in [true, false] {
            check_verify(Mode::Public, is_global, true, true, 17583, 110, 58782, 58933)?;
            check_verify(Mode::Public, is_global, false, true, 17583, 110, 58782, 58933)?;
            check_verify(Mode::Public, is_global, true, false, 17583, 110, 58782, 58933)?;
        }
        Ok(())
    }

    #[test]
    fn test_verify_commitments_path_private() -> Result<()> {
        for is_global in [true, false] {
            check_verify(Mode::Private, is_global, true, true, 17583, 0, 58892, 58933)?;
            check_verify(Mode::Private, is_global, false, true, 17583, 0, 58892, 58933)?;
            check_verify(Mode::Private, is_global, true, false, 17583, 0, 58892, 58933)?;
        }
        Ok(())
    }

    /// The circuit's walk reaches the root of the console local commitments tree from every leaf, after
    /// `LOCAL_COMMITMENTS_DEPTH` levels of the local path, and after the same levels of the padded path.
    #[test]
    fn test_local_node_is_console_root() -> Result<()> {
        let rng = &mut TestRng::default();
        let capacity = 1 << LOCAL_COMMITMENTS_DEPTH;
        for num_leaves in [1, 2, 3, 5, 8, 13, capacity] {
            let (commitments, leaves) = sample_commitments(num_leaves, rng);
            let tree = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?;
            for (index, commitment) in commitments.iter().enumerate() {
                let local_path = tree.prove(index, &leaves[index])?;
                let commitment = Field::<Circuit>::constant(*commitment);
                let path = MerklePath::<Circuit, LOCAL_COMMITMENTS_DEPTH>::constant(local_path.clone());
                let nodes = commitments_path_nodes(&path, &commitment, Circuit::hash_bhp1024, Circuit::hash_bhp512);
                assert_eq!(nodes[LOCAL_COMMITMENTS_DEPTH as usize].eject_value(), *tree.root(), "{index}/{num_leaves}");
                // The padded path of a few leaves reaches the same node.
                if index == 0 || index + 1 == num_leaves {
                    let path = CommitmentsPath::<Circuit>::constant(sample_padded_path(&local_path, rng)?);
                    let nodes = commitments_path_nodes(&path, &commitment, Circuit::hash_bhp1024, Circuit::hash_bhp512);
                    assert_eq!(nodes[LOCAL_COMMITMENTS_DEPTH as usize].eject_value(), *tree.root());
                }
                Circuit::reset();
            }
        }
        Ok(())
    }

    /// The root of an empty tree is the padding alone: the empty hash at the leaf level, then the empty hash as the
    /// sibling at every level. A walk from a commitment along that padding does not reach it.
    #[test]
    fn test_empty_local_root() -> Result<()> {
        let rng = &mut TestRng::default();
        let tree = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&[])?;
        let hash_children = |left: console::Field<CurrentNetwork>, right: console::Field<CurrentNetwork>| {
            CurrentNetwork::hash_bhp512(&[vec![true], left.to_bits_le(), right.to_bits_le()].concat())
        };
        let empty_hash = hash_children(console::Field::zero(), console::Field::zero())?;
        let mut root = empty_hash;
        for _ in 0..LOCAL_COMMITMENTS_DEPTH {
            root = hash_children(root, empty_hash)?;
        }
        assert_eq!(*tree.root(), root);

        // The empty tree has no leaf to prove.
        let (commitments, leaves) = sample_commitments(1, rng);
        assert!(tree.prove(0, &leaves[0]).is_err());
        // The padding siblings take a commitment elsewhere.
        let siblings = vec![empty_hash; LOCAL_COMMITMENTS_DEPTH as usize];
        let path = ConsoleLocalCommitmentsPath::<CurrentNetwork>::try_from((console::U64::new(0), siblings))?;
        assert!(!CurrentNetwork::verify_merkle_path_bhp(&path, tree.root(), &leaves[0]));
        let path = MerklePath::<Circuit, LOCAL_COMMITMENTS_DEPTH>::constant(path);
        let nodes = commitments_path_nodes(
            &path,
            &Field::constant(commitments[0]),
            Circuit::hash_bhp1024,
            Circuit::hash_bhp512,
        );
        assert_ne!(nodes[LOCAL_COMMITMENTS_DEPTH as usize].eject_value(), *tree.root());
        Ok(())
    }

    /// Returns a path at `leaf_index` with random siblings, and the nodes of its walk from `commitment`.
    fn sample_walk(
        commitment: console::Field<CurrentNetwork>,
        leaf_index: u64,
        rng: &mut TestRng,
    ) -> Result<(ConsoleCommitmentsPath<CurrentNetwork>, Vec<console::Field<CurrentNetwork>>)> {
        let siblings = (0..COMMITMENTS_DEPTH).map(|_| console::Field::rand(rng)).collect::<Vec<_>>();
        let leaf_hash = CurrentNetwork::hash_bhp1024(&[&[false], &commitment.to_bits_le()[..]].concat())?;
        let nodes = walk_from(leaf_hash, 0, leaf_index, &siblings)?;
        Ok((ConsoleCommitmentsPath::try_from((console::U64::new(leaf_index), siblings))?, nodes))
    }

    /// Returns `node` and `sibling` as the left and the right child at `level` of a walk at `leaf_index`.
    fn children(
        leaf_index: u64,
        level: usize,
        node: console::Field<CurrentNetwork>,
        sibling: console::Field<CurrentNetwork>,
    ) -> (console::Field<CurrentNetwork>, console::Field<CurrentNetwork>) {
        if (leaf_index >> level) & 1 == 0 { (node, sibling) } else { (sibling, node) }
    }

    /// Returns `node`, which is at `level` of a walk at `leaf_index`, and the nodes of the walk above it.
    fn walk_from(
        node: console::Field<CurrentNetwork>,
        level: usize,
        leaf_index: u64,
        siblings: &[console::Field<CurrentNetwork>],
    ) -> Result<Vec<console::Field<CurrentNetwork>>> {
        let mut nodes = vec![node];
        for (level, sibling) in siblings.iter().enumerate().skip(level) {
            let (left, right) = children(leaf_index, level, nodes[nodes.len() - 1], *sibling);
            nodes.push(hash_children(left, right)?);
        }
        Ok(nodes)
    }

    /// Returns `verify_commitments_path` of the private `path`, `commitment` and roots.
    fn verify(
        path: &ConsoleCommitmentsPath<CurrentNetwork>,
        commitment: console::Field<CurrentNetwork>,
        (commitments_root, local_commitments_root): (console::Field<CurrentNetwork>, console::Field<CurrentNetwork>),
        is_global: bool,
    ) -> bool {
        let path = CommitmentsPath::<Circuit>::new(Mode::Private, path.clone());
        let commitments_root = Field::new(Mode::Private, commitments_root);
        let local_commitments_root = Field::new(Mode::Private, local_commitments_root);
        let commitment = Field::new(Mode::Private, commitment);
        let is_global = Boolean::new(Mode::Private, is_global);
        let is_valid =
            verify_commitments_path(&path, &commitments_root, &local_commitments_root, &commitment, &is_global)
                .eject_value();
        assert!(Circuit::is_satisfied());
        Circuit::reset();
        is_valid
    }

    /// A path with one sibling or one leaf index bit changed does not reach the root. A local spend reads only the
    /// first `LOCAL_COMMITMENTS_DEPTH` levels, so its siblings and bits above them are free.
    #[test]
    fn test_crafted_paths() -> Result<()> {
        let rng = &mut TestRng::default();
        for leaf_index in [CORNERS, OTHER_CORNERS] {
            let commitment = console::Field::rand(rng);
            let (path, nodes) = sample_walk(commitment, leaf_index, rng)?;
            let roots = (nodes[COMMITMENTS_DEPTH as usize], nodes[LOCAL_COMMITMENTS_DEPTH as usize]);
            assert!(verify(&path, commitment, roots, true));
            assert!(verify(&path, commitment, roots, false));

            // A wrong sibling.
            for level in LEVELS {
                let mut siblings = path.siblings().to_vec();
                siblings[level] = console::Field::rand(rng);
                let crafted = ConsoleCommitmentsPath::try_from((path.leaf_index(), siblings))?;
                assert!(!verify(&crafted, commitment, roots, true), "level {level}");
                let is_local_level = level < LOCAL_COMMITMENTS_DEPTH as usize;
                assert_eq!(verify(&crafted, commitment, roots, false), !is_local_level, "level {level}");
            }
            // A flipped bit, which swaps the node and the sibling at its level.
            for bit in LEVELS.into_iter().chain([20]) {
                let crafted = ConsoleCommitmentsPath::try_from((
                    console::U64::new(*path.leaf_index() ^ (1 << bit)),
                    path.siblings().to_vec(),
                ))?;
                assert!(!verify(&crafted, commitment, roots, true), "bit {bit}");
                assert_eq!(verify(&crafted, commitment, roots, false), bit > LOCAL_TOP, "bit {bit}");
            }
        }
        Ok(())
    }

    /// The nodes of the console tree of depth `DEPTH` over `leaves`, as the doc of `verify_commitments_path` draws it:
    /// `nodes[level][position]`. Below level `t` they form a complete tree over `2^t >= leaves.len()` leaf hashes,
    /// padded with the empty hash `e` at level 0. Above it, position 0 is the spine and position 1 is `e`, up to the
    /// root.
    fn console_tree_nodes<const DEPTH: u8>(leaves: &[Vec<bool>]) -> Result<Vec<Vec<console::Field<CurrentNetwork>>>> {
        let empty_hash = hash_children(console::Field::zero(), console::Field::zero())?;
        let t = leaves.len().next_power_of_two().trailing_zeros() as usize;
        let mut level = (0..1 << t)
            .map(|position| match leaves.get(position) {
                Some(leaf) => CurrentNetwork::hash_bhp1024(&[&[false], &leaf[..]].concat()),
                None => Ok(empty_hash),
            })
            .collect::<Result<Vec<_>>>()?;
        let mut nodes = vec![];
        for depth in 0..DEPTH as usize {
            let next = match depth < t {
                true => level.chunks(2).map(|pair| hash_children(pair[0], pair[1])).collect::<Result<Vec<_>>>()?,
                false => vec![hash_children(level[0], empty_hash)?, empty_hash],
            };
            nodes.push(std::mem::replace(&mut level, next));
        }
        // Level `DEPTH` holds only the root.
        level.truncate(1);
        nodes.push(level);
        Ok(nodes)
    }

    /// Returns `NH(left, right)`.
    fn hash_children(
        left: console::Field<CurrentNetwork>,
        right: console::Field<CurrentNetwork>,
    ) -> Result<console::Field<CurrentNetwork>> {
        CurrentNetwork::hash_bhp512(&[vec![true], left.to_bits_le(), right.to_bits_le()].concat())
    }

    /// Returns whether the walk of the circuit and the console path check take `commitment` along `siblings` at
    /// `leaf_index` to `root`. Panics if they disagree.
    fn walk_reaches<const DEPTH: u8>(
        commitment: console::Field<CurrentNetwork>,
        leaf_index: usize,
        siblings: Vec<console::Field<CurrentNetwork>>,
        root: console::Field<CurrentNetwork>,
    ) -> Result<bool> {
        let path = <<MerklePath<Circuit, DEPTH> as Inject>::Primitive>::try_from((
            console::U64::new(leaf_index as u64),
            siblings,
        ))?;
        let is_console_valid = CurrentNetwork::verify_merkle_path_bhp(&path, &root, &commitment.to_bits_le());
        let nodes = commitments_path_nodes(
            &MerklePath::<Circuit, DEPTH>::constant(path),
            &Field::constant(commitment),
            Circuit::hash_bhp1024,
            Circuit::hash_bhp512,
        );
        // `commitments_path_nodes` returns `DEPTH + 1` nodes.
        let is_valid = nodes[DEPTH as usize].eject_value() == root;
        Circuit::reset();
        assert_eq!(is_valid, is_console_valid, "the circuit and the console disagree at leaf index {leaf_index}");
        Ok(is_valid)
    }

    /// Checks every position of every console tree of depth `DEPTH`, for every number of leaves.
    fn check_small_trees<const DEPTH: u8>(rng: &mut TestRng) -> Result<()> {
        let capacity = 1usize << DEPTH;
        let empty_hash = hash_children(console::Field::zero(), console::Field::zero())?;
        for num_leaves in 0..=capacity {
            let (commitments, leaves) = sample_commitments(num_leaves, rng);
            let tree = CurrentNetwork::merkle_tree_bhp::<DEPTH>(&leaves)?;
            let nodes = console_tree_nodes::<DEPTH>(&leaves)?;
            let root = *tree.root();
            assert_eq!(nodes[DEPTH as usize][0], root, "{num_leaves} leaves");
            // The siblings of the node at `position` of `level` and of its ancestors; `e` off the drawn nodes.
            let siblings = |level: usize, position: usize| {
                (level..DEPTH as usize)
                    .map(|depth| *nodes[depth].get((position >> (depth - level)) ^ 1).unwrap_or(&empty_hash))
                    .collect::<Vec<_>>()
            };

            for leaf_index in 0..capacity {
                let case = format!("depth {DEPTH}, {num_leaves} leaves, leaf index {leaf_index}");
                match commitments.get(leaf_index) {
                    // A real leaf reaches the root along its siblings, which are those of the console path.
                    Some(commitment) => {
                        let path = tree.prove(leaf_index, &commitment.to_bits_le())?;
                        assert_eq!(path.siblings(), siblings(0, leaf_index), "{case}");
                        assert!(
                            walk_reaches::<DEPTH>(*commitment, leaf_index, siblings(0, leaf_index), root)?,
                            "{case}"
                        );
                    }
                    // No candidate reaches the root from a padding position: zero, the empty hash that the tree
                    // stores there, and a commitment of the tree.
                    None => {
                        let candidates =
                            [console::Field::zero(), empty_hash].into_iter().chain(commitments.first().copied());
                        for candidate in candidates {
                            assert!(
                                !walk_reaches::<DEPTH>(candidate, leaf_index, siblings(0, leaf_index), root)?,
                                "{case}"
                            );
                        }
                    }
                }
            }

            // No interior node reaches the root as a commitment. A path has `DEPTH` levels, so the node either keeps
            // its position, below its own subtree, or moves down to level 0, with `e` above its ancestors.
            for (level, level_nodes) in nodes.iter().enumerate().skip(1) {
                for (position, node) in level_nodes.iter().enumerate() {
                    let case = format!("depth {DEPTH}, {num_leaves} leaves, node {position} of level {level}");
                    let below = position << level;
                    assert!(!walk_reaches::<DEPTH>(*node, below, siblings(0, below), root)?, "{case}");
                    let mut shifted = siblings(level, position);
                    shifted.resize(DEPTH as usize, empty_hash);
                    assert!(!walk_reaches::<DEPTH>(*node, position, shifted, root)?, "{case}");
                }
            }
        }
        Ok(())
    }

    /// Exhausts the trees of depths 1 to 4: every number of leaves, every position, and every interior node. A real
    /// leaf reaches the root. A padding position reaches it with no candidate. An interior node does not reach it as
    /// a commitment: the walk starts from its leaf hash `BHP1024(false || node)`, and every node it then passes is a
    /// node hash `BHP512(true || left || right)`, so reaching the root needs a leaf hash equal to a node hash, or a
    /// collision.
    #[test]
    fn test_small_trees_exhaustively() -> Result<()> {
        let rng = &mut TestRng::default();
        check_small_trees::<1>(rng)?;
        check_small_trees::<2>(rng)?;
        check_small_trees::<3>(rng)?;
        check_small_trees::<4>(rng)
    }

    #[test]
    fn test_commitments_leaf_index() -> Result<()> {
        let rng = &mut TestRng::default();
        let (_, leaves) = sample_commitments(7, rng);
        let tree = CurrentNetwork::merkle_tree_bhp::<COMMITMENTS_DEPTH>(&leaves)?;
        let mut paths =
            leaves.iter().enumerate().map(|(index, leaf)| tree.prove(index, leaf)).collect::<Result<Vec<_>>>()?;
        // Leaf indexes above `2^32`, up to the last leaf of the tree.
        for leaf_index in [1 << 32, CORNERS, (1 << COMMITMENTS_DEPTH) - 1, sample_leaf_index(rng)] {
            paths.push(sample_walk(console::Field::rand(rng), leaf_index, rng)?.0);
        }
        for path in paths {
            let expected = *path.leaf_index();
            let path = CommitmentsPath::<Circuit>::new(Mode::Private, path);
            Circuit::scope(format!("leaf index {expected}"), || {
                let leaf_index = commitments_leaf_index(&path);
                assert_eq!(*leaf_index.eject_value(), expected);
                assert_scope!(0, 0, 0, 1);
            });
            Circuit::reset();
        }
        Ok(())
    }

    /// The zero check of `commitments_leaf_index` accepts a leaf index below `2^COMMITMENTS_DEPTH`, and rejects a
    /// leaf index with any of the bits `COMMITMENTS_DEPTH..64` set. A console path cannot hold such an index, so the
    /// test gives the check a `U64` directly, as a prover could.
    #[test]
    fn test_leaf_index_upper_bits_are_zero() {
        let rng = &mut TestRng::default();
        let is_accepted = |leaf_index: u64| {
            let circuit_leaf_index = U64::<Circuit>::new(Mode::Private, console::U64::new(leaf_index));
            let is_accepted = Circuit::scope(format!("leaf index {leaf_index}"), || {
                assert_upper_bits_are_zero(&circuit_leaf_index);
                assert_eq!(Circuit::num_constraints_in_scope(), 1);
                Circuit::is_satisfied_in_scope()
            });
            Circuit::reset();
            is_accepted
        };

        let capacity = 1u64 << COMMITMENTS_DEPTH;
        // Every bit of the tree, alone and with the bits below it, and random leaf indexes.
        assert!(is_accepted(0));
        for bit in 0..COMMITMENTS_DEPTH {
            assert!(is_accepted(1 << bit), "bit {bit}");
            assert!(is_accepted((2 << bit) - 1), "bit {bit}");
            assert!(is_accepted(sample_leaf_index(rng)));
        }
        // Every bit above the tree: alone, on a random leaf index, and with every bit above it.
        for bit in COMMITMENTS_DEPTH as u32..u64::BITS {
            assert!(!is_accepted(1 << bit), "bit {bit}");
            assert!(!is_accepted(sample_leaf_index(rng) | (1 << bit)), "bit {bit}");
            assert!(!is_accepted(u64::MAX << bit), "bit {bit}");
        }
        assert!(is_accepted(capacity - 1));
        assert!(!is_accepted(capacity));
        assert!(!is_accepted(u64::MAX));
    }

    /// Returns the bits of the integer `value + p`, for the field modulus `p`, if it is below `2^253`. They are the
    /// second string of 253 bits whose weighted sum is `value` in the field.
    fn second_bits(value: console::Field<CurrentNetwork>) -> Option<Vec<bool>> {
        let size_in_bits = console::Field::<CurrentNetwork>::size_in_bits();
        let mut sum = value.to_bigint();
        assert!(!sum.add_nocarry(&<Circuit as Environment>::BaseField::modulus()));
        let bits = sum.to_bits_le();
        bits[size_in_bits..].iter().all(|bit| !bit).then(|| bits[..size_in_bits].to_vec())
    }

    /// The walk does not check that the bits of a child are below the field modulus `p`, so a prover can give the
    /// node hash the bits of `child + p` for an honest child. That string hashes to another node, and the walk
    /// above it reaches no node of the honest walk, up to the root.
    ///
    /// `test_non_unique_bits_le_have_two_representations` of `snarkvm-circuit-types-field` shows that the constraint
    /// of `Field::to_non_unique_bits_le` accepts the second string.
    #[test]
    fn test_second_node_bits_do_not_reach_the_root() -> Result<()> {
        let rng = &mut TestRng::default();
        let mut num_cases = 0;
        for leaf_index in [CORNERS, OTHER_CORNERS, sample_leaf_index(rng)] {
            let (path, nodes) = sample_walk(console::Field::rand(rng), leaf_index, rng)?;
            for level in LEVELS.into_iter().chain([1]) {
                let (left, right) = children(leaf_index, level, nodes[level], path.siblings()[level]);
                for (is_left_second, is_right_second) in [(true, false), (false, true), (true, true)] {
                    // The strings of the prover: the second string where chosen, if the child has one.
                    let left_bits = if is_left_second { second_bits(left) } else { Some(left.to_bits_le()) };
                    let right_bits = if is_right_second { second_bits(right) } else { Some(right.to_bits_le()) };
                    let (Some(left_bits), Some(right_bits)) = (left_bits, right_bits) else { continue };

                    // The node of the two strings, and the walk above it.
                    let node = CurrentNetwork::hash_bhp512(&[vec![true], left_bits, right_bits].concat())?;
                    let crafted = walk_from(node, level + 1, leaf_index, path.siblings())?;
                    for (upper, (crafted, honest)) in crafted.iter().zip_eq(&nodes[level + 1..]).enumerate() {
                        assert_ne!(crafted, honest, "level {level}, node {}", level + 1 + upper);
                    }
                    num_cases += 1;
                }
            }
        }
        // About 71% of the field elements have a second string.
        assert!(num_cases > 20, "{num_cases}");
        Ok(())
    }

    /// The leaf hash gets the unique bits of the commitment: the variables that `commitment.to_bits_le()` returns
    /// afterwards, which the serial number gadget reuses.
    #[test]
    fn test_leaf_hash_gets_the_unique_bits() -> Result<()> {
        let rng = &mut TestRng::default();
        let (path, _) = sample_walk(console::Field::rand(rng), CORNERS, rng)?;
        let path = CommitmentsPath::<Circuit>::new(Mode::Private, path);
        let commitment = Field::<Circuit>::new(Mode::Private, console::Field::rand(rng));
        let leaf_input = std::cell::RefCell::new(vec![]);
        let hash_leaf = |bits: &[Boolean<Circuit>]| {
            *leaf_input.borrow_mut() = bits.to_vec();
            Circuit::hash_bhp1024(bits)
        };
        let zero = Field::constant(console::Field::zero());
        let is_global = Boolean::new(Mode::Private, true);
        let _ = verify_commitments_path_with_hashes(
            &path,
            &zero,
            &zero,
            &commitment,
            &is_global,
            hash_leaf,
            Circuit::hash_bhp512,
        );
        // The difference of two linear combinations is constant only if they have the same variables.
        for (leaf_bit, unique_bit) in leaf_input.borrow()[1..].iter().zip_eq(&commitment.to_bits_le()) {
            assert!((&**leaf_bit - &**unique_bit).is_constant());
        }
        Circuit::reset();
        Ok(())
    }
}
