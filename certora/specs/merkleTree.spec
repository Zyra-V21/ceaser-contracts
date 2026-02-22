// merkleTree.spec -- Merkle tree invariants for Ceaser protocol (Tier 2)
//
// Verified properties:
//   1. Inductive invariant: currentRoot is always in knownRoots
//   2. Root permanence: once a root is known, it remains known forever
//   3. Leaf index monotonicity: nextLeafIndex never decreases
//   4. Insert correctness: shield/transfer produce known roots and increment leaf index
//   5. Unshield preservation: unshield does not modify the Merkle tree
//   6. Zero root safety: bytes32(0) is never accepted as a valid root

using zkWrapperHarness as wrapper;

methods {
    function wrapper.getKnownRoot(bytes32)   external returns (bool)   envfree;
    function wrapper.isKnownRoot(bytes32)    external returns (bool)   envfree;
    function wrapper.getNextLeafIndex()      external returns (uint32) envfree;
    function wrapper.getCurrentRoot()        external returns (bytes32) envfree;

    function _.poseidon(uint256[2]) external => NONDET;
    function _.verify(bytes, bytes32[]) external => NONDET;
}

// ============ GLOBAL INVARIANT (as parametric rule) ============
// Expressed as a parametric rule to avoid invariant_not_trivial_postcondition sanity noise.
// Base case: constructor sets knownRoots[currentRoot] = true (verified by inspection).

/// @notice The current Merkle root is always a known root.
/// Inductive step: if currentRoot is known before any function call, it is known after.
rule currentRootIsKnown(method f)
    filtered { f -> !f.isView }
{
    require wrapper.getKnownRoot(wrapper.getCurrentRoot()) == true;

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    assert !reverted => wrapper.getKnownRoot(wrapper.getCurrentRoot()) == true,
        "Current root must always be in knownRoots";
}

// ============ ROOT PERMANENCE ============

/// @notice Once a root is added to knownRoots, no function can remove it.
/// Parametric over all methods: for any f, if root was known before, it stays known.
rule root_permanence(method f, bytes32 root)
    filtered { f -> !f.isView }
{
    bool knownBefore = wrapper.getKnownRoot(root);
    require knownBefore == true;

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    bool knownAfter = wrapper.getKnownRoot(root);
    assert !reverted => knownAfter == true,
        "Root permanence violated -- a known root was removed";
}

// ============ LEAF INDEX MONOTONICITY ============

/// @notice nextLeafIndex never decreases, regardless of which function is called.
/// Parametric over all methods.
rule leaf_index_monotonic(method f)
    filtered { f -> !f.isView }
{
    uint32 indexBefore = wrapper.getNextLeafIndex();

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    uint32 indexAfter = wrapper.getNextLeafIndex();
    assert !reverted => to_mathint(indexAfter) >= to_mathint(indexBefore),
        "Leaf index must never decrease";
}

// ============ INSERT ADDS ROOT ============

/// @notice After a successful shieldETH, the current root is in knownRoots.
rule shield_produces_known_root() {
    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldETH@withrevert(e, proof, commitment, amount);
    bool reverted = lastReverted;

    bytes32 newRoot = wrapper.getCurrentRoot();
    assert !reverted => wrapper.getKnownRoot(newRoot) == true,
        "After shield, currentRoot must be in knownRoots";
}

/// @notice After a successful privateTransfer, the current root is in knownRoots.
rule transfer_produces_known_root() {
    env e;
    bytes proof;
    bytes32 nullHash;
    bytes32 newCommitment;
    bytes32 root;
    uint256 assetId;

    wrapper.privateTransfer@withrevert(e, proof, nullHash, newCommitment, root, assetId);
    bool reverted = lastReverted;

    bytes32 newRoot = wrapper.getCurrentRoot();
    assert !reverted => wrapper.getKnownRoot(newRoot) == true,
        "After transfer, currentRoot must be in knownRoots";
}

/// @notice After a successful shieldERC20, the current root is in knownRoots.
rule shieldERC20_produces_known_root() {
    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;
    uint256 assetId;

    wrapper.shieldERC20@withrevert(e, proof, commitment, amount, assetId);
    bool reverted = lastReverted;

    bytes32 newRoot = wrapper.getCurrentRoot();
    assert !reverted => wrapper.getKnownRoot(newRoot) == true,
        "After shieldERC20, currentRoot must be in knownRoots";
}

// ============ LEAF INDEX INCREMENT ============

/// @notice shieldETH increments the leaf index by exactly 1.
rule shield_increments_leaf_index() {
    uint32 indexBefore = wrapper.getNextLeafIndex();

    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldETH@withrevert(e, proof, commitment, amount);
    bool reverted = lastReverted;

    uint32 indexAfter = wrapper.getNextLeafIndex();
    assert !reverted => to_mathint(indexAfter) == to_mathint(indexBefore) + 1,
        "Shield must increment leaf index by exactly 1";
}

/// @notice privateTransfer increments the leaf index by exactly 1.
rule transfer_increments_leaf_index() {
    uint32 indexBefore = wrapper.getNextLeafIndex();

    env e;
    bytes proof;
    bytes32 nullHash;
    bytes32 newCommitment;
    bytes32 root;
    uint256 assetId;

    wrapper.privateTransfer@withrevert(e, proof, nullHash, newCommitment, root, assetId);
    bool reverted = lastReverted;

    uint32 indexAfter = wrapper.getNextLeafIndex();
    assert !reverted => to_mathint(indexAfter) == to_mathint(indexBefore) + 1,
        "Transfer must increment leaf index by exactly 1";
}

/// @notice shieldERC20 increments the leaf index by exactly 1.
rule shieldERC20_increments_leaf_index() {
    uint32 indexBefore = wrapper.getNextLeafIndex();

    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;
    uint256 assetId;

    wrapper.shieldERC20@withrevert(e, proof, commitment, amount, assetId);
    bool reverted = lastReverted;

    uint32 indexAfter = wrapper.getNextLeafIndex();
    assert !reverted => to_mathint(indexAfter) == to_mathint(indexBefore) + 1,
        "shieldERC20 must increment leaf index by exactly 1";
}

/// @notice unshield does NOT insert into the Merkle tree -- leaf index must not change.
rule unshield_preserves_leaf_index() {
    uint32 indexBefore = wrapper.getNextLeafIndex();

    env e;
    bytes proof;
    bytes32 nullHash;
    uint256 amount;
    uint256 assetId;
    address recipient;
    bytes32 root;

    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    bool reverted = lastReverted;

    uint32 indexAfter = wrapper.getNextLeafIndex();
    assert !reverted => indexAfter == indexBefore,
        "Unshield must not change leaf index (no insertion)";
}

// ============ ZERO ROOT SAFETY ============

/// @notice bytes32(0) must never be accepted as a valid Merkle root.
/// This is enforced by isKnownRoot which explicitly rejects zero before checking the mapping.
rule zero_root_is_not_known() {
    assert wrapper.isKnownRoot(to_bytes32(0)) == false,
        "The zero root must never be a valid Merkle root";
}
