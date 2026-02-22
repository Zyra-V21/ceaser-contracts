// ghosts.spec -- Ghost variable tracking with Sstore hooks (Tier 1)
//
// Aave-style sum invariants: ghost variables with storage hooks track
// cumulative state transitions per transaction. Proves bounded, monotonic
// behavior for nullifiers, roots, leaf inserts, and fund flow.
//
// Pattern: ghost + Sstore hook + parametric rule (delta-based) = sum invariant
//
// IMPORTANT: Sstore hooks fire during Certora's initial state setup (before f).
// Rules must capture ghost values BEFORE the call and assert on the DELTA,
// not on absolute values. This is the standard Aave/OZ pattern.
//
// Ghost Variables:
//   1. ghostNullifierCount  -- counts nullifier false->true transitions
//   2. ghostKnownRootCount  -- counts knownRoots false->true transitions
//   3. ghostLeafInsertCount -- counts nextLeafIndex increments
//   4. ghostNetFlow         -- cumulative totalLocked delta across all assets

using zkWrapperHarness as wrapper;

methods {
    function wrapper.getTotalLocked(uint256)       external returns (uint256) envfree;
    function wrapper.isNullifierSpent(bytes32)      external returns (bool)    envfree;
    function wrapper.getKnownRoot(bytes32)          external returns (bool)    envfree;
    function wrapper.getNextLeafIndex()             external returns (uint32)  envfree;
    function wrapper.getCurrentRoot()               external returns (bytes32) envfree;

    function _.verify(bytes, bytes32[]) external => NONDET;
    function _.poseidon(uint256[2]) external => NONDET;
}

// ============ GHOST VARIABLES ============

// Ghosts MUST be persistent to survive external calls (recipient.call,
// feeTreasury.call, relayerFund.call). Without persistent, Certora havoces
// ghost values on external calls -- optimistic_fallback only protects
// Solidity storage, not CVL ghosts.

persistent ghost mathint ghostNullifierCount {
    init_state axiom ghostNullifierCount == 0;
}

persistent ghost mathint ghostKnownRootCount {
    init_state axiom ghostKnownRootCount == 0;
}

persistent ghost mathint ghostLeafInsertCount {
    init_state axiom ghostLeafInsertCount == 0;
}

persistent ghost mathint ghostNetFlow {
    init_state axiom ghostNetFlow == 0;
}

// ============ SSTORE HOOKS ============

// Track nullifier false->true transitions (spend events)
hook Sstore nullifiers[KEY bytes32 k] bool newVal (bool oldVal) {
    if (!oldVal && newVal) {
        ghostNullifierCount = ghostNullifierCount + 1;
    }
}

// Track knownRoots false->true transitions (new root registrations)
hook Sstore knownRoots[KEY bytes32 k] bool newVal (bool oldVal) {
    if (!oldVal && newVal) {
        ghostKnownRootCount = ghostKnownRootCount + 1;
    }
}

// Track nextLeafIndex increments (Merkle tree insertions)
hook Sstore nextLeafIndex uint32 newVal (uint32 oldVal) {
    ghostLeafInsertCount = ghostLeafInsertCount + (to_mathint(newVal) - to_mathint(oldVal));
}

// Track totalLocked deltas across all asset IDs (net fund flow)
hook Sstore totalLocked[KEY uint256 k] uint256 newVal (uint256 oldVal) {
    ghostNetFlow = ghostNetFlow + (to_mathint(newVal) - to_mathint(oldVal));
}

// ============ SUM INVARIANT RULES (DELTA-BASED) ============

/// @notice Per-transaction nullifier spend count is 0 or 1.
/// Delta-based: captures ghost before f, asserts on the change caused by f only.
/// Each privacy operation spends at most one nullifier (unshield or transfer).
rule nullifier_count_monotonic(method f)
    filtered { f -> !f.isView }
{
    mathint countBefore = ghostNullifierCount;

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    mathint delta = ghostNullifierCount - countBefore;

    assert !reverted => delta >= 0 && delta <= 1,
        "Nullifier spend delta must be 0 or 1 per transaction";
}

/// @notice Per-transaction root addition count is 0 or 1.
/// Delta-based: each Merkle insert registers exactly one new root.
rule root_count_monotonic(method f)
    filtered { f -> !f.isView }
{
    mathint countBefore = ghostKnownRootCount;

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    mathint delta = ghostKnownRootCount - countBefore;

    assert !reverted => delta >= 0 && delta <= 1,
        "Root addition delta must be 0 or 1 per transaction";
}

/// @notice Every leaf insert is paired with exactly one root addition.
/// Delta-based: _insert() atomically increments nextLeafIndex and sets
/// knownRoots[newRoot] = true. The deltas must be equal.
rule leaf_inserts_track_roots(method f)
    filtered { f -> !f.isView }
{
    mathint leafBefore = ghostLeafInsertCount;
    mathint rootBefore = ghostKnownRootCount;

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    mathint leafDelta = ghostLeafInsertCount - leafBefore;
    mathint rootDelta = ghostKnownRootCount - rootBefore;

    assert !reverted => leafDelta == rootDelta,
        "Leaf insert delta must equal root addition delta (1:1 coupling)";
}

/// @notice Per-transaction net fund flow is bounded by max denomination.
/// Delta-based: shields add +amount, unshields add -amount, all others 0.
/// Valid denominations cap at 100 ether, so |delta| <= 100 ether.
rule net_flow_bounded(method f)
    filtered { f -> !f.isView }
{
    mathint flowBefore = ghostNetFlow;

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    mathint flowDelta = ghostNetFlow - flowBefore;

    // 100 ether = 100000000000000000000 wei (max denomination)
    assert !reverted =>
        flowDelta >= -100000000000000000000 &&
        flowDelta <= 100000000000000000000,
        "Net flow delta must be bounded by max denomination (100 ether)";
}
