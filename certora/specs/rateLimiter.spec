// rateLimiter.spec -- Rate limiting invariants for Ceaser protocol (Tier 2)
//
// Verified properties:
//   1. Global block limits: shield/unshield totals respect per-block caps
//   2. Block total monotonicity: per-block totals never decrease (parametric)
//   3. Exact increment: shield/unshield increase block totals by exactly the amount
//   4. Constant correctness: limit constants match expected values

using zkWrapperHarness as wrapper;

methods {
    function wrapper.getBlockShieldTotal(uint256)  external returns (uint256) envfree;
    function wrapper.getBlockBurnTotal(uint256)    external returns (uint256) envfree;
    function wrapper.MAX_SHIELD_PER_BLOCK()        external returns (uint256) envfree;
    function wrapper.MAX_BURN_PER_BLOCK()          external returns (uint256) envfree;
    function wrapper.MAX_SHIELD_PER_ADDR_HOUR()    external returns (uint256) envfree;
    function wrapper.MAX_BURN_PER_ADDR_HOUR()      external returns (uint256) envfree;

    function _.verify(bytes, bytes32[]) external => NONDET;
    function _.poseidon(uint256[2]) external => NONDET;
}

// ============ GLOBAL BLOCK LIMITS ============

/// @notice After a successful shieldETH, block shield total does not exceed the cap.
rule shield_respects_block_limit() {
    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldETH@withrevert(e, proof, commitment, amount);
    bool reverted = lastReverted;

    uint256 blockTotal = wrapper.getBlockShieldTotal(e.block.number);
    assert !reverted => blockTotal <= wrapper.MAX_SHIELD_PER_BLOCK(),
        "Block shield total must not exceed MAX_SHIELD_PER_BLOCK after successful shield";
}

/// @notice After a successful unshield, block burn total does not exceed the cap.
rule unshield_respects_block_limit() {
    env e;
    bytes proof;
    bytes32 nullHash;
    uint256 amount;
    uint256 assetId;
    address recipient;
    bytes32 root;

    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    bool reverted = lastReverted;

    uint256 blockTotal = wrapper.getBlockBurnTotal(e.block.number);
    assert !reverted => blockTotal <= wrapper.MAX_BURN_PER_BLOCK(),
        "Block burn total must not exceed MAX_BURN_PER_BLOCK after successful unshield";
}

/// @notice shieldERC20 also respects the global per-block shield limit.
rule shieldERC20_respects_block_limit() {
    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;
    uint256 assetId;

    wrapper.shieldERC20@withrevert(e, proof, commitment, amount, assetId);
    bool reverted = lastReverted;

    uint256 blockTotal = wrapper.getBlockShieldTotal(e.block.number);
    assert !reverted => blockTotal <= wrapper.MAX_SHIELD_PER_BLOCK(),
        "Block shield total must not exceed MAX_SHIELD_PER_BLOCK after shieldERC20";
}

// ============ BLOCK TOTAL MONOTONICITY ============

/// @notice The per-block shield total for any given block never decreases.
/// Parametric over all methods.
rule block_shield_total_monotonic(method f)
    filtered { f -> !f.isView }
{
    env e;
    uint256 blockNum = e.block.number;
    uint256 totalBefore = wrapper.getBlockShieldTotal(blockNum);

    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    uint256 totalAfter = wrapper.getBlockShieldTotal(blockNum);
    assert !reverted => totalAfter >= totalBefore,
        "Block shield total for a given block must never decrease";
}

/// @notice The per-block burn total for any given block never decreases.
/// Parametric over all methods.
rule block_burn_total_monotonic(method f)
    filtered { f -> !f.isView }
{
    env e;
    uint256 blockNum = e.block.number;
    uint256 totalBefore = wrapper.getBlockBurnTotal(blockNum);

    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    uint256 totalAfter = wrapper.getBlockBurnTotal(blockNum);
    assert !reverted => totalAfter >= totalBefore,
        "Block burn total for a given block must never decrease";
}

// ============ EXACT INCREMENT ============

/// @notice shieldETH increases the block shield total by exactly the shielded amount.
/// Stronger than monotonicity: proves exact accounting, not just non-decrease.
rule shield_exact_block_increment() {
    env e;
    uint256 blockNum = e.block.number;
    uint256 totalBefore = wrapper.getBlockShieldTotal(blockNum);

    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldETH@withrevert(e, proof, commitment, amount);
    bool reverted = lastReverted;

    uint256 totalAfter = wrapper.getBlockShieldTotal(blockNum);
    assert !reverted => totalAfter == totalBefore + amount,
        "Block shield total must increase by exactly the shielded amount";
}

/// @notice unshield increases the block burn total by exactly the unshielded amount.
rule burn_exact_block_increment() {
    env e;
    uint256 blockNum = e.block.number;
    uint256 totalBefore = wrapper.getBlockBurnTotal(blockNum);

    bytes proof;
    bytes32 nullHash;
    uint256 amount;
    uint256 assetId;
    address recipient;
    bytes32 root;

    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    bool reverted = lastReverted;

    uint256 totalAfter = wrapper.getBlockBurnTotal(blockNum);
    assert !reverted => totalAfter == totalBefore + amount,
        "Block burn total must increase by exactly the unshielded amount";
}

// ============ LIMIT CONSTANTS SANITY ============

/// @notice Limit constants match the documented values.
rule constants_are_correct() {
    assert wrapper.MAX_SHIELD_PER_BLOCK() == 1000000000000000000000,
        "MAX_SHIELD_PER_BLOCK must be 1000 ether";
    assert wrapper.MAX_BURN_PER_BLOCK() == 100000000000000000000,
        "MAX_BURN_PER_BLOCK must be 100 ether";
    assert wrapper.MAX_SHIELD_PER_ADDR_HOUR() == 50000000000000000000,
        "MAX_SHIELD_PER_ADDR_HOUR must be 50 ether";
    assert wrapper.MAX_BURN_PER_ADDR_HOUR() == 50000000000000000000,
        "MAX_BURN_PER_ADDR_HOUR must be 50 ether";
}
