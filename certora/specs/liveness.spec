// liveness.spec -- Satisfy (reachability) proofs for Ceaser protocol (Tier 1)
//
// Uses `satisfy` to prove each core operation CAN succeed -- i.e., there exists
// at least one valid execution path where the function does not revert.
// This guards against accidentally making operations unreachable via overly
// restrictive preconditions (rate limits, denomination checks, etc.).
//
// Uses ALWAYS(true) verifier summary so that proof verification always passes,
// focusing the reachability check on contract-level logic rather than the
// nondeterministic proof system model.

using zkWrapperHarness as wrapper;

methods {
    function wrapper.getTotalLocked(uint256)       external returns (uint256) envfree;
    function wrapper.isNullifierSpent(bytes32)      external returns (bool)    envfree;
    function wrapper.getKnownRoot(bytes32)          external returns (bool)    envfree;
    function wrapper.getNextLeafIndex()             external returns (uint32)  envfree;
    function wrapper.getCurrentRoot()               external returns (bytes32) envfree;
    function wrapper.getFeeTreasury()               external returns (address) envfree;
    function wrapper.getRelayerFund()               external returns (address) envfree;
    function wrapper.isWhitelisted(address)         external returns (bool)    envfree;
    function wrapper.paused()                       external returns (bool)    envfree;
    function wrapper.owner()                        external returns (address) envfree;

    // ALWAYS(true): verifiers always accept, proving contract logic reachability
    // (not proof system behavior). Separate conf from safety specs.
    function _.verify(bytes, bytes32[]) external => ALWAYS(true);
    function _.poseidon(uint256[2]) external => NONDET;
}

// ============ LIVENESS (SATISFY) RULES ============

/// @notice shieldETH is reachable: there exists a valid state and input
/// where shieldETH completes without reverting.
/// Requires hint: tree not full, not paused (guides prover to valid witness).
rule shield_eth_is_reachable() {
    env e;
    require !wrapper.paused();
    require wrapper.getNextLeafIndex() < 16777216; // tree not full

    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldETH(e, proof, commitment, amount);

    satisfy true;
}

/// @notice shieldERC20 is reachable: there exists a valid state and input
/// where shieldERC20 completes without reverting.
rule shield_erc20_is_reachable() {
    env e;
    require !wrapper.paused();
    require wrapper.getNextLeafIndex() < 16777216; // tree not full

    bytes proof;
    bytes32 commitment;
    uint256 amount;
    uint256 assetId;

    wrapper.shieldERC20(e, proof, commitment, amount, assetId);

    satisfy true;
}

/// @notice unshield is reachable: there exists a valid state and input
/// where unshield completes without reverting.
rule unshield_is_reachable() {
    env e;
    bytes proof;
    bytes32 nullHash;
    uint256 amount;
    uint256 assetId;
    address recipient;
    bytes32 root;

    wrapper.unshield(e, proof, nullHash, amount, assetId, recipient, root);

    satisfy true;
}

/// @notice privateTransfer is reachable: there exists a valid state and input
/// where privateTransfer completes without reverting.
rule transfer_is_reachable() {
    env e;
    require !wrapper.paused();
    require wrapper.getNextLeafIndex() < 16777216; // tree not full

    bytes proof;
    bytes32 nullHash;
    bytes32 newCommitment;
    bytes32 root;
    uint256 assetId;

    wrapper.privateTransfer(e, proof, nullHash, newCommitment, root, assetId);

    satisfy true;
}

/// @notice registerAsset is reachable: there exists a valid state and input
/// where registerAsset completes without reverting.
rule register_asset_is_reachable() {
    env e;
    address token;

    wrapper.registerAsset(e, token);

    satisfy true;
}

/// @notice Admin operations are reachable: pause can succeed when called by owner.
rule admin_ops_are_reachable() {
    env e;

    wrapper.pause(e);

    satisfy true;
}
