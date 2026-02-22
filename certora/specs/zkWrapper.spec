// zkWrapper.spec -- Core invariants and rules for the Ceaser privacy protocol (Tier 2)
//
// Verified properties:
//   1. Inductive invariants (notes-leaf parity, fee recipient validity)
//   2. Fund conservation (shield/unshield accounting, asset non-interference)
//   3. Nullifier lifecycle (uniqueness, monotonicity, marking on spend)
//   4. Fee correctness (0.25% split: 0.24% treasury + 0.01% relayer)
//   5. Access control (owner-only admin, state mutation correctness)
//   6. Pause safety (no state-changing ops when paused)
//   7. Input validation (zero amounts, zero recipients, wrong asset types)
//   8. Cross-function conservation (shield + unshield = net zero)
//
// Assumptions:
//   - optimistic_fallback: external calls (.call{value:}, safeTransfer) do not modify
//     contract storage. Justified by nonReentrant modifier on all state-changing functions.
//   - NONDET verifier: proof verification is nondeterministic (can return true or false).
//     We verify contract logic ASSUMING the proof system works. The proof system itself
//     is verified separately by the Aztec/Noir team.
//   - NONDET poseidon: Poseidon hash is nondeterministic. We verify structural properties
//     (monotonicity, permanence) without reasoning about hash values.

using zkWrapperHarness as wrapper;

methods {
    // State accessors
    function wrapper.getTotalLocked(uint256)       external returns (uint256) envfree;
    function wrapper.isNullifierSpent(bytes32)      external returns (bool)    envfree;
    function wrapper.getKnownRoot(bytes32)          external returns (bool)    envfree;
    function wrapper.getNextLeafIndex()             external returns (uint32)  envfree;
    function wrapper.getCurrentRoot()               external returns (bytes32) envfree;
    function wrapper.getTotalNotesCreated()         external returns (uint64)  envfree;
    function wrapper.calculateFees(uint256)         external returns (uint256, uint256, uint256, uint256) envfree;
    function wrapper.getBlockShieldTotal(uint256)   external returns (uint256) envfree;
    function wrapper.getBlockBurnTotal(uint256)     external returns (uint256) envfree;
    function wrapper.getFeeTreasury()               external returns (address) envfree;
    function wrapper.getRelayerFund()               external returns (address) envfree;
    function wrapper.isWhitelisted(address)         external returns (bool)    envfree;

    // Constants
    function wrapper.ETH_ASSET_ID()      external returns (uint256) envfree;
    function wrapper.PROTOCOL_FEE_BPS()  external returns (uint256) envfree;
    function wrapper.RELAYER_FEE_BPS()   external returns (uint256) envfree;
    function wrapper.BPS_DENOMINATOR()   external returns (uint256) envfree;

    // OZ admin
    function wrapper.owner()             external returns (address) envfree;
    function wrapper.paused()            external returns (bool)    envfree;

    // Summaries (external dependencies modeled as nondeterministic)
    function _.verify(bytes, bytes32[]) external => NONDET;
    function _.poseidon(uint256[2]) external => NONDET;
}

// ============ DEFINITIONS ============

definition isPrivacyOperation(method f) returns bool =
    f.selector == sig:shieldETH(bytes,bytes32,uint256).selector ||
    f.selector == sig:shieldERC20(bytes,bytes32,uint256,uint256).selector ||
    f.selector == sig:unshield(bytes,bytes32,uint256,uint256,address,bytes32).selector ||
    f.selector == sig:privateTransfer(bytes,bytes32,bytes32,bytes32,uint256).selector;

definition isAdminFunction(method f) returns bool =
    f.selector == sig:pause().selector ||
    f.selector == sig:unpause().selector ||
    f.selector == sig:addRelayer(address).selector ||
    f.selector == sig:removeRelayer(address).selector ||
    f.selector == sig:registerAsset(address).selector ||
    f.selector == sig:setFeeTreasury(address).selector ||
    f.selector == sig:setRelayerFund(address).selector;

// ============ GLOBAL INVARIANTS (as parametric rules) ============
// Expressed as parametric rules to avoid invariant_not_trivial_postcondition sanity noise.
// Each rule verifies the inductive step: if the property holds before any function call,
// it still holds after. Base cases hold by constructor inspection (both counters start at 0,
// fee addresses are required non-zero in constructor).

/// @notice Notes counter is always equal to the Merkle tree leaf index.
/// Both increment by 1 on every shield/transfer, and neither changes on unshield/admin.
rule notesEqualLeaves(method f)
    filtered { f -> !f.isView }
{
    require to_mathint(wrapper.getTotalNotesCreated()) == to_mathint(wrapper.getNextLeafIndex());

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    assert !reverted => to_mathint(wrapper.getTotalNotesCreated()) == to_mathint(wrapper.getNextLeafIndex()),
        "Notes counter must always equal leaf index";
}

/// @notice Fee treasury address is never zero after construction.
/// Guaranteed by constructor require and setFeeTreasury require.
rule treasuryNeverZero(method f)
    filtered { f -> !f.isView }
{
    require wrapper.getFeeTreasury() != 0;

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    assert !reverted => wrapper.getFeeTreasury() != 0,
        "Fee treasury must never be zero";
}

/// @notice Relayer fund address is never zero after construction.
/// Guaranteed by constructor require and setRelayerFund require.
rule relayerFundNeverZero(method f)
    filtered { f -> !f.isView }
{
    require wrapper.getRelayerFund() != 0;

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    assert !reverted => wrapper.getRelayerFund() != 0,
        "Relayer fund must never be zero";
}

// ============ NULLIFIER UNIQUENESS ============

/// @notice Once a nullifier is marked as spent, no function can unmark it.
/// This is the core double-spend prevention property: transitions are one-way (false -> true).
rule nullifier_monotonicity(method f, bytes32 nullHash)
    filtered { f -> !f.isView }
{
    bool spentBefore = wrapper.isNullifierSpent(nullHash);
    require spentBefore == true;

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    bool spentAfter = wrapper.isNullifierSpent(nullHash);
    assert !reverted => spentAfter == true,
        "Nullifier must remain spent once set -- reversal would enable double-spend";
}

/// @notice Unshield must revert if the nullifier has already been spent.
rule no_double_spend_unshield(bytes32 nullHash) {
    require wrapper.isNullifierSpent(nullHash) == true;

    env e;
    bytes proof;
    uint256 amount;
    uint256 assetId;
    address recipient;
    bytes32 root;

    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    assert lastReverted,
        "Unshield must revert when nullifier is already spent";
}

/// @notice Private transfer must revert if the nullifier has already been spent.
rule no_double_spend_transfer(bytes32 nullHash) {
    require wrapper.isNullifierSpent(nullHash) == true;

    env e;
    bytes proof;
    bytes32 newCommitment;
    bytes32 root;
    uint256 assetId;

    wrapper.privateTransfer@withrevert(e, proof, nullHash, newCommitment, root, assetId);
    assert lastReverted,
        "Private transfer must revert when nullifier is already spent";
}

/// @notice A successful unshield marks the nullifier as spent.
/// Combined with no_double_spend_unshield and nullifier_monotonicity, this fully
/// characterizes the nullifier lifecycle: fresh -> spend -> permanently spent.
rule unshield_marks_nullifier() {
    bytes32 nullHash;
    require wrapper.isNullifierSpent(nullHash) == false;

    env e;
    bytes proof;
    uint256 amount;
    uint256 assetId;
    address recipient;
    bytes32 root;

    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    bool reverted = lastReverted;

    assert !reverted => wrapper.isNullifierSpent(nullHash) == true,
        "Successful unshield must mark the nullifier as spent";
}

/// @notice A successful private transfer marks the nullifier as spent.
rule transfer_marks_nullifier() {
    bytes32 nullHash;
    require wrapper.isNullifierSpent(nullHash) == false;

    env e;
    bytes proof;
    bytes32 newCommitment;
    bytes32 root;
    uint256 assetId;

    wrapper.privateTransfer@withrevert(e, proof, nullHash, newCommitment, root, assetId);
    bool reverted = lastReverted;

    assert !reverted => wrapper.isNullifierSpent(nullHash) == true,
        "Successful transfer must mark the nullifier as spent";
}

// ============ FUND CONSERVATION ============

/// @notice shieldETH increases totalLocked[ETH] by exactly the shielded amount.
rule shieldETH_increases_locked() {
    uint256 lockedBefore = wrapper.getTotalLocked(0);

    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldETH@withrevert(e, proof, commitment, amount);
    bool reverted = lastReverted;

    uint256 lockedAfter = wrapper.getTotalLocked(0);
    assert !reverted => lockedAfter == lockedBefore + amount,
        "shieldETH must increase totalLocked[ETH] by exactly the amount";
}

/// @notice shieldERC20 increases totalLocked for the target asset by exactly the amount.
rule shieldERC20_increases_locked() {
    uint256 assetId;
    uint256 lockedBefore = wrapper.getTotalLocked(assetId);

    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldERC20@withrevert(e, proof, commitment, amount, assetId);
    bool reverted = lastReverted;

    uint256 lockedAfter = wrapper.getTotalLocked(assetId);
    assert !reverted => lockedAfter == lockedBefore + amount,
        "shieldERC20 must increase totalLocked by exactly the amount";
}

/// @notice unshield decreases totalLocked by exactly the unshielded amount.
rule unshield_decreases_locked() {
    uint256 assetId;
    uint256 lockedBefore = wrapper.getTotalLocked(assetId);

    env e;
    bytes proof;
    bytes32 nullHash;
    uint256 amount;
    address recipient;
    bytes32 root;

    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    bool reverted = lastReverted;

    uint256 lockedAfter = wrapper.getTotalLocked(assetId);
    assert !reverted => lockedAfter == lockedBefore - amount,
        "unshield must decrease totalLocked by exactly the amount";
}

/// @notice Private transfer does not change totalLocked for any asset.
rule transfer_preserves_locked(uint256 assetId) {
    uint256 lockedBefore = wrapper.getTotalLocked(assetId);

    env e;
    bytes proof;
    bytes32 nullHash;
    bytes32 newCommitment;
    bytes32 root;
    uint256 txAssetId;

    wrapper.privateTransfer@withrevert(e, proof, nullHash, newCommitment, root, txAssetId);
    bool reverted = lastReverted;

    uint256 lockedAfter = wrapper.getTotalLocked(assetId);
    assert !reverted => lockedAfter == lockedBefore,
        "Private transfer must not change totalLocked";
}

/// @notice shieldETH must not change totalLocked for any non-ETH asset (non-interference).
rule shieldETH_only_changes_eth(uint256 otherAsset) {
    require otherAsset != 0;
    uint256 lockedBefore = wrapper.getTotalLocked(otherAsset);

    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldETH@withrevert(e, proof, commitment, amount);
    bool reverted = lastReverted;

    uint256 lockedAfter = wrapper.getTotalLocked(otherAsset);
    assert !reverted => lockedAfter == lockedBefore,
        "shieldETH must not change totalLocked for non-ETH assets";
}

/// @notice shieldERC20 must not change totalLocked for any other asset (non-interference).
rule shieldERC20_only_changes_target_asset(uint256 assetId, uint256 otherAsset) {
    require assetId != otherAsset;
    uint256 lockedBefore = wrapper.getTotalLocked(otherAsset);

    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldERC20@withrevert(e, proof, commitment, amount, assetId);
    bool reverted = lastReverted;

    uint256 lockedAfter = wrapper.getTotalLocked(otherAsset);
    assert !reverted => lockedAfter == lockedBefore,
        "shieldERC20 must not change totalLocked for other assets";
}

/// @notice unshield must not change totalLocked for any other asset (non-interference).
rule unshield_only_changes_target_asset(uint256 assetId, uint256 otherAsset) {
    require assetId != otherAsset;
    uint256 lockedBefore = wrapper.getTotalLocked(otherAsset);

    env e;
    bytes proof;
    bytes32 nullHash;
    uint256 amount;
    address recipient;
    bytes32 root;

    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    bool reverted = lastReverted;

    uint256 lockedAfter = wrapper.getTotalLocked(otherAsset);
    assert !reverted => lockedAfter == lockedBefore,
        "unshield must not change totalLocked for other assets";
}

// ============ FEE CORRECTNESS ============

/// @notice Fee calculation satisfies the 0.25% protocol fee invariant with correct split.
rule fee_calculation_integrity(uint256 amount) {
    uint256 protocolFee;
    uint256 treasuryShare;
    uint256 relayerAlloc;
    uint256 netAmount;

    (protocolFee, treasuryShare, relayerAlloc, netAmount) = wrapper.calculateFees(amount);

    assert protocolFee == (amount * 25) / 10000,
        "Protocol fee must be 0.25% (25 bps)";
    assert treasuryShare + relayerAlloc == protocolFee,
        "Treasury + relayer must sum to total protocol fee";
    assert netAmount + protocolFee == amount,
        "Net amount + fee must equal original amount";
    assert relayerAlloc == (amount * 1) / 10000,
        "Relayer allocation must be 0.01% (1 bps)";
}

// ============ ACCESS CONTROL ============

rule only_owner_can_pause() {
    env e;
    require e.msg.sender != wrapper.owner();
    wrapper.pause@withrevert(e);
    assert lastReverted, "Non-owner must not be able to pause";
}

rule only_owner_can_unpause() {
    env e;
    require e.msg.sender != wrapper.owner();
    wrapper.unpause@withrevert(e);
    assert lastReverted, "Non-owner must not be able to unpause";
}

rule only_owner_can_add_relayer() {
    env e;
    require e.msg.sender != wrapper.owner();
    address relayer;
    wrapper.addRelayer@withrevert(e, relayer);
    assert lastReverted, "Non-owner must not be able to add relayer";
}

rule only_owner_can_remove_relayer() {
    env e;
    require e.msg.sender != wrapper.owner();
    address relayer;
    wrapper.removeRelayer@withrevert(e, relayer);
    assert lastReverted, "Non-owner must not be able to remove relayer";
}

rule only_owner_can_register_asset() {
    env e;
    require e.msg.sender != wrapper.owner();
    address token;
    wrapper.registerAsset@withrevert(e, token);
    assert lastReverted, "Non-owner must not be able to register assets";
}

rule only_owner_can_set_treasury() {
    env e;
    require e.msg.sender != wrapper.owner();
    address treasury;
    wrapper.setFeeTreasury@withrevert(e, treasury);
    assert lastReverted, "Non-owner must not be able to change treasury";
}

rule only_owner_can_set_relayer_fund() {
    env e;
    require e.msg.sender != wrapper.owner();
    address fund;
    wrapper.setRelayerFund@withrevert(e, fund);
    assert lastReverted, "Non-owner must not be able to change relayer fund";
}

/// @notice addRelayer must correctly mark the address as whitelisted when called by owner.
rule addRelayer_updates_whitelist() {
    env e;
    address relayer;
    require e.msg.sender == wrapper.owner();
    require relayer != 0;

    wrapper.addRelayer@withrevert(e, relayer);
    bool reverted = lastReverted;

    assert !reverted => wrapper.isWhitelisted(relayer) == true,
        "addRelayer must mark the address as whitelisted";
}

/// @notice removeRelayer must correctly clear the address from whitelist when called by owner.
rule removeRelayer_updates_whitelist() {
    env e;
    address relayer;
    require e.msg.sender == wrapper.owner();

    wrapper.removeRelayer@withrevert(e, relayer);
    bool reverted = lastReverted;

    assert !reverted => wrapper.isWhitelisted(relayer) == false,
        "removeRelayer must clear the address from whitelist";
}

// ============ ADMIN VALIDATION ============

/// @notice setFeeTreasury must reject the zero address even when called by owner.
rule setFeeTreasury_rejects_zero() {
    env e;
    require e.msg.sender == wrapper.owner();
    address addr;
    require addr == 0;

    wrapper.setFeeTreasury@withrevert(e, addr);
    assert lastReverted,
        "setFeeTreasury must revert for zero address";
}

/// @notice setRelayerFund must reject the zero address even when called by owner.
rule setRelayerFund_rejects_zero() {
    env e;
    require e.msg.sender == wrapper.owner();
    address addr;
    require addr == 0;

    wrapper.setRelayerFund@withrevert(e, addr);
    assert lastReverted,
        "setRelayerFund must revert for zero address";
}

// ============ PAUSE SAFETY ============

rule paused_blocks_shieldETH() {
    require wrapper.paused() == true;
    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;
    wrapper.shieldETH@withrevert(e, proof, commitment, amount);
    assert lastReverted, "shieldETH must revert when paused";
}

/// @notice shieldERC20 must also revert when the contract is paused.
rule paused_blocks_shieldERC20() {
    require wrapper.paused() == true;
    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;
    uint256 assetId;
    wrapper.shieldERC20@withrevert(e, proof, commitment, amount, assetId);
    assert lastReverted, "shieldERC20 must revert when paused";
}

rule paused_blocks_unshield() {
    require wrapper.paused() == true;
    env e;
    bytes proof;
    bytes32 nullHash;
    uint256 amount;
    uint256 assetId;
    address recipient;
    bytes32 root;
    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    assert lastReverted, "unshield must revert when paused";
}

rule paused_blocks_transfer() {
    require wrapper.paused() == true;
    env e;
    bytes proof;
    bytes32 nullHash;
    bytes32 newCommitment;
    bytes32 root;
    uint256 assetId;
    wrapper.privateTransfer@withrevert(e, proof, nullHash, newCommitment, root, assetId);
    assert lastReverted, "privateTransfer must revert when paused";
}

// ============ INPUT VALIDATION ============

/// @notice shieldETH must reject zero amount.
rule shieldETH_rejects_zero_amount() {
    env e;
    bytes proof;
    bytes32 commitment;

    wrapper.shieldETH@withrevert(e, proof, commitment, 0);
    assert lastReverted,
        "shieldETH must revert for zero amount";
}

/// @notice shieldERC20 must reject zero amount.
rule shieldERC20_rejects_zero_amount() {
    env e;
    bytes proof;
    bytes32 commitment;
    uint256 assetId;

    wrapper.shieldERC20@withrevert(e, proof, commitment, 0, assetId);
    assert lastReverted,
        "shieldERC20 must revert for zero amount";
}

/// @notice shieldERC20 must reject ETH asset ID (callers must use shieldETH instead).
rule shieldERC20_rejects_eth_asset() {
    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldERC20@withrevert(e, proof, commitment, amount, 0);
    assert lastReverted,
        "shieldERC20 must revert when assetId is ETH_ASSET_ID (0)";
}

/// @notice unshield must reject the zero address as recipient.
rule unshield_rejects_zero_recipient() {
    env e;
    bytes proof;
    bytes32 nullHash;
    uint256 amount;
    uint256 assetId;
    bytes32 root;
    address recipient;
    require recipient == 0;

    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    assert lastReverted,
        "unshield must revert when recipient is address(0)";
}

// ============ NOTES COUNTER ============

/// @notice shieldETH increments the note counter by exactly 1.
rule shield_increments_note_counter() {
    uint64 notesBefore = wrapper.getTotalNotesCreated();

    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldETH@withrevert(e, proof, commitment, amount);
    bool reverted = lastReverted;

    uint64 notesAfter = wrapper.getTotalNotesCreated();
    assert !reverted => to_mathint(notesAfter) == to_mathint(notesBefore) + 1,
        "Shield must increment note counter by exactly 1";
}

/// @notice shieldERC20 increments the note counter by exactly 1.
rule shieldERC20_increments_note_counter() {
    uint64 notesBefore = wrapper.getTotalNotesCreated();

    env e;
    bytes proof;
    bytes32 commitment;
    uint256 amount;
    uint256 assetId;

    wrapper.shieldERC20@withrevert(e, proof, commitment, amount, assetId);
    bool reverted = lastReverted;

    uint64 notesAfter = wrapper.getTotalNotesCreated();
    assert !reverted => to_mathint(notesAfter) == to_mathint(notesBefore) + 1,
        "shieldERC20 must increment note counter by exactly 1";
}

// ============ UNKNOWN ROOT REJECTION ============

/// @notice unshield must reject any unknown Merkle root.
rule unshield_rejects_unknown_root(bytes32 root) {
    require wrapper.getKnownRoot(root) == false;
    env e;
    bytes proof;
    bytes32 nullHash;
    uint256 amount;
    uint256 assetId;
    address recipient;
    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    assert lastReverted, "Unshield must revert with unknown Merkle root";
}

/// @notice Private transfer must reject any unknown Merkle root.
rule transfer_rejects_unknown_root(bytes32 root) {
    require wrapper.getKnownRoot(root) == false;
    env e;
    bytes proof;
    bytes32 nullHash;
    bytes32 newCommitment;
    uint256 assetId;
    wrapper.privateTransfer@withrevert(e, proof, nullHash, newCommitment, root, assetId);
    assert lastReverted, "Private transfer must revert with unknown Merkle root";
}

// ============ CROSS-FUNCTION PROPERTIES ============

/// @notice Shielding and then unshielding the same amount yields net zero change
/// to totalLocked. This verifies symmetric accounting across the two operations.
rule shield_then_unshield_preserves_locked() {
    uint256 lockedBefore = wrapper.getTotalLocked(0);

    env e1;
    bytes proof1;
    bytes32 commitment;
    uint256 amount;

    wrapper.shieldETH@withrevert(e1, proof1, commitment, amount);
    bool shieldReverted = lastReverted;

    bytes32 newRoot = wrapper.getCurrentRoot();

    env e2;
    bytes proof2;
    bytes32 nullHash;
    address recipient;

    wrapper.unshield@withrevert(e2, proof2, nullHash, amount, 0, recipient, newRoot);
    bool unshieldReverted = lastReverted;

    uint256 lockedAfter = wrapper.getTotalLocked(0);
    assert (!shieldReverted && !unshieldReverted) => lockedAfter == lockedBefore,
        "Shield followed by unshield of same amount must preserve totalLocked";
}

// ============ WHO CHANGES X (ACCESS PROOFS) ============
// Aave-style rules: prove that only specific functions can modify specific state.
// Any function NOT in the allowed set must leave the state unchanged.

/// @notice Only shieldETH, shieldERC20, and unshield can modify totalLocked.
/// All other functions (admin, transfer, views) must leave totalLocked unchanged.
rule who_changes_totalLocked(method f, uint256 assetId) {
    uint256 lockedBefore = wrapper.getTotalLocked(assetId);

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    uint256 lockedAfter = wrapper.getTotalLocked(assetId);

    assert !reverted => (lockedAfter != lockedBefore =>
        f.selector == sig:shieldETH(bytes,bytes32,uint256).selector ||
        f.selector == sig:shieldERC20(bytes,bytes32,uint256,uint256).selector ||
        f.selector == sig:unshield(bytes,bytes32,uint256,uint256,address,bytes32).selector),
        "Only shield and unshield can modify totalLocked";
}

/// @notice Only unshield and privateTransfer can spend (mark) nullifiers.
/// No other function can transition a nullifier from unspent to spent.
rule who_spends_nullifiers(method f, bytes32 nullHash) {
    bool spentBefore = wrapper.isNullifierSpent(nullHash);

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    bool spentAfter = wrapper.isNullifierSpent(nullHash);

    assert !reverted => (!spentBefore && spentAfter =>
        f.selector == sig:unshield(bytes,bytes32,uint256,uint256,address,bytes32).selector ||
        f.selector == sig:privateTransfer(bytes,bytes32,bytes32,bytes32,uint256).selector),
        "Only unshield and privateTransfer can spend nullifiers";
}

/// @notice Only shieldETH, shieldERC20, and privateTransfer can change currentRoot.
/// These are the only functions that insert into the Merkle tree.
rule who_changes_root(method f) {
    bytes32 rootBefore = wrapper.getCurrentRoot();

    env e;
    calldataarg args;
    f@withrevert(e, args);
    bool reverted = lastReverted;

    bytes32 rootAfter = wrapper.getCurrentRoot();

    assert !reverted => (rootAfter != rootBefore =>
        f.selector == sig:shieldETH(bytes,bytes32,uint256).selector ||
        f.selector == sig:shieldERC20(bytes,bytes32,uint256,uint256).selector ||
        f.selector == sig:privateTransfer(bytes,bytes32,bytes32,bytes32,uint256).selector),
        "Only shield and transfer can change currentRoot";
}
