// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../../contracts/solidity/core/zkWrapper.sol";

/// @title zkWrapperHarness
/// @notice Thin wrapper that exposes internal state for Certora verification.
///         No logic changes -- only view accessors added.
contract zkWrapperHarness is zkWrapper {

    constructor(
        address _shieldVerifier,
        address _transferVerifier,
        address _unshieldVerifier,
        address _poseidon,
        address _feeTreasury,
        address _relayerFund
    )
        zkWrapper(
            _shieldVerifier,
            _transferVerifier,
            _unshieldVerifier,
            _poseidon,
            _feeTreasury,
            _relayerFund
        )
    {}

    // -- Merkle tree state --

    function getNextLeafIndex() external view returns (uint32) {
        return nextLeafIndex;
    }

    function getCurrentRoot() external view returns (bytes32) {
        return currentRoot;
    }

    function getKnownRoot(bytes32 root) external view returns (bool) {
        return knownRoots[root];
    }

    // -- Nullifier state --

    function isNullifierSpent(bytes32 hash) external view returns (bool) {
        return nullifiers[hash];
    }

    // -- Accounting state --

    function getTotalLocked(uint256 assetId) external view returns (uint256) {
        return totalLocked[assetId];
    }

    function getTotalNotesCreated() external view returns (uint64) {
        return totalNotesCreated;
    }

    // -- Fee calculation (expose for spec) --

    function calculateFees(uint256 amount) external pure returns (
        uint256 protocolFee,
        uint256 treasuryShare,
        uint256 relayerAlloc,
        uint256 netAmount
    ) {
        return _calculateFees(amount);
    }

    // -- Rate limiter state --

    function getBlockShieldTotal(uint256 assetId, uint256 blockNum) external view returns (uint256) {
        return blockShieldTotals[assetId][blockNum];
    }

    function getBlockBurnTotal(uint256 assetId, uint256 blockNum) external view returns (uint256) {
        return blockBurnTotals[assetId][blockNum];
    }

    // -- Fee recipients --

    function getFeeTreasury() external view returns (address) {
        return feeTreasury;
    }

    function getRelayerFund() external view returns (address) {
        return relayerFund;
    }

    // -- Relayer whitelist --

    function isWhitelisted(address relayer) external view returns (bool) {
        return whitelistedRelayers[relayer];
    }
}
