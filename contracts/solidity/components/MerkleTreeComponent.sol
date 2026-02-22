// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IPoseidonT3} from "../interfaces/IPoseidon.sol";

/**
 * @title MerkleTreeComponent
 * @notice Incremental Merkle tree for storing note commitments
 * @dev Uses Poseidon hash for ZK-friendliness (~300 constraints vs ~25k for SHA256)
 *
 * Tree structure:
 * - 24 levels = 2^24 = 16,777,216 max notes
 * - Permanent root history via mapping (O(1) lookup, never expires)
 */
abstract contract MerkleTreeComponent {
    // ============ CONSTANTS ============

    uint32 public constant MERKLE_LEVELS = 24;

    // SNARK scalar field (BN254)
    uint256 internal constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    // ============ STORAGE ============

    /// @notice Poseidon hash contract (T3 = 2 inputs for Merkle tree)
    IPoseidonT3 public immutable poseidon;

    /// @notice Filled subtrees at each level
    mapping(uint256 => bytes32) public filledSubtrees;

    /// @notice Permanent root history — every root ever computed is valid forever
    /// @dev O(1) lookup via mapping instead of O(n) circular buffer scan
    mapping(bytes32 => bool) public knownRoots;

    /// @notice The most recent Merkle root
    bytes32 public currentRoot;

    /// @notice Next leaf index to insert
    uint32 public nextLeafIndex;

    /// @notice Zero values for empty nodes at each level
    bytes32[24] public zeros; // MERKLE_LEVELS

    // ============ CONSTRUCTOR ============
    
    constructor(address _poseidon) {
        poseidon = IPoseidonT3(_poseidon);

        // Initialize zero values for empty tree
        // zeros[0] = hash of "zkETH" (domain separator)
        bytes32 currentZero = bytes32(uint256(keccak256("zkETH")) % SNARK_SCALAR_FIELD);

        for (uint32 i = 0; i < MERKLE_LEVELS; i++) {
            zeros[i] = currentZero;
            filledSubtrees[i] = currentZero;
            currentZero = _hashLeftRight(currentZero, currentZero);
        }

        // Set initial root and mark it as known
        currentRoot = currentZero;
        knownRoots[currentZero] = true;
    }

    // ============ INTERNAL FUNCTIONS ============
    
    /**
     * @notice Insert a leaf into the Merkle tree
     * @param leaf The commitment to insert
     * @return index The leaf index
     */
    function _insert(bytes32 leaf) internal returns (uint32 index) {
        uint32 currentIndex = nextLeafIndex;
        require(currentIndex < uint32(2)**MERKLE_LEVELS, "Merkle tree full");

        bytes32 currentHash = leaf;

        for (uint32 i = 0; i < MERKLE_LEVELS; i++) {
            if (currentIndex % 2 == 0) {
                // Left child - store and hash with zero
                filledSubtrees[i] = currentHash;
                currentHash = _hashLeftRight(currentHash, zeros[i]);
            } else {
                // Right child - hash with stored left sibling
                currentHash = _hashLeftRight(filledSubtrees[i], currentHash);
            }
            currentIndex /= 2;
        }

        // Record root permanently — O(1) lookup, never expires
        currentRoot = currentHash;
        knownRoots[currentHash] = true;

        nextLeafIndex++;
        return nextLeafIndex - 1;
    }
    
    /**
     * @notice Hash two nodes using Poseidon
     * @param left Left child
     * @param right Right child
     * @return Parent hash
     */
    function _hashLeftRight(bytes32 left, bytes32 right) internal view returns (bytes32) {
        uint256[2] memory inputs;
        inputs[0] = uint256(left);
        inputs[1] = uint256(right);
        return bytes32(poseidon.poseidon(inputs));
    }

    // ============ VIEW FUNCTIONS ============
    
    /**
     * @notice Check if a root was ever a valid tree root
     * @dev O(1) lookup via mapping — roots never expire
     * @param root Root to check
     * @return True if root is known
     */
    function isKnownRoot(bytes32 root) public view virtual returns (bool) {
        if (root == bytes32(0)) return false;
        return knownRoots[root];
    }

    /**
     * @notice Get the current (latest) root
     * @return Current Merkle root
     */
    function getLastRoot() external view virtual returns (bytes32) {
        return currentRoot;
    }
}

