// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title RateLimiterComponent
 * @notice Two-tier rate limiting: global per-block + per-address per-hour
 * @dev Global limits prevent single-block drain attacks.
 *      Per-address limits prevent individual whale abuse.
 *      Hour windows use `block.timestamp / 3600` as key (fixed 1-hour windows).
 */
abstract contract RateLimiterComponent {
    // ============ GLOBAL LIMITS (per block) ============

    uint256 public constant MAX_SHIELD_PER_BLOCK = 1000 ether;
    uint256 public constant MAX_BURN_PER_BLOCK = 100 ether;

    // ============ PER-ADDRESS LIMITS (per hour) ============

    uint256 public constant MAX_SHIELD_PER_ADDR_HOUR = 50 ether;
    uint256 public constant MAX_BURN_PER_ADDR_HOUR = 50 ether;

    // ============ STORAGE ============

    /// @notice Total shielded per block (global)
    mapping(uint256 => uint256) public blockShieldTotals;

    /// @notice Total burned per block (global)
    mapping(uint256 => uint256) public blockBurnTotals;

    /// @notice Per-address shield totals per hour window
    /// key: keccak256(address, hourWindow)
    mapping(bytes32 => uint256) public addrShieldTotals;

    /// @notice Per-address burn totals per hour window
    mapping(bytes32 => uint256) public addrBurnTotals;

    // ============ EVENTS ============

    event RateLimitWarning(
        string operationType,
        uint256 blockNumber,
        uint256 currentTotal,
        uint256 limit
    );

    // ============ ERRORS ============

    error ShieldRateLimitExceeded(uint256 current, uint256 limit);
    error BurnRateLimitExceeded(uint256 current, uint256 limit);
    error ShieldAddrLimitExceeded(address addr, uint256 current, uint256 limit);
    error BurnAddrLimitExceeded(address addr, uint256 current, uint256 limit);

    // ============ INTERNAL FUNCTIONS ============

    /**
     * @notice Get current hour window key for an address
     */
    function _addrHourKey(address addr, bool isShield) internal view returns (bytes32) {
        uint256 hourWindow = block.timestamp / 3600;
        return keccak256(abi.encodePacked(addr, hourWindow, isShield));
    }

    /**
     * @notice Check and update shield rate limits (global + per-address)
     * @param amount Amount being shielded
     * @param sender Address performing the shield
     */
    function _checkShieldLimit(uint256 amount, address sender) internal {
        // Global per-block limit
        uint256 blockTotal = blockShieldTotals[block.number] + amount;
        if (blockTotal > MAX_SHIELD_PER_BLOCK) {
            revert ShieldRateLimitExceeded(blockTotal, MAX_SHIELD_PER_BLOCK);
        }
        blockShieldTotals[block.number] = blockTotal;

        // Per-address per-hour limit
        bytes32 key = _addrHourKey(sender, true);
        uint256 addrTotal = addrShieldTotals[key] + amount;
        if (addrTotal > MAX_SHIELD_PER_ADDR_HOUR) {
            revert ShieldAddrLimitExceeded(sender, addrTotal, MAX_SHIELD_PER_ADDR_HOUR);
        }
        addrShieldTotals[key] = addrTotal;
    }

    /**
     * @notice Check and update burn rate limits (global + per-address)
     * @param amount Amount being burned/unshielded
     * @param sender Address performing the unshield
     */
    function _checkBurnLimit(uint256 amount, address sender) internal {
        // Global per-block limit
        uint256 blockTotal = blockBurnTotals[block.number] + amount;
        if (blockTotal > MAX_BURN_PER_BLOCK) {
            revert BurnRateLimitExceeded(blockTotal, MAX_BURN_PER_BLOCK);
        }
        blockBurnTotals[block.number] = blockTotal;

        // Per-address per-hour limit
        bytes32 key = _addrHourKey(sender, false);
        uint256 addrTotal = addrBurnTotals[key] + amount;
        if (addrTotal > MAX_BURN_PER_ADDR_HOUR) {
            revert BurnAddrLimitExceeded(sender, addrTotal, MAX_BURN_PER_ADDR_HOUR);
        }
        addrBurnTotals[key] = addrTotal;
    }
}
