// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title RateLimiterComponent
 * @notice Per-asset, two-tier rate limiting: global per-block + per-address per-hour.
 * @dev Each registered asset has its own independent quota so that a low-value
 *      ERC20 cannot consume the shared per-block capacity for ETH or other assets
 *      (SlowMist N1). Limits are configurable per asset; unconfigured assets fall
 *      back to the DEFAULT_* constants.
 *      Hour windows use `block.timestamp / 3600` as key (fixed 1-hour windows).
 */
abstract contract RateLimiterComponent {
    // ============ DEFAULTS (fallback when no per-asset override is set) ============

    uint256 public constant DEFAULT_MAX_SHIELD_PER_BLOCK = 1000 ether;
    uint256 public constant DEFAULT_MAX_BURN_PER_BLOCK = 100 ether;
    uint256 public constant DEFAULT_MAX_SHIELD_PER_ADDR_HOUR = 50 ether;
    uint256 public constant DEFAULT_MAX_BURN_PER_ADDR_HOUR = 50 ether;

    // ============ PER-ASSET CONFIGURABLE LIMITS (0 = use default) ============

    mapping(uint256 assetId => uint256) public assetMaxShieldPerBlock;
    mapping(uint256 assetId => uint256) public assetMaxBurnPerBlock;
    mapping(uint256 assetId => uint256) public assetMaxShieldPerAddrHour;
    mapping(uint256 assetId => uint256) public assetMaxBurnPerAddrHour;

    // ============ STORAGE (counters keyed by assetId) ============

    /// @notice Total shielded per (asset, block)
    mapping(uint256 assetId => mapping(uint256 blockNumber => uint256)) public blockShieldTotals;

    /// @notice Total burned per (asset, block)
    mapping(uint256 assetId => mapping(uint256 blockNumber => uint256)) public blockBurnTotals;

    /// @notice Per-address shield totals per hour window
    /// key: keccak256(address, hourWindow, assetId, isShield=true)
    mapping(bytes32 => uint256) public addrShieldTotals;

    /// @notice Per-address burn totals per hour window
    /// key: keccak256(address, hourWindow, assetId, isShield=false)
    mapping(bytes32 => uint256) public addrBurnTotals;

    // ============ EVENTS ============

    event RateLimitWarning(
        string operationType,
        uint256 indexed assetId,
        uint256 blockNumber,
        uint256 currentTotal,
        uint256 limit
    );

    event AssetShieldLimitsSet(uint256 indexed assetId, uint256 perBlock, uint256 perAddrHour);
    event AssetBurnLimitsSet(uint256 indexed assetId, uint256 perBlock, uint256 perAddrHour);

    // ============ ERRORS ============

    error ShieldRateLimitExceeded(uint256 assetId, uint256 current, uint256 limit);
    error BurnRateLimitExceeded(uint256 assetId, uint256 current, uint256 limit);
    error ShieldAddrLimitExceeded(address addr, uint256 assetId, uint256 current, uint256 limit);
    error BurnAddrLimitExceeded(address addr, uint256 assetId, uint256 current, uint256 limit);

    // ============ INTERNAL FUNCTIONS ============

    function _shieldLimitsFor(uint256 assetId) internal view returns (uint256 perBlock, uint256 perAddrHour) {
        perBlock = assetMaxShieldPerBlock[assetId];
        if (perBlock == 0) perBlock = DEFAULT_MAX_SHIELD_PER_BLOCK;
        perAddrHour = assetMaxShieldPerAddrHour[assetId];
        if (perAddrHour == 0) perAddrHour = DEFAULT_MAX_SHIELD_PER_ADDR_HOUR;
    }

    function _burnLimitsFor(uint256 assetId) internal view returns (uint256 perBlock, uint256 perAddrHour) {
        perBlock = assetMaxBurnPerBlock[assetId];
        if (perBlock == 0) perBlock = DEFAULT_MAX_BURN_PER_BLOCK;
        perAddrHour = assetMaxBurnPerAddrHour[assetId];
        if (perAddrHour == 0) perAddrHour = DEFAULT_MAX_BURN_PER_ADDR_HOUR;
    }

    /**
     * @notice Get the current hour-window key for (address, asset, operation).
     */
    function _addrHourKey(address addr, uint256 assetId, bool isShield) internal view returns (bytes32) {
        uint256 hourWindow = block.timestamp / 3600;
        return keccak256(abi.encodePacked(addr, hourWindow, assetId, isShield));
    }

    /**
     * @notice Check and update shield rate limits scoped to a single asset.
     */
    function _checkShieldLimit(uint256 amount, address sender, uint256 assetId) internal {
        (uint256 perBlock, uint256 perAddrHour) = _shieldLimitsFor(assetId);

        uint256 blockTotal = blockShieldTotals[assetId][block.number] + amount;
        if (blockTotal > perBlock) {
            revert ShieldRateLimitExceeded(assetId, blockTotal, perBlock);
        }
        blockShieldTotals[assetId][block.number] = blockTotal;

        bytes32 key = _addrHourKey(sender, assetId, true);
        uint256 addrTotal = addrShieldTotals[key] + amount;
        if (addrTotal > perAddrHour) {
            revert ShieldAddrLimitExceeded(sender, assetId, addrTotal, perAddrHour);
        }
        addrShieldTotals[key] = addrTotal;
    }

    /**
     * @notice Check and update burn rate limits scoped to a single asset.
     */
    function _checkBurnLimit(uint256 amount, address sender, uint256 assetId) internal {
        (uint256 perBlock, uint256 perAddrHour) = _burnLimitsFor(assetId);

        uint256 blockTotal = blockBurnTotals[assetId][block.number] + amount;
        if (blockTotal > perBlock) {
            revert BurnRateLimitExceeded(assetId, blockTotal, perBlock);
        }
        blockBurnTotals[assetId][block.number] = blockTotal;

        bytes32 key = _addrHourKey(sender, assetId, false);
        uint256 addrTotal = addrBurnTotals[key] + amount;
        if (addrTotal > perAddrHour) {
            revert BurnAddrLimitExceeded(sender, assetId, addrTotal, perAddrHour);
        }
        addrBurnTotals[key] = addrTotal;
    }

    /**
     * @notice Set per-asset shield limits. Passing 0 restores the default.
     * @dev Inheriting contract must gate this with proper access control.
     */
    function _setAssetShieldLimits(uint256 assetId, uint256 perBlock, uint256 perAddrHour) internal {
        assetMaxShieldPerBlock[assetId] = perBlock;
        assetMaxShieldPerAddrHour[assetId] = perAddrHour;
        emit AssetShieldLimitsSet(assetId, perBlock, perAddrHour);
    }

    /**
     * @notice Set per-asset burn limits. Passing 0 restores the default.
     * @dev Inheriting contract must gate this with proper access control.
     */
    function _setAssetBurnLimits(uint256 assetId, uint256 perBlock, uint256 perAddrHour) internal {
        assetMaxBurnPerBlock[assetId] = perBlock;
        assetMaxBurnPerAddrHour[assetId] = perAddrHour;
        emit AssetBurnLimitsSet(assetId, perBlock, perAddrHour);
    }
}
