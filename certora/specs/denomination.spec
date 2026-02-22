// denomination.spec -- Denomination validation for Ceaser protocol (Tier 2)
//
// Verified properties:
//   1. Only exactly 6 denominations are accepted
//   2. Zero amount is always rejected
//   3. Any non-denomination amount causes shield/unshield to revert
//   4. Biconditional completeness: isValid(x) iff x in {6 values}

using zkWrapperHarness as wrapper;

methods {
    function wrapper.isValidDenomination(uint256)  external returns (bool) envfree;

    // Summarize verifiers and Poseidon
    function _.verify(bytes, bytes32[]) external => NONDET;
    function _.poseidon(uint256[2]) external => NONDET;
}

// ============ VALID DENOMINATIONS ============

// The six valid denominations must all return true.
rule valid_denominations_accepted() {
    assert wrapper.isValidDenomination(1000000000000000) == true,     // 0.001 ether
        "0.001 ETH must be valid";
    assert wrapper.isValidDenomination(10000000000000000) == true,    // 0.01 ether
        "0.01 ETH must be valid";
    assert wrapper.isValidDenomination(100000000000000000) == true,   // 0.1 ether
        "0.1 ETH must be valid";
    assert wrapper.isValidDenomination(1000000000000000000) == true,  // 1 ether
        "1 ETH must be valid";
    assert wrapper.isValidDenomination(10000000000000000000) == true, // 10 ether
        "10 ETH must be valid";
    assert wrapper.isValidDenomination(100000000000000000000) == true, // 100 ether
        "100 ETH must be valid";
}

// ============ INVALID DENOMINATIONS ============

// Zero is not a valid denomination.
rule zero_is_invalid() {
    assert wrapper.isValidDenomination(0) == false,
        "Zero must not be a valid denomination";
}

// Amounts between denominations are invalid.
rule between_denominations_invalid() {
    // 0.005 ether (between 0.001 and 0.01)
    assert wrapper.isValidDenomination(5000000000000000) == false,
        "0.005 ETH must not be valid";
    // 0.5 ether (between 0.1 and 1)
    assert wrapper.isValidDenomination(500000000000000000) == false,
        "0.5 ETH must not be valid";
    // 50 ether (between 10 and 100)
    assert wrapper.isValidDenomination(50000000000000000000) == false,
        "50 ETH must not be valid";
    // 1000 ether (above 100)
    assert wrapper.isValidDenomination(1000000000000000000000) == false,
        "1000 ETH must not be valid";
}

// ============ SHIELD REJECTS BAD DENOMINATION ============

// shieldETH must revert when called with an invalid denomination.
rule shield_rejects_invalid_denomination(uint256 amount) {
    require wrapper.isValidDenomination(amount) == false;
    require amount != 0;  // ZeroAmount is a separate revert

    env e;
    bytes proof;
    bytes32 commitment;

    wrapper.shieldETH@withrevert(e, proof, commitment, amount);
    assert lastReverted,
        "shieldETH must revert for invalid denominations";
}

/// @notice unshield must also revert when called with an invalid denomination.
rule unshield_rejects_invalid_denomination(uint256 amount) {
    require wrapper.isValidDenomination(amount) == false;
    require amount != 0;  // ZeroAmount is a separate check

    env e;
    bytes proof;
    bytes32 nullHash;
    uint256 assetId;
    address recipient;
    bytes32 root;

    wrapper.unshield@withrevert(e, proof, nullHash, amount, assetId, recipient, root);
    assert lastReverted,
        "unshield must revert for invalid denominations";
}

// ============ COMPLETENESS ============

// For any amount, isValidDenomination returns true iff it equals one of the 6 values.
rule denomination_completeness(uint256 amount) {
    bool valid = wrapper.isValidDenomination(amount);
    bool isOne = (
        amount == 1000000000000000 ||      // 0.001 ether
        amount == 10000000000000000 ||     // 0.01 ether
        amount == 100000000000000000 ||    // 0.1 ether
        amount == 1000000000000000000 ||   // 1 ether
        amount == 10000000000000000000 ||  // 10 ether
        amount == 100000000000000000000    // 100 ether
    );
    assert valid == isOne,
        "isValidDenomination must return true iff amount is one of the 6 fixed denominations";
}
