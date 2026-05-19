# SlowMist Audit Response

Response to *Ceaser Protocol Security Audit Process Doc* (audit period 2026-04-29
to 2026-04-30, auditor: Enze, audit commit `3b438b24f794e5e1d24f06918dbb341aaa84c86c`).

This PR addresses all four findings — **N4 (Critical)**, **N1 (Medium)**,
**N2 (Suggestion)** and the short-term remediation of **N3 (Medium)** via
`Ownable2Step` + a multisig hand-over plan at deploy time.

## N4 — Unconstrained `leaf_index` in nullifier derivation (Critical)

> **Status: fixed and empirically validated.**

### Root cause

`burn/src/main.nr` and `transfer/src/main.nr` accepted `leaf_index` as a private
witness and used it only to derive `nullifier_hash = Poseidon(nullifier, leaf_index)`.
It was never bound to the `path_indices` array used for the Merkle membership
proof. A malicious prover could keep the real Merkle path constant and vary
`leaf_index` to produce arbitrarily many distinct `nullifier_hash` values for the
same inserted commitment. Because the contract tracks spent notes by
`nullifierHash` only, every distinct hash looked unspent — enabling repeated
unshields of the same note.

### Fix (in the `noir-circuits/` source tree of the monorepo)

The fix lives outside this contracts-only repo, but the corresponding bytecode
is shipped here as the regenerated `BurnVerifier`, `TransferVerifier` and
`ShieldVerifier`. The Noir source change is reproduced below for the auditor's
convenience.

**`noir-circuits/lib/src/lib.nr`** — bit-constrain `path_indices` and expose a
deterministic index derivation helper:

```rust
pub fn compute_poseidon_merkle_root<let DEPTH: u32>(
    leaf: Field,
    path_indices: [Field; DEPTH],
    siblings: [Field; DEPTH],
) -> Field {
    let mut current = leaf;
    for i in 0..DEPTH {
        let is_right = path_indices[i];
        assert(is_right * (is_right - 1) == 0, "path_indices must be 0 or 1");
        let left  = current     + is_right * (siblings[i] - current);
        let right = siblings[i] + is_right * (current - siblings[i]);
        current = hash_2([left, right]);
    }
    current
}

pub fn derive_leaf_index<let DEPTH: u32>(path_indices: [Field; DEPTH]) -> Field {
    let mut derived: Field = 0;
    let mut pow2: Field = 1;
    for i in 0..DEPTH {
        derived = derived + path_indices[i] * pow2;
        pow2 = pow2 * 2;
    }
    derived
}
```

**`noir-circuits/burn/src/main.nr`** and **`noir-circuits/transfer/src/main.nr`**
add a single assertion before the nullifier hash is computed:

```rust
let computed_root = compute_poseidon_merkle_root(commitment, path_indices, path_elements);
assert(computed_root == root, "Invalid Merkle proof");

// N4 fix: bind leaf_index to path_indices so the nullifier_hash is unique
// per Merkle position. Without this, an attacker could vary leaf_index
// independently and produce multiple valid nullifier_hash values for the
// same note.
assert(leaf_index == derive_leaf_index(path_indices), "leaf_index does not match path_indices");

let computed_nullifier_hash = compute_nullifier_hash(nullifier, leaf_index);
assert(computed_nullifier_hash == nullifier_hash, "Invalid nullifier hash");
```

### Verifier regeneration

After the source change, the verifier contracts in this repo are regenerated
from the patched circuit bytecode using `bb.js 3.0.0-nightly.20260106` (paired
with `nargo 1.0.0-beta.18`) and the EVM-targeted (no-zk / keccak) flavor.

### Empirical validation

A dedicated PoC (`test/exploit-leaf-index.test.js` in the monorepo) shields
0.1 ETH, performs the legitimate unshield, refills the pool with a second
shield, and then attempts a second unshield of the original note using a
**forged `leaf_index = 999`** while reusing the real Merkle path:

```
Before fix
==========
  Real leaf_index:   0
  Forged leaf_index: 999
  EXPLOIT CONFIRMED. Recipient2 received 0.09975 ETH
  VERDICT: EXPLOITABLE: same note unshielded twice with different leaf_index

After fix
=========
  Real leaf_index:   0
  Forged leaf_index: 999
  Circuit rejected forged leaf_index: Circuit execution failed:
      leaf_index does not match path_indices
  VERDICT: NOT EXPLOITABLE: circuit rejects forged leaf_index
```

The full Hardhat suite (24 tests) plus the 5-step PoC continue to pass against
the patched circuits.

## N1 — Multi-asset rate limits use shared ETH-denominated accounting (Medium)

> **Status: fixed.**

### Root cause

`shieldETH`, `shieldERC20` and `unshield` all funnelled their `amount` through
a single set of global counters in `RateLimiterComponent`. ERC20 amounts are
denominated in the token's native units and were never normalised by economic
value, so a registered low-value ERC20 could consume most of the per-block
shield/burn capacity and temporarily block ETH or higher-value ERC20 users in
the same block (cross-asset denial of service).

### Fix in `RateLimiterComponent.sol`

- `blockShieldTotals` and `blockBurnTotals` are now nested mappings keyed by
  `(assetId, blockNumber)` so each asset has its own per-block bucket.
- `_addrHourKey` hashes `assetId` into the per-address per-hour key so wallet
  quotas are also asset-scoped.
- The old `MAX_*` constants are renamed to `DEFAULT_MAX_*` and serve only as
  fallbacks when no per-asset override is configured.
- New per-asset configurable limits: `assetMaxShieldPerBlock`,
  `assetMaxBurnPerBlock`, `assetMaxShieldPerAddrHour`, `assetMaxBurnPerAddrHour`.
- `_checkShieldLimit` and `_checkBurnLimit` now take an explicit `assetId` and
  use the per-asset (or default) limits.
- New events: `AssetShieldLimitsSet`, `AssetBurnLimitsSet`.
- New errors carry `assetId` for clearer revert messages.

### Wiring in `zkWrapper.sol`

- `shieldETH` passes `ETH_ASSET_ID`; `shieldERC20` and `unshield` pass the
  call's `assetId` to the rate-limit checks.
- New admin entry points `setAssetShieldLimits(assetId, perBlock, perAddrHour)`
  and `setAssetBurnLimits(...)` gated by `onlyOwner`. They are restricted to
  already-registered assets and treat `0` as "restore default".

## N2 — Missing event log on fee recipient updates (Suggestion)

> **Status: fixed.**

Two new events are added to `IzkWrapper`:

```solidity
event FeeTreasuryUpdated(address indexed oldTreasury, address indexed newTreasury);
event RelayerFundUpdated(address indexed oldFund, address indexed newFund);
```

`zkWrapper.setFeeTreasury` and `zkWrapper.setRelayerFund` now capture the
previous address and emit the corresponding event after the storage update, so
off-chain indexers and monitoring can react to changes in fee recipients.

## N3 — Risks of excessive privilege (Medium)

> **Status: short-term remediation applied; long-term plan documented.**

### Short-term remediation (this PR)

`zkWrapper` now inherits OpenZeppelin **`Ownable2Step`** instead of `Ownable`.
Ownership transfer is now a two-step process:

1. The current owner calls `transferOwnership(newOwner)` — this only marks
   `newOwner` as *pending*. The current owner keeps all privileges.
2. `newOwner` must explicitly call `acceptOwnership()` from its own address
   for the transfer to take effect.

This prevents a wide class of accidents at deploy time — typos in the Safe
address, copy-paste mistakes, or transfers to a contract that cannot in fact
sign messages would all leave ownership safely with the deployer until the
pending address proves it can act.

### Multisig governance plan

After deployment to Base mainnet, ownership is transferred to a **Gnosis Safe
multisig** (initial configuration: 3-of-5 signatories, hardware wallets where
available). The Safe then holds the only set of keys able to call:

- `pause()` / `unpause()`
- `registerAsset(token)`
- `addRelayer(addr)` / `removeRelayer(addr)`
- `setFeeTreasury(addr)` / `setRelayerFund(addr)`
- `setAssetShieldLimits(...)` / `setAssetBurnLimits(...)`
- `transferOwnership(...)` (future hand-overs)

Concrete deploy sequence:

```text
1. Deploy zkWrapper with EOA as initial owner.
2. EOA calls registerAsset for any initial ERC20 assets.
3. EOA calls transferOwnership(SAFE_ADDRESS).
4. SAFE_ADDRESS (the multisig) collects threshold signatures and calls
   acceptOwnership(). Privileges transfer atomically.
5. EOA key is rotated / retired.
```

### Longer-term plan (out of scope for this PR)

A follow-up will introduce `AccessControl` with role separation so that the
fast-response `PAUSER_ROLE` can live on a dedicated guardian EOA (sub-minute
response to incidents), while value-affecting roles (`ASSET_MANAGER_ROLE`,
`FEE_MANAGER_ROLE`, `RELAYER_MANAGER_ROLE`, `DEFAULT_ADMIN_ROLE`) stay with
the multisig.

## Verification

- Full Hardhat E2E suite: **24/24 passing** against the patched circuits and
  contracts.
- `test/exploit-leaf-index.test.js`: **5/5 passing**, exploit empirically
  reproduced against the unpatched circuit and rejected against the patched
  one.
- Certora harness updated to reflect the new `(assetId, blockNumber)` keying.
