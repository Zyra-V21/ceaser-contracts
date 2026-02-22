# Ceaser Protocol -- Certora Formal Verification

Formal verification of the Ceaser privacy protocol smart contracts using the [Certora Prover](https://www.certora.com/). Certora uses SMT solvers to mathematically prove that specified properties hold for **all possible inputs** -- not just tested cases.

## Results Summary

**79 rules verified. 0 violations. 7 specification files.**

| Specification | Rules | Sanity | Report |
|---|---|---|---|
| zkWrapper | 44/44 | basic | [View Report](https://prover.certora.com/output/9721023/847954515e5e465f92231a687e721aa9?anonymousKey=ea31fad945d9ea3656d83f2d29f4d21c418a830d) |
| merkleTree | 12/12 | basic | [View Report](https://prover.certora.com/output/9721023/c2e2f37eb50b49658e131f9b371bc065?anonymousKey=1c28be64e8eeb18715b6eccbcabf1660edc16f41) |
| rateLimiter | 9/9 | basic | [View Report](https://prover.certora.com/output/9721023/5b141c80aadc402aab4274829daf336f?anonymousKey=5f8f02218442aed1a55ef263e0fecb4514f14482) |
| denomination | 6/6 | basic | [View Report](https://prover.certora.com/output/9721023/73a22457d87e4f238b77627b02bc0bd6?anonymousKey=b13b524a0ac168eeee03732b63d7d5510c83aa14) |
| ghosts | 5/5 | none | [View Report](https://prover.certora.com/output/9721023/a88de40cef334babb22d8f94e90e3afb?anonymousKey=95420f92adaa6bd8822dea39197b6dcd4176f453) |
| liveness | 7/7 | basic | [View Report](https://prover.certora.com/output/9721023/a959c10f92f0401e9f44036ec451976c?anonymousKey=a1812dba942b47b9edf0a8822b5019edec6778dd) |
| reentrancy | 2/2 | basic | [View Report](https://prover.certora.com/output/9721023/d38ad8b11c354fbeb6cf45258a726508?anonymousKey=9e928a5c6358c48e4c9982fe08a72424150895a4) |

## Specification Details

### zkWrapper.spec (44 rules)

Core protocol invariants and safety properties.

**Inductive invariants (parametric):**
- Notes counter equals Merkle tree leaf index at all times
- Fee treasury and relayer fund addresses are never zero

**Fund conservation:**
- `shieldETH` increases `totalLocked[0]` by exactly the shielded amount
- `shieldERC20` increases `totalLocked[assetId]` by exactly the amount
- `unshield` decreases `totalLocked[assetId]` by exactly the amount
- `privateTransfer` does not change `totalLocked` for any asset
- Asset non-interference: operations on one asset do not affect other assets
- Shield followed by unshield of equal amount yields net-zero locked change

**Nullifier lifecycle:**
- Monotonicity: once `nullifiers[hash]` is true, no function can set it back to false
- Double-spend prevention: unshield and transfer revert on already-spent nullifiers
- Marking: successful unshield and transfer mark the nullifier as spent

**Fee correctness:**
- `protocolFee == amount * 25 / 10000`
- `treasuryShare + relayerAlloc == protocolFee`
- `netAmount + protocolFee == amount`
- `relayerAlloc == amount * 1 / 10000`

**Access control (7 rules):**
- Only owner can call: pause, unpause, addRelayer, removeRelayer, registerAsset, setFeeTreasury, setRelayerFund
- addRelayer correctly updates whitelist
- removeRelayer correctly clears whitelist

**Admin validation:**
- setFeeTreasury rejects zero address
- setRelayerFund rejects zero address

**Pause safety (4 rules):**
- shieldETH, shieldERC20, unshield, privateTransfer all revert when paused

**Input validation:**
- shieldETH and shieldERC20 reject zero amount
- shieldERC20 rejects ETH asset ID
- unshield rejects zero-address recipient
- unshield and transfer reject unknown Merkle roots

**Who-changes-X access proofs (3 rules):**
- Only shieldETH, shieldERC20, and unshield can modify `totalLocked`
- Only unshield and privateTransfer can spend nullifiers
- Only shieldETH, shieldERC20, and privateTransfer can change `currentRoot`

### merkleTree.spec (12 rules)

Merkle tree structural invariants.

- **Root-is-known invariant**: `currentRoot` is always in `knownRoots` (inductive, parametric)
- **Root permanence**: Once a root is known, no function can remove it (parametric)
- **Leaf index monotonicity**: `nextLeafIndex` never decreases (parametric)
- **Insert correctness**: shield and transfer produce known roots (3 rules)
- **Exact leaf increment**: shield, shieldERC20, and transfer each increment leaf index by exactly 1
- **Unshield preservation**: unshield does not modify leaf index
- **Zero root safety**: `bytes32(0)` is never accepted as valid

### rateLimiter.spec (9 rules)

Rate limiting enforcement.

- **Block limits**: After successful shield/unshield, block totals do not exceed caps (3 rules)
- **Block total monotonicity**: Per-block totals never decrease (parametric, 2 rules)
- **Exact increment**: Shield and unshield increase block totals by exactly the amount (2 rules)
- **Constant validation**: Rate limit constants match documented values

### denomination.spec (6 rules)

Fixed denomination validation.

- **Valid denominations**: All 6 values (0.001, 0.01, 0.1, 1, 10, 100 ETH) accepted
- **Invalid denominations**: Zero, between-values, and above-max rejected
- **Shield/unshield rejection**: Both revert on invalid denominations
- **Biconditional completeness**: `isValid(x)` returns true if and only if x is one of the 6 values

### ghosts.spec (5 rules)

Ghost variable tracking with Sstore hooks (Aave-style sum invariants).

**Ghost variables** (all `persistent` to survive external calls):
- `ghostNullifierCount` -- counts nullifier false-to-true transitions
- `ghostKnownRootCount` -- counts knownRoots false-to-true transitions
- `ghostLeafInsertCount` -- counts nextLeafIndex increments
- `ghostNetFlow` -- cumulative totalLocked delta across all assets

**Sstore hooks:**
- `nullifiers[bytes32]` -- increment count on false-to-true
- `knownRoots[bytes32]` -- increment count on false-to-true
- `nextLeafIndex` -- track delta
- `totalLocked[uint256]` -- track delta

**Sum invariant rules** (delta-based):
- Per-transaction nullifier spend count is 0 or 1
- Per-transaction root addition count is 0 or 1
- Leaf insert delta equals root addition delta (1:1 coupling)
- Net fund flow bounded by max denomination (100 ETH)

### liveness.spec (7 rules)

Reachability proofs using `satisfy`. Proves each core operation CAN succeed -- guards against accidentally making operations unreachable via overly restrictive preconditions.

Uses `ALWAYS(true)` verifier summary (not `NONDET`) so proof verification always passes, focusing the check on contract logic.

- shieldETH is reachable
- shieldERC20 is reachable
- unshield is reachable
- privateTransfer is reachable
- registerAsset is reachable
- pause is reachable
- admin_ops_are_reachable (additional sanity)

### reentrancy.spec (2 rules)

Opcode-level reentrancy detection using CALL hook.

- **CALL opcode hook**: Detects every external CALL executed by the contract
- **Nullifier integrity**: Nullifier monotonicity holds even when external calls execute during privacy operations (unshield value transfers, fee distributions)

## Architecture

```
certora/
  specs/
    zkWrapper.spec           Core protocol invariants (44 rules)
    merkleTree.spec          Merkle tree properties (12 rules)
    rateLimiter.spec         Rate limiting rules (9 rules)
    denomination.spec        Denomination validation (6 rules)
    ghosts.spec              Sstore hooks + sum invariants (5 rules)
    liveness.spec            Reachability proofs (7 rules)
    reentrancy.spec          CALL opcode hook + reentrancy (2 rules)
  harnesses/
    zkWrapperHarness.sol     Exposes internal state for verification
  confs/
    zkWrapper.conf           Core contract verification
    merkleTree.conf          Merkle tree verification
    rateLimiter.conf         Rate limiter verification
    denomination.conf        Denomination verification
    ghosts.conf              Ghost invariant verification
    liveness.conf            Liveness/reachability verification
    reentrancy.conf          Reentrancy detection verification
  Dockerfile                 Certora CLI + Java + solc
  run.sh                     Entrypoint wrapper script
```

## Assumptions and Modeling

### Verifier and Poseidon Summaries

The UltraHonk verifiers and Poseidon hash contracts are summarized in specs:

- **Safety specs** (`zkWrapper`, `merkleTree`, `rateLimiter`, `denomination`, `ghosts`, `reentrancy`): Use `NONDET` (nondeterministic). The verifier can return true or false nondeterministically. This models the worst case: contract logic is correct regardless of proof verification outcome.

- **Liveness spec**: Uses `ALWAYS(true)`. The verifier always accepts. This is necessary for `satisfy` rules to find valid execution paths, since `NONDET` would allow the prover to nondeterministically reject all proofs, making operations trivially unreachable.

### Optimistic Fallback

All specs use `optimistic_fallback: true`. External calls (`.call{value:}`, `safeTransfer`) do not modify contract storage. This is justified by the `nonReentrant` modifier on all state-changing functions.

### Persistent Ghosts

Ghost variables in `ghosts.spec` are declared `persistent` to survive external calls. Without this keyword, Certora havoces ghost values when the contract executes external calls (recipient value transfers, fee distributions). The `optimistic_fallback` flag protects Solidity storage but not CVL ghost variables.

### Rule Sanity

All specs use `rule_sanity: basic` except `ghosts.spec` which uses `rule_sanity: none`. Delta-based ghost rules on admin functions produce zero deltas, which is correct behavior but triggers `rule_not_vacuous` sanity warnings. This is standard practice for sum invariant specifications.

## Running

### All Specifications

```bash
docker build -t ceaser-certora certora/
docker run --rm -e CERTORAKEY="$CERTORAKEY" -v $(pwd):/project ceaser-certora
```

### Single Specification

```bash
docker run --rm -e CERTORAKEY="$CERTORAKEY" -v $(pwd):/project ceaser-certora confs/ghosts.conf
```

### Compile-Only (No API Key)

```bash
docker run --rm -v $(pwd):/project --entrypoint certora-run ceaser-certora --compilation_steps_only
```

### Without Docker

```bash
pip install certora-cli solc-select
solc-select install 0.8.27 && solc-select use 0.8.27
npm install
export CERTORAKEY="your_key"
certoraRun certora/confs/zkWrapper.conf
```
