# MamoExit — Security Audit Report (round 1)

**LeftClaw job:** 1329 · **Date:** 2026-12-20 · **Method:** deep-audit v3 (x-ray pre-scan → context → breadth → blind depth → reconciliation)

## Audit target

- **Repo:** https://github.com/mykclawd/mamo-exit at commit `dc31d07be62148f62f40de9344a812263f212254` (verified reachable: `git ls-remote` shows it as `HEAD` and `refs/heads/main`)
- **In scope:** `src/MamoExit.sol` (327 lines, 227 nSLOC, Solidity 0.8.28, target chain Base mainnet 8453)
- **Context only (not audited):** `test/MamoExit.t.sol`, `scripts/kyber_build.py`
- **External contracts read to check MamoExit's assumptions** (verified source from Sourcify, chain id 8453; not audited themselves):
  - KyberSwap DSLOProtocol `0xcab2FA2eeab7065B45CBcF6E3936dDE2506b4f6C`
  - KyberSwap MetaAggregationRouterV2 `0x6131B5fae19EA4f9D964eAc0408E4408b66337b5`
  - Moonwell mUSDC (MErc20Delegator) `0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22` — delegator only; the implementation `0x85B3A4D84d5A6d5a8606968b223C3b4648D59D98` was not read
- **Not done:** no tests, builds or target code were executed (audit policy). Coverage metrics are unavailable for that reason. Statements about Moonwell's implementation come from knowledge of Compound-v2-style markets plus a few on-chain reads, and are marked where they matter.

**Severity counts:** 0 Critical · 0 High · 5 Medium · 9 Low · 7 Informational

## Summary

No path was found that lets a third party, a router route, or a DSLO order take funds outright, send sale proceeds of a *new* sale to a non-owner, or make `sellViaRouter` pass below `floorBps`. The balance-delta design of the router path is sound: the router allowance is exact and reset, a DSLO fill or a `flushUsdc` call inside the router call can only make the check stricter, and `feeConfig` parsing matches DSLO bit for bit.

The weak part is the maker-order path. The contract's control over an order is the EIP-1271 answer plus a standing unlimited allowance, but **KyberSwap DSLO asks for the maker's signature only on an order's first fill**. After any partial fill, expiry, `maxOrderLife`, and `isValidSignature` no longer apply to the remainder, and `revokeAllMakerOrders` is undone by the next approval. Together with unvalidated order fields (`predicate`, `allowedSender`, fee recipient, taker-asset fee) this means "hashes signed only until expiry" does not hold on-chain, and authority granted by an operator key can outlive that key.

Answers to the client's stated concerns:

| Concern | Answer |
|---|---|
| Compromised operator / malicious router calldata extracts value or sells below floor | Not below the floor on the router path. But everything between market value and the floor is extractable in one transaction, to addresses the operator chooses (M-3), including when the mUSDC is redeemable at par (M-4). |
| Proceeds anywhere but owner | New sales pay the current owner. Maker orders pay the owner *at approval time* and survive `transferOwnership` (M-5). Fees and the above-floor spread go to operator-chosen addresses (M-3). |
| EIP-1271 hash validation, max DSLO allowance | Hash binding is correct (DSLO-domain EIP-712 digest computed by DSLO itself; no cross-context reuse found). Expiry and revocation are not enforced after a first fill (M-1), and the max allowance re-arms old orders (M-2). |
| Maker fee accounting | Bit layout correct. The model is wrong in the safe direction: DSLO takes the maker fee out of `makingAmount`, not on top (L-3). Taker-asset fees are uncapped and can be directed to the operator (M-3). |
| exchangeRate staleness in floor checks | Enforcement paths use `exchangeRateCurrent()` (fresh). Maker orders freeze the rate at approval (L-1). Views use the stored rate (I-3). |
| Reentrancy | No exploitable reentrancy found. Unguarded functions callable during the router call only cause reverts (I-5). |
| Compound-style error codes | Handled: non-zero code reverts (`RedeemFailed`). |
| Funds stuck | No permanent lock found while the owner key works (`withdrawToken`, `execute`, `transferOwnership`). Liveness dependencies are listed in L-4 and L-5. |

**Reconciliation summary.** Overlap (both phases): 9 · Phase-1-only: 12 · Phase-2-only: 0 · Re-examined leads kept: 12, demoted: 0 · Coverage holes closed: 0 · Invariants: 12 answered (4 hold, 8 violated, 0 unverified). Reporting floor: Low and above are findings; Informational items are listed separately; nothing fell below confidence 50, so there is no separate Leads section.
`Completeness: 5 unique (Contract, function) across phase-2 raw output, 5 covered; all 23 deduplicated phase-1 rows covered.`
`Coverage: 14 entrypoints, 14 addressed. 14 threat rows, 14 answered. 12 inferred invariants, 12 answered. Holes closed this pass: 0.`

**Pipeline that ran.** Phase 0a x-ray pre-scan (orchestrator); phase 0: 3 context agents; phase 1: 8 checklist agents (general, precision-math, erc20, defi-amm, defi-lending, signatures, access-control, dos + chain-specific); phase 2: 12 of 12 blind attack agents returned (math-precision, access-control, economic-security, execution-trace, invariant, periphery, first-principles, asymmetry, boundary, numerical-gap, trust-gap, flow-gap), one pass. Confidence `[N]` is how sure we are the issue is real; severity is what it costs if it is.

---

## Findings

### M-1 — Order expiry and signature revocation stop working after an order's first fill

**Severity:** Medium
**Confidence:** [85] · **Origin:** [both] — phase 1: general, erc20, defi-amm, signatures, access-control, chain-specific, precision-math; phase 2: agents 1–12 (12/12)
**Location:** `approveMakerOrder()` `MamoExit.sol:186`, `MamoExit.sol:190-197`, `MamoExit.sol:214-218`; `isValidSignature()` `MamoExit.sol:238-242`

The only time bound on a maker order is the EIP-1271 answer:

```solidity
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        uint256 exp = makerOrderExpiry[hash];
        if (exp != 0 && block.timestamp <= exp) return EIP1271_MAGIC;
        return 0xffffffff;
    }
```

DSLO consults it only when the order has never been touched. In the verified DSLO source, `fillOrderTo` (lines 1401–1414):

```solidity
      if (remainingMakerAmount == _ORDER_DOES_NOT_EXIST) {
        // First fill: validate order
        require(
          SignatureChecker.isValidSignatureNow(
            params.order.maker, orderHash, params.signature.orderSignature
          ),
          'LOP: bad signature'
        );
        remainingMakerAmount = params.order.makingAmount;
      } else {
        unchecked {
          remainingMakerAmount -= 1;
        }
      }
```

`approveMakerOrder` allows partially fillable orders (the canonical getters, `MamoExit.sol:190-197`), does not validate `o.predicate` (so the order carries no on-chain deadline of its own), and leaves a standing unlimited allowance:

```solidity
        // DSLO can only pull mUSDC for orders this contract signs (see isValidSignature).
        _approve(address(MUSDC), address(DSLO), type(uint256).max);
```

So after one dust fill inside the lifetime, the rest of the order stays fillable at its approval-time price for as long as the allowance exists. `makerOrderExpiry`, `maxOrderLife`, a later `setFloorBps`, a later `setOperator`, and exchange-rate growth have no effect on it. `makerOrderExpiry[h]` and `isValidSignature(h)` both report the order as dead while it is live on DSLO.

**Exploit path (walked step by step).** `floorBps = 8800`, rate ≈ 2.48e14, position ≈ 4.717e14 mUSDC units (claim ≈ 117,000 USDC).

1. A compromised operator calls `approveMakerOrder(o, 1)` with `makingAmount` = whole balance, `takingAmount = 102_960e6` (exactly 88%), both canonical getters, `allowedSender` = attacker contract, empty `predicate`, `receiver = owner`. Every check at `MamoExit.sol:179-211` passes. MamoExit's expiry is `now + 1s`.
2. In the same block the attacker fills `takingAmount = 1` (1 micro-USDC; `getMakerAmount` floors to ≈4,581 units). `isValidSignature` returns the magic value; DSLO stores `_remaining = makingAmount − 4,581 + 1`.
3. One second later `isValidSignature(h)` returns `0xffffffff`. The owner rotates the operator (`setOperator`) and may raise the floor. Nothing on-chain in MamoExit shows a live order.
4. Months later — for example when the Moonwell market regains cash and mUSDC is worth par — the attacker (the only `allowedSender`) fills the remainder. DSLO takes the `else` branch, never calls MamoExit, and pulls the mUSDC through the max allowance. The owner receives ≈102,960 USDC for a claim that is now ≥117,000 USDC plus all interest accrued since approval; the shortfall grows without bound over time (at 15% growth: 88/1.15 ≈ 76.5% of claim).

The same happens with no malice: any ordinary partial fill of an honest order leaves the remainder fillable at the old price after its MamoExit expiry.

**Precondition that keeps this at Medium rather than High.** Every `fillOrderTo` needs a signature of Kyber's off-chain op-signer over `DSOrder(orderHash, opExpireTime)`. Whether Kyber's backend keeps co-signing depends on the expiry recorded *in Kyber's API* by whoever posted the order — the operator — not on MamoExit's `lifetime`. That cannot be determined from source. MamoExit itself enforces nothing. An op signature is also not bound to taker or amount, so one issued earlier with a far `opExpireTime` can be reused. The allowance must also be non-zero (see M-2).

The existing test `test_makerOrder_expiresAndRevokes` asserts only the `isValidSignature` return value, not that a fill fails after expiry.

**Recommendation.** Make DSLO enforce validity on every fill. DSLO evaluates `predicate` on every fill (DSLO source lines 1417–1421), and has `timestampBelow(uint256)`, `nonceEquals(address,uint256)`, `and(...)`, `eq(...)` helpers.

Option A — bind the expiry into the order (phase 2 fix, kept verbatim):

```diff
 interface IDSLO {
+    function timestampBelow(uint256 time) external view returns (bool);
 ...
         if (lifetime == 0 || lifetime > maxOrderLife) revert BadOrder("lifetime");
+        uint256 expiry = block.timestamp + lifetime;
+        // DSLO evaluates the predicate on every fill, not only the first one.
+        bytes memory expPred = abi.encodeWithSelector(IDSLO.timestampBelow.selector, expiry);
+        if (keccak256(o.predicate) != keccak256(expPred)) revert BadOrder("predicate");
 ...
-        uint256 expiry = block.timestamp + lifetime;
         makerOrderExpiry[orderHash] = expiry;
```

(Practical note: the off-chain builder must know `expiry` before signing, so pass `expiry` as the argument and check `expiry <= block.timestamp + maxOrderLife` instead of deriving it from `lifetime`.)

Option B — ban partial fills, so the first fill is the only fill (phase 2 fix, kept verbatim):

```diff
-        if (o.getMakerAmount.length != 0) {
-            bytes memory exp = abi.encodeWithSelector(IDSLO.getMakerAmount.selector, o.makingAmount, o.takingAmount);
-            if (keccak256(o.getMakerAmount) != keccak256(exp)) revert BadOrder("getMakerAmount");
-        }
-        if (o.getTakerAmount.length != 0) {
-            bytes memory exp = abi.encodeWithSelector(IDSLO.getTakerAmount.selector, o.makingAmount, o.takingAmount);
-            if (keccak256(o.getTakerAmount) != keccak256(exp)) revert BadOrder("getTakerAmount");
-        }
+        // Empty getters: DSLO accepts only one fill of the exact full amount,
+        // so the first fill (the only one that checks the signature) is the only fill.
+        if (o.getMakerAmount.length != 0 || o.getTakerAmount.length != 0) revert BadOrder("partialFill");
```

Option C — strongest: have DSLO call MamoExit on every fill. Require `o.predicate == DSLO.eq(1, address(this), abi.encodeCall(this.orderLive, (o.salt)))` and implement a view `orderLive(salt)` that checks expiry, a revocation epoch, and (optionally) the current floor and `getCash() == 0`. This one mechanism also fixes M-2, M-4, M-5 and L-1.

In all cases add a permissionless `cancelExpired(Order)` that calls `DSLO.cancelOrder` once the local expiry has passed, and add a test that fills, warps past expiry, and asserts the second fill reverts.

---

### M-2 — `revokeAllMakerOrders` is undone by the next `approveMakerOrder`

**Severity:** Medium
**Confidence:** [80] · **Origin:** [both] — phase 1: signatures, erc20, dos, defi-amm, access-control; phase 2: agents 1, 3, 6, 7, 8, 11, 12 (findings), 2, 10 (leads)
**Location:** `revokeAllMakerOrders()` `MamoExit.sol:233-235`; `approveMakerOrder()` `MamoExit.sol:218`

```solidity
    /// @notice Stop all maker orders at once by removing DSLO's allowance.
    function revokeAllMakerOrders() external onlyAuthorized {
        _approve(address(MUSDC), address(DSLO), 0);
    }
```

The function clears only the token allowance. It does not clear any `makerOrderExpiry` entry, does not cancel anything on DSLO, and consumes no nonce or epoch. Every later approval — for any order, by the owner, the automation, or a still-installed compromised operator — unconditionally runs `MamoExit.sol:218` and restores `type(uint256).max`. That re-arms every earlier order that is still inside its lifetime, and every partially filled order regardless of lifetime (M-1).

**Exploit path.**
1. Day 0, `floorBps = 8800`: order A for the whole balance at 88% is approved with a 7-day lifetime.
2. Day 1: the market improves. The owner calls `setFloorBps(9500)` and `revokeAllMakerOrders()`. `makerOrderExpiry[hashA]` still equals day 7.
3. Day 2: the operator calls `approveMakerOrder(B, …)` for any valid order (a dust order at 95% suffices). The allowance is max again.
4. A taker fills A in full at 88%: `isValidSignature(hashA)` returns the magic value because `now <= exp`. The owner receives 88% where the current floor requires 95% — about 8,190 USDC short on a 117,000 USDC claim.

A compromised operator can perform step 3 alone, so the owner's emergency stop is not durable against the key it is meant to contain unless the owner rotates the operator first. Fills need Kyber's op-signer co-signature (off-chain).

The owner also has no on-chain list of approved orders: `makerOrderExpiry` is not enumerable, and `MakerOrderApproved` does not emit `salt`, `allowedSender`, `predicate`, `feeConfig` or the getters, so reconstructing the exact struct needed for `revokeMakerOrder` means decoding the old operator's transaction calldata.

**Recommendation.**

Option A — epoch checked in `isValidSignature` (phase 2 fix, kept verbatim; covers unfilled orders):

```diff
+    uint256 public orderEpoch;
+    mapping(bytes32 => uint256) public orderEpochOf;
 ...
         makerOrderExpiry[orderHash] = expiry;
+        orderEpochOf[orderHash] = orderEpoch;
 ...
     function revokeAllMakerOrders() external onlyAuthorized {
+        orderEpoch++;
         _approve(address(MUSDC), address(DSLO), 0);
     }
 ...
         uint256 exp = makerOrderExpiry[hash];
-        if (exp != 0 && block.timestamp <= exp) return EIP1271_MAGIC;
+        if (exp != 0 && block.timestamp <= exp && orderEpochOf[hash] == orderEpoch) return EIP1271_MAGIC;
```

Option B — DSLO nonce predicate (phase 2 fix, kept verbatim; also stops partially filled orders):

```diff
+    // approveMakerOrder: require o.predicate ==
+    //   DSLO.and([DSLO, DSLO], [timestampBelow(expiry), nonceEquals(address(this), DSLO.nonce(address(this)))])
     function revokeAllMakerOrders() external onlyAuthorized {
+        DSLO.increaseNonce();
         _approve(address(MUSDC), address(DSLO), 0);
     }
```

Option C — stop granting a shared unlimited allowance (phase 2 fix, kept verbatim):

```diff
-        // DSLO can only pull mUSDC for orders this contract signs (see isValidSignature).
-        _approve(address(MUSDC), address(DSLO), type(uint256).max);
+        // Allow only what live orders can pull; never re-arm earlier orders.
+        liveMaking += makerCost;
+        _approve(address(MUSDC), address(DSLO), liveMaking);
```

Option A alone does not cover partially filled orders; combine it with M-1's fix or use Option B. Also emit the full order (or store it) in `approveMakerOrder`, and emit an event from `revokeAllMakerOrders`.

---

### M-3 — The operator can be its own counterparty for the whole position at exactly the floor, and can direct fees to itself

**Severity:** Medium
**Confidence:** [80] · **Origin:** [both] — phase 1: defi-amm, access-control, general, signatures, erc20; phase 2: agents 2, 5, 11, 12 (leads)
**Location:** `sellViaRouter()` `MamoExit.sol:144-165`; `approveMakerOrder()` `MamoExit.sol:179-207`

The header promises that an operator "can never move funds elsewhere". On-chain, the only bound is the floor:

```solidity
        uint256 claim = spent * rate / 1e18;
        uint256 minRequired = (claim * floorBps + BPS - 1) / BPS;
        if (spent == 0 || got < minRequired) revert BelowFloor(got, minRequired);
```

There is no cap on `mIn`, no per-period limit, no pause, and no constraint on where the mUSDC goes. Checked against the verified router source: `swap` and `swapSimpleMode` take an arbitrary executor (`callTarget`) from calldata — only `swapGeneric` requires `isWhitelist[execution.callTarget]` — and `srcReceivers`, `dstReceiver`, `feeReceivers`/`feeAmounts` (uncapped) are all caller-supplied; `minReturnAmount` only has to be non-zero.

**Router path (one transaction).** Claim 117,000 USDC, `floorBps = 8800`.
1. The operator calls `sellViaRouter(balance, swap(...))` with `callTarget = E` (its own executor), `srcReceivers = [operator]`, `srcAmounts = [balance]`, `dstReceiver = MamoExit`.
2. The router moves all mUSDC to the operator, calls `E`, and `E` pays exactly 102,960 USDC to MamoExit.
3. `spent <= mIn` and `got == minRequired` pass. The owner receives 102,960 USDC; the operator holds mUSDC worth up to 117,000 USDC. Gain: up to ≈14,040 USDC.

The test `test_sellViaRouter_recipientRedirect_reverts` only covers redirecting *all* output.

**Maker path.** Three order fields give the same result and are not validated:

```solidity
        address feeRecipient = address(uint160(o.feeConfig));
        uint32 feeUnits = uint32(o.feeConfig >> 160);
        bool takerAssetFee = (o.feeConfig >> 192) != 0;
        if (feeRecipient != address(0) && feeUnits != 0 && !takerAssetFee) {
            if (feeUnits > maxMakerFeeUnits) revert BadOrder("fee");
```

- `allowedSender` is never checked: the operator can make the order private to itself at exactly the floor.
- A **taker-asset fee** (`feeConfig >> 192 != 0`) skips the cap entirely. DSLO charges it to the taker on top of `takingAmount` and pays it to `feeRecipient`. With `feeConfig = (1 << 192) | (7_900 << 160) | operator` on an order priced at the floor, an honest taker willing to pay 95% pays 88% to the owner and ≈7% to the operator.
- A **maker-asset fee** up to `maxMakerFeeUnits` (1%) sends mUSDC straight from MamoExit to any `feeRecipient` the operator names.
- `predicate` is arbitrary: DSLO's helpers can static-call any contract, so the operator can gate fillability with a switch it controls.

In every case the owner still receives at least the approval-time floor — no path below the floor was found through these fields — which is why this is Medium and not High. But the floor is then the *whole* loss budget of a key compromise: `(market value − floor) × entire position`, taken atomically, and an honest `sellViaRouter` transaction can be sandwiched down to the same floor (L-2).

**Recommendation.** Treat `floorBps` as the worst-case loss per sale, keep it close to the live market, and narrow what the hot key can choose:

```solidity
// maker orders
if (o.allowedSender != address(0)) revert BadOrder("allowedSender");
if (o.feeConfig != 0) revert BadOrder("fee");      // or: recipient must equal an owner-set Kyber fee address, with caps on both fee kinds
// predicate: exact template only (see M-1)

// operator volume cap on both paths
if (msg.sender != owner) {
    if (block.timestamp / 1 days != opDay) { opDay = block.timestamp / 1 days; opSoldToday = 0; }
    opSoldToday += claim;
    if (opSoldToday > opDailyCap) revert CapExceeded();
}
```

For the router path, either decode `routerData` (allow only known selectors, an owner-managed executor allowlist, `feeReceivers.length == 0`, `dstReceiver == address(this)`) or accept the floor bound explicitly and document it. Add an owner-only `paused` flag checked in `sellViaRouter`, `approveMakerOrder` and `isValidSignature`.

---

### M-4 — Sale paths ignore available Moonwell cash: mUSDC can be bought at the floor and redeemed at par

**Severity:** Medium
**Confidence:** [75] · **Origin:** [phase1: defi-lending, access-control, erc20] — re-examined and kept
**Location:** `sellViaRouter()` `MamoExit.sol:145-161`; `approveMakerOrder()` `MamoExit.sol:209-218`; `redeemAvailable()` `MamoExit.sol:253-264`

The floor is the only price protection and it is expressed against the nominal claim. Neither sale path looks at `MUSDC.getCash()`:

```solidity
        uint256 rate = MUSDC.exchangeRateCurrent();
        uint256 claim = makerCost * rate / 1e18;
        if (o.takingAmount * BPS < claim * floorBps) revert BadOrder("belowFloor");
```

When the market has cash, the same mUSDC is worth 100% of claim through `redeemUnderlying`, but a live maker order still sells it at `floorBps`, and `sellViaRouter` does not redeem first. `redeemAvailable()` is permissionless, but nobody is paid to call it, whereas whoever brings the cash is paid `(1 − floorBps)` to fill the order first.

**Exploit path (no compromised key needed).** `floorBps = 8800`; an honest order for the whole balance at 88% with canonical getters is live; market cash is 0 (confirmed on-chain at audit time).
1. In one transaction a liquidator or repaying borrower calls `repayBorrowBehalf` / `liquidateBorrow` for 50,000 USDC, so `getCash() = 50,000e6`.
2. It calls `DSLO.fillOrderTo` for the `makingAmount` whose claim is 50,000 USDC and pays 44,000 USDC to the owner (op signature obtained beforehand through Kyber's normal taker flow — off-chain, not verified).
3. It calls `MUSDC.redeemUnderlying(50_000e6)` and receives 50,000 USDC.
4. The taker gains 6,000 USDC. The owner received 44,000 instead of the 50,000 that `redeemAvailable()` would have delivered in the same block. A later `redeemAvailable()` finds no cash.

A back-running searcher gets the same result without bringing the cash. With a compromised operator the router variant needs no order at all (M-3 step 3, then `redeem`). The sale is never below the floor, so the stated invariant holds; the loss is measured against the par redemption that was available — hence Medium.

**Recommendation.**

```solidity
function sellViaRouter(uint256 mIn, bytes calldata routerData) external onlyAuthorized nonReentrant {
    _redeemAvailable();                 // internal version of the redeem logic: only non-redeemable mUSDC is sold
    uint256 rate = MUSDC.exchangeRateCurrent();
    ...
```

For maker orders, make fillability conditional on an illiquid market through the predicate (for example `DSLO.lt(threshold, address(MUSDC), abi.encodeWithSelector(IMToken.getCash.selector))`, or the `orderLive` callback of M-1 Option C checking `getCash()`); confirm the helper's comparison direction before relying on it. Operationally: keep `maxOrderLife` short and run a keeper that calls `redeemAvailable()` on every mUSDC `RepayBorrow` / `LiquidateBorrow` / `Mint` event.

---

### M-5 — Approved orders survive `transferOwnership`, `setFloorBps` and `setOperator`

**Severity:** Medium
**Confidence:** [75] · **Origin:** [both] — phase 1: signatures, general, defi-amm, access-control; phase 2: agent 12 (finding), agents 1, 3, 4, 5, 6, 7, 9, 10, 11 (leads)
**Location:** `approveMakerOrder()` `MamoExit.sol:182`, `MamoExit.sol:211`; `setOperator()` `MamoExit.sol:270-273`; `setFloorBps()` `MamoExit.sol:275-279`; `transferOwnership()` `MamoExit.sol:289-293`

All order conditions are checked once and frozen into the approved hash:

```solidity
        if (o.receiver != owner) revert BadOrder("receiver");
```

`isValidSignature` looks only at `makerOrderExpiry[hash]`. None of the setters touches `makerOrderExpiry` or the DSLO allowance.

- **`transferOwnership`**: live orders keep paying `order.receiver` — the previous owner. DSLO sends the taker's USDC directly to the receiver, so `_sendAllUsdcToOwner` and `flushUsdc` cannot redirect it. Ownership is typically transferred because a key is suspected compromised or when moving to a multisig; in the first case the proceeds go to the suspect key. This contradicts "every USDC proceed goes to `owner`, nowhere else".
- **`setFloorBps`** (raise): orders approved under the lower floor stay fillable for up to `maxOrderLife` with no partial fill required, or indefinitely per M-1.
- **`setOperator`**: orders approved by a removed operator stay valid for the same window.

**Path.** `owner = EOA1`; an order with `receiver = EOA1` and a 7-day lifetime is approved; the team calls `transferOwnership(SAFE)`; on day 3 a taker fills; 100% of the USDC goes to EOA1. (Fills need Kyber's op-signer, off-chain.) This is an owner-side loss that needs an owner action plus a forgotten per-order revoke, hence Medium.

**Recommendation** (phase 2 fix, kept verbatim, using the epoch of M-2):

```diff
     function transferOwnership(address newOwner) external onlyOwner {
         require(newOwner != address(0), "owner=0");
         emit OwnershipTransferred(owner, newOwner);
         owner = newOwner;
+        orderEpoch++;                                   // invalidate every approved hash
+        _approve(address(MUSDC), address(DSLO), 0);     // and stop partly filled orders
     }
```

Do the same in `setOperator` and when `setFloorBps` raises the floor. Alternatively set the order `receiver` to `address(this)` and rely on `flushUsdc()`, which reads `owner` at call time; that removes the stale-receiver problem outright.

---

### L-1 — The maker-order floor is fixed at the approval-time exchange rate

**Severity:** Low
**Confidence:** [75] · **Origin:** [both] — phase 1: precision-math, defi-lending, defi-amm, chain-specific; phase 2: agents 1, 4, 6, 7
**Location:** `approveMakerOrder()` `MamoExit.sol:209-215`; `setMaxOrderLife()` `MamoExit.sol:285-287`

The floor inequality at `MamoExit.sol:211` is evaluated once. The order's price `takingAmount/makingAmount` is then frozen, while the mUSDC rate only rises (the market is fully utilized, so supply interest is at the top of the rate curve). An order approved at exactly the floor is below `floorBps` of the claim at fill time: with an assumed 15% supply APR and a 7-day life, ≈0.29% (≈87.75% instead of 88%); a sequencer outage concentrates the accrual. `setMaxOrderLife` accepts any `uint32` (≈136 years), so the drift is unbounded if the owner extends it, and it is unbounded today for partially filled orders (M-1).

**Recommendation** (phase 2 fix, kept verbatim):

```diff
+    uint16 public orderMarginBps; // owner-set headroom for rate growth over maxOrderLife
 ...
-        if (o.takingAmount * BPS < claim * floorBps) revert BadOrder("belowFloor");
+        if (o.takingAmount * BPS < claim * (uint256(floorBps) + orderMarginBps)) revert BadOrder("belowFloor");
 ...
     function setMaxOrderLife(uint32 v) external onlyOwner {
+        require(v != 0 && v <= 7 days, "life");
         maxOrderLife = v;
     }
```

---

### L-2 — `sellViaRouter` has no deadline and no caller-supplied minimum output

**Severity:** Low
**Confidence:** [80] · **Origin:** [phase1: defi-amm] — re-examined and kept
**Location:** `sellViaRouter()` `MamoExit.sol:144-161`

```solidity
    function sellViaRouter(uint256 mIn, bytes calldata routerData) external onlyAuthorized nonReentrant {
```

The only price bound MamoExit enforces is the floor. Any tighter slippage bound and any deadline live inside the opaque Kyber calldata, which MamoExit cannot see. If the builder runs with loose slippage or the transaction is delayed, a sandwich or a stale route can execute anywhere down to the floor and still pass. The loss is bounded by the calldata's own `minReturnAmount`, hence Low.

**Recommendation.**

```solidity
function sellViaRouter(uint256 mIn, uint256 minUsdcOut, uint256 deadline, bytes calldata routerData) ... {
    require(block.timestamp <= deadline, "expired");
    ...
    if (spent == 0 || got < minRequired || got < minUsdcOut) revert BelowFloor(got, minRequired);
```

---

### L-3 — The maker-fee model does not match DSLO (fee is taken out of `makingAmount`, not on top)

**Severity:** Low
**Confidence:** [90] · **Origin:** [both] — phase 1: precision-math, general, defi-amm, signatures; phase 2: agents 6, 8 (leads)
**Location:** `approveMakerOrder()` `MamoExit.sol:199-207`

```solidity
        // Maker-asset fees are pulled from us on top of makingAmount; count them against the price.
        uint256 makerCost = o.makingAmount;
```

In DSLO (`fillOrderTo`, verified source lines 1537–1567) the maker-asset fee is `ceil(fillMaking × units / 1e5)`; the maker sends that amount to the fee recipient and `amountData.makingAmount - feeAmount` to the taker. Total maker outflow per fill is exactly `makingAmount`. The comment and the `makerCost` uplift are wrong, in the safe direction: orders with a maker fee must be priced up to 1% above the floor or they are rejected with `belowFloor`. Example: rate 2e14, floor 8800, `makingAmount = 5_000_000_000`, `feeUnits = 1000` → MamoExit requires `takingAmount >= 888_800` while the true floor is `880_000`. `maxMakerFeeUnits` therefore does not protect the owner's price (the floor check does); and `feeUnits >= 100_000` produces an order that can never fill (underflow in DSLO). The bit layout of `feeConfig` (`MamoExit.sol:201-203`) matches DSLO exactly, and per-fill fee rounding never changes the maker's outflow.

**Recommendation.**

```solidity
// DSLO takes the maker-asset fee out of makingAmount: maker outflow per fill == fill makingAmount.
if (feeRecipient != address(0) && feeUnits != 0 && !takerAssetFee) {
    if (feeUnits > maxMakerFeeUnits || feeUnits >= FEE_UNITS) revert BadOrder("fee");
}
uint256 claim = o.makingAmount * rate / 1e18;
```

Or keep the uplift as a documented safety margin and fix the comment. See M-3 for restricting the fee recipient and taker-asset fees.

---

### L-4 — Every contract-driven exit ends in a push of USDC to `owner`

**Severity:** Low
**Confidence:** [85] · **Origin:** [phase1: erc20, dos, defi-lending] — re-examined and kept
**Location:** `_sendAllUsdcToOwner()` `MamoExit.sol:313-316`, reached from `MamoExit.sol:163`, `MamoExit.sol:246`, `MamoExit.sol:262`

```solidity
    function _sendAllUsdcToOwner() internal {
        uint256 bal = USDC.balanceOf(address(this));
        if (bal != 0) _safeTransfer(address(USDC), owner, bal);
    }
```

Base USDC has a blocklist and a pause. If `owner` is blocklisted, `sellViaRouter`, `redeemAvailable` and `flushUsdc` all revert, and DSLO fills revert too (`receiver == owner`). A permissionless `redeemAvailable()` during a brief cash window then fails and the cash goes to other exiters. Not permanent: the owner can `transferOwnership` to a clean address (existing orders keep the old receiver and must be re-issued) or `withdrawToken(MUSDC, …)`.

**Recommendation.** Make the forward non-fatal in `redeemAvailable` (catch a failed transfer, leave the USDC in the contract, emit an event; recover with `flushUsdc` after an ownership change). Document the runbook.

---

### L-5 — All exits depend on `exchangeRateCurrent()`, and the floor reference is the unbounded nominal rate

**Severity:** Low
**Confidence:** [70] · **Origin:** [phase1: defi-lending, dos] — re-examined and kept
**Location:** `MamoExit.sol:145`, `MamoExit.sol:209`, `MamoExit.sol:256`; floor math `MamoExit.sol:159-160`

- **Liveness.** Each path starts with `MUSDC.exchangeRateCurrent()`, which accrues interest and reverts if accrual fails (rate-model revert, borrow rate above the market cap, or an implementation change by Moonwell's admin — mUSDC is an upgradeable delegator; admin `0x8b621804a7637b781e2BbD58e256a591F2dF7d51`). While that lasts, no sale, order approval or redeem can run through MamoExit. Funds are not stuck (`withdrawToken`, `execute` do not accrue). No concrete trigger was built; the implementation was not read.
- **Reference value.** `rate` is the nominal exchange rate, which includes uncollectable debt and keeps compounding. Upward drift makes the USDC required per mUSDC rise every second, so bids that track real recovery value eventually fall under the floor until the owner lowers `floorBps`. A downward step (bad-debt write-off or accounting change by governance) lowers MamoExit's absolute floor at once, with no owner-set lower bound.

**Recommendation.** Add owner-set bounds on the rate used for floors (`if (r < minRate) revert`), or express the floor as `max(absolute USDC-per-mUSDC price, floorBps × claim)`. Keep accrual in the sale paths (falling back to the stored rate would weaken the floor). Document the runbook for an accrual failure.

---

### L-6 — The operator can irreversibly cancel the owner's orders; dead hashes can be "approved"

**Severity:** Low
**Confidence:** [85] · **Origin:** [phase1: dos, signatures, access-control] — re-examined and kept
**Location:** `revokeMakerOrder()` `MamoExit.sol:223-230`; `approveMakerOrder()` `MamoExit.sol:213-215`

```solidity
        bytes32 h = DSLO.hashOrder(o);
        makerOrderExpiry[h] = 0;
        if (o.maker == address(this)) {
            try DSLO.cancelOrder(o) {} catch {}
        }
        emit MakerOrderRevoked(h);
```

`o` does not have to be an approved order. DSLO's `cancelOrder` only requires `order.maker == msg.sender` and marks the hash filled forever, so the hot key can hard-cancel any order the owner approved or is about to approve. `approveMakerOrder` never checks DSLO's state, so approving a cancelled hash succeeds and emits `MakerOrderApproved` for an order every fill of which reverts. `MakerOrderRevoked` is emitted for any struct (including `maker != this`) and whether or not the cancel happened. Availability only; the owner recovers with `setOperator` and a new `salt`. The swallowed `cancelOrder` failure itself is benign (it only reverts when the order is already filled or cancelled).

**Recommendation.** Add `function remainingRaw(bytes32) external view returns (uint256)` to `IDSLO` and reject dead hashes at approval (`if (DSLO.remainingRaw(orderHash) == 1) revert BadOrder("cancelled")`); require `makerOrderExpiry[h] != 0` in `revokeMakerOrder`; emit whether the hard cancel succeeded.

---

### L-7 — One-step ownership transfer

**Severity:** Low
**Confidence:** [90] · **Origin:** [phase1: access-control] — re-examined and kept
**Location:** `transferOwnership()` `MamoExit.sol:289-293`

```solidity
    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "owner=0");
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }
```

The owner is the sole controller and the recipient of all funds. A mistyped address takes effect immediately and cannot be undone; `newOwner == address(this)` disables every owner function; a USDC-blocklisted new owner blocks the exits (L-4). **Recommendation:** two-step transfer (`pendingOwner` + `acceptOwnership`).

---

### L-8 — Operator-bounding parameters have unbounded setters and emit no events

**Severity:** Low
**Confidence:** [90] · **Origin:** [phase1: access-control, general] — re-examined and kept
**Location:** `setMaxMakerFeeUnits()` `MamoExit.sol:281-283`; `setMaxOrderLife()` `MamoExit.sol:285-287`; `setFloorBps()` `MamoExit.sol:275-279`

```solidity
    function setMaxMakerFeeUnits(uint32 v) external onlyOwner {
        maxMakerFeeUnits = v;
    }
```

`maxMakerFeeUnits` accepts values above `FEE_UNITS` (100%); `maxOrderLife` accepts ≈136 years, and `0` silently disables `approveMakerOrder`; neither emits an event, so monitoring cannot see the operator's envelope being widened. `setFloorBps(0)` removes the floor. No attacker path — these are owner mistakes waiting to happen. **Recommendation:** bound and emit (`require(v <= 5_000)`, `require(v != 0 && v <= 7 days)`), and consider a non-zero minimum floor.

---

### L-9 — `got` counts any USDC that reaches the contract during the router call

**Severity:** Low
**Confidence:** [55] · **Origin:** [both] — phase 1: general, defi-amm; phase 2: agent 7 (lead)
**Location:** `sellViaRouter()` `MamoExit.sol:147`, `MamoExit.sol:157`

```solidity
        uint256 got = USDC.balanceOf(address(this)) - u0;
```

The operator-chosen executor runs arbitrary code inside the call. Any USDC already owed to MamoExit that a third party can push to it would be counted as sale proceeds, so the buyer pays `minRequired − X`. In-scope inflows were checked and are safe (DSLO fills pay the owner; `redeemAvailable` is locked out; `flushUsdc` only lowers the balance).

On-chain check at audit time: Moonwell's reward distributor (`0xe9005b078701e2A0948D2EaC43010D35870Ad9d2`) has an emission config for the mUSDC market whose emission token is USDC, and the comptroller's `claimReward(address holder)` is callable by anyone. That config's end time (1733781600, December 2024) has passed, so no USDC rewards accrue to a new holder today — **there is no live path**; this becomes exploitable for the reward amount only if USDC emissions are restarted. Hence Low and latent.

**Recommendation.** Claim external entitlements before the `u0` snapshot, or have the router deliver to a dedicated receiver so only swap output is measured.

---

## Informational

### I-1 — Dust sales pass the floor with zero proceeds

**Severity:** Informational · **Origin:** [both] · **Location:** `sellViaRouter()` `MamoExit.sol:159-161`; `approveMakerOrder()` `MamoExit.sol:210-211`

`uint256 claim = spent * rate / 1e18;` rounds down before the floor is applied. With rate ≈ 2.48e14, any `spent` below ≈4,032 units gives `claim = 0` and `minRequired = 0`, and `got = 0` passes (only `spent == 0` is rejected). Loss is under 1 micro-USDC per call, far below gas; draining the position would take ≈1e11 transactions. Fix: compare in one step (`got * 1e18 * BPS >= spent * rate * floorBps`) or require `claim != 0`.

### I-2 — `_approve` / `_safeTransfer` have no code-existence check

**Severity:** Informational · **Origin:** [phase1] · **Location:** `MamoExit.sol:318-326`

A low-level call to an address without code returns success with empty returndata. Unreachable for the hard-coded tokens; affects only the owner's `withdrawToken` with a mistyped token (succeeds silently). Add `require(token.code.length != 0)` or use SafeERC20.

### I-3 — `claimOf` / `totalClaim` use `exchangeRateStored`

**Severity:** Informational · **Origin:** [phase1] · **Location:** `MamoExit.sol:128-135`

The stored rate lags in an inactive market while enforcement uses `exchangeRateCurrent()`. Automation that prices from these views understates the claim; orders quoted exactly at the floor then revert. Simulate `exchangeRateCurrent()` via `eth_call` instead.

### I-4 — `redeemAvailable` notes

**Severity:** Informational · **Origin:** [phase1] · **Location:** `MamoExit.sol:253-264`

Mechanics verified sound: never requests more than `cash` or the claim; non-zero codes revert; a forced redeem pays par and proceeds go to the owner; `getCash` before accrual is harmless. Residual notes: `Redeemed(redeemed)` logs the requested amount, not the measured USDC delta; up to ≈4,000 mUSDC units of dust can remain unredeemable (recoverable via `withdrawToken`); no minimum amount, so dust cash yields dust redeems (keeper economics only).

### I-5 — Unguarded helpers are callable during the router call

**Severity:** Informational · **Origin:** [both] · **Location:** `flushUsdc()` `MamoExit.sol:245-247`; `revokeAllMakerOrders()` `MamoExit.sol:233`; checks at `MamoExit.sol:154-157`

`flushUsdc`, `revokeAllMakerOrders` and the owner functions carry no `nonReentrant`. Code inside a route can call `flushUsdc` (then `got` is 0, or the subtraction at `MamoExit.sol:157` panics if `u0 > 0`), donate mUSDC (`Overspent`), or fill one of the contract's own DSLO orders (raises `spent`, USDC goes to the owner). Every variant fails closed. Optionally make `flushUsdc` respect the lock and return a typed error.

### I-6 — Deployment hygiene

**Severity:** Informational · **Origin:** [phase1] · **Location:** `MamoExit.sol:57-60`, `MamoExit.sol:110-121`; `foundry.toml`

`evm_version` is not pinned (bytecode depends on the installed Foundry default); the constructor does not assert `block.chainid == 8453` or that the four constants have code. `foundry.toml` sets `ffi = true` with read-write fs permissions for the fork tests — do not run the test suite on a machine holding the owner or operator key.

### I-7 — Test gaps

**Severity:** Informational · **Origin:** [phase 0a] · **Location:** `test/MamoExit.t.sol` (context)

13 fork tests, no unit, fuzz or invariant tests. Missing cases that would have caught M-1, M-2 and M-5: a fill after expiry of a partially filled order; `revokeAllMakerOrders` followed by a new approval and a fill of the old order; a fill after `transferOwnership`; an accepted fee-carrying order; a taker-asset-fee order.

---

## Checked and found sound

- **EIP-1271 digest binding.** The only writer of non-zero `makerOrderExpiry` entries stores the hash DSLO itself computes (`hashOrder`, EIP-712 under DSLO's domain, covering all 15 order fields). The operator cannot choose the digest; no reuse by USDC permit, Permit2 or the router's permit path is possible without a hash collision.
- **`feeConfig` parsing** (`MamoExit.sol:201-203`) matches DSLO exactly: recipient = low 160 bits, units = `uint32(>> 160)`, taker flag = `>> 192 != 0`. A taker-asset fee is paid by the taker on top; the receiver still gets the full `takingAmount`.
- **Getter binding and rounding.** `getMakerAmount` floors and `getTakerAmount` ceils, both in the maker's favour; empty getters force exact full fills.
- **Router allowance.** Exactly `mIn`, zeroed after the call; a failed call reverts everything. `Overspent` bounds total mUSDC outflow during the call, including DSLO pulls.
- **Reentrancy.** The four guarded functions cannot be re-entered; a DSLO fill inside the router call only tightens the floor check.
- **Compound-style codes.** `redeemUnderlying`'s non-zero return reverts with `RedeemFailed`.
- **Stuck funds.** `withdrawToken` and `execute` stay available to the owner in every failure mode examined.

## Access-Control Inventory

| Function | Guard | Caller | State written | Moves value | nonReentrant |
|---|---|---|---|---|---|
| `constructor` | `_owner != 0`, `_floorBps <= BPS` | deployer | owner, operator, floorBps, maxMakerFeeUnits, maxOrderLife | no | — |
| `sellViaRouter` | `onlyAuthorized` | owner / operator | mUSDC allowance→router (`mIn` then 0) | router call; all USDC → owner | yes |
| `approveMakerOrder` | `onlyAuthorized` | owner / operator | `makerOrderExpiry[hash]`; mUSDC allowance→DSLO = max | enables DSLO pulls | yes |
| `revokeMakerOrder` | `onlyAuthorized` | owner / operator | `makerOrderExpiry[h] = 0`; DSLO cancel (try/catch) | no | yes |
| `revokeAllMakerOrders` | `onlyAuthorized` | owner / operator | mUSDC allowance→DSLO = 0 | no | no |
| `isValidSignature` (view) | none | anyone (DSLO) | — | no | no |
| `flushUsdc` | none | anyone | — | all USDC → owner | no |
| `redeemAvailable` | none | anyone | — | redeem; all USDC → owner | yes |
| `setOperator` | `onlyOwner` | owner | operator | no | no |
| `setFloorBps` | `onlyOwner`, `<= BPS` | owner | floorBps | no | no |
| `setMaxMakerFeeUnits` | `onlyOwner` | owner | maxMakerFeeUnits | no | no |
| `setMaxOrderLife` | `onlyOwner` | owner | maxOrderLife | no | no |
| `transferOwnership` | `onlyOwner`, `!= 0` | owner | owner (one step) | no | no |
| `withdrawToken` | `onlyOwner` | owner | — | any token → any address | no |
| `execute` | `onlyOwner` | owner | — | arbitrary call | no |
| `receive` | none | anyone | ETH balance | ETH in | no |
| `claimOf`, `totalClaim` (views) | none | anyone | — | no | no |

**Roles.** `owner`: set in the constructor, one-step transfer, no renounce; unlocks everything. `operator`: set in the constructor (may be zero), replaced by `setOperator`; unlocks the four `onlyAuthorized` functions. After any role or parameter change, existing `makerOrderExpiry` entries and the DSLO allowance are unchanged (M-5).

**Coverage of entrypoints.** `sellViaRouter` → M-3, M-4, L-2, L-9, I-1, I-5. `approveMakerOrder` → M-1, M-2, M-3, M-5, L-1, L-3, L-6. `revokeMakerOrder` → L-6. `revokeAllMakerOrders` → M-2. `isValidSignature` → M-1. `flushUsdc` → I-5, L-4. `redeemAvailable` → M-4, L-4, L-5, I-4. `setOperator` → M-5. `setFloorBps` → M-5, L-8. `setMaxMakerFeeUnits`, `setMaxOrderLife` → L-8, L-1. `transferOwnership` → M-5, L-7. `withdrawToken` → I-2 (owner power by design). `execute` → examined, no issue beyond trusted-owner power. `receive` → examined, no issue (ETH recoverable via `execute`).

## Threat Model

| # | Actor | Can reach | Could gain | Result |
|---|---|---|---|---|
| T1 | Compromised operator | `sellViaRouter` with arbitrary calldata | redirect mUSDC value | addressed by M-3 (bounded by floor; nothing below it) |
| T2 | Compromised operator | repeated / dust `sellViaRouter` | below-floor through rounding | invariant holds except dust — I-1 |
| T3 | Compromised operator | `approveMakerOrder` fields | below-floor fill, uncapped fee, non-owner proceeds | addressed by M-1, M-3, L-3 |
| T4 | Compromised operator | revocation functions | block the owner's orders | addressed by L-6 (availability only) |
| T5 | DSLO taker | fill after expiry / revoke / floor or rate change | mUSDC at an old price | addressed by M-1, M-2, M-5, L-1 |
| T6 | DSLO taker | partial fills and rounding | price below `taking/making` | invariant holds — getters floor/ceil in the maker's favour |
| T7 | Former operator / former owner | earlier-approved orders | fills on old terms, proceeds to old receiver | addressed by M-1, M-2, M-5 |
| T8 | Any caller | `redeemAvailable` | forced redeem at a loss | invariant holds — redeem pays par to the owner; notes in I-4 |
| T9 | Executor / pool in route | unguarded functions and DSLO fills during the router call | distort balance deltas | invariant holds — every variant tightens or reverts (I-5); external USDC inflow latent (L-9) |
| T10 | Any contract | `isValidSignature` in another context | reuse the EIP-1271 answer | invariant holds — digest is DSLO-domain bound |
| T11 | Executor / pool / token | reentry during the router call | re-enter a guarded path | invariant holds — `_lock` |
| T12 | Moonwell / USDC | rate, codes, upgrade, blocklist, pause | stuck funds, moved floor | addressed by L-4, L-5 |
| T13 | MEV searcher | sandwich `sellViaRouter` | push execution to the floor | addressed by L-2 |
| T14 | Owner (trusted) | `withdrawToken`, `execute`, setters, one-step transfer | everything, by design | addressed by L-7, L-8 (mistake-proofing only) |

## Invariant Verification

Inferred invariants from the mechanical pre-scan, each answered.

| ID | Property | On-chain (pre-scan) | Verdict |
|---|---|---|---|
| I-1 | `floorBps ∈ [0, 10_000]` | Yes | holds — both writers guard it |
| I-2 | `maxMakerFeeUnits <= FEE_UNITS`; `maxOrderLife` bounded | No | violated → L-8 |
| I-3 | One `sellViaRouter` call: mUSDC out `∈ (0, mIn]`, USDC in ≥ floor | Yes | holds (dust rounding noted in I-1) |
| I-4 | The USDC counted as `got` is the whole economic output of the sale | No | violated → M-3 |
| I-5 | After a sale or redeem the contract's USDC balance is zero and went to `owner` | Yes | holds |
| I-6 | An approved order is fillable only while `now <= makerOrderExpiry[hash]` | No | violated → M-1 |
| I-7 | Every fill pays at least the floor of the claim at fill time, under the current floor | No | violated → M-5, L-1 |
| I-8 | A revoked order stays unfillable | No | violated → M-2 |
| I-9 | Maker-order proceeds always go to the current `owner` | No | violated → M-5 |
| I-10 | The router holds no mUSDC allowance outside `sellViaRouter` | Yes | holds |
| E-1 | No mUSDC leaves below `floorBps` of its claim on any operator-reachable path | No | violated → M-1, M-2 (router path holds; maker path does not; M-4 for par-redeemable mUSDC) |
| E-2 | Every unit of value obtained for the mUSDC reaches the current `owner` | No | violated → M-3, M-5 |

## Suggested fix order

1. M-1 + M-2 + M-5 together: one predicate that makes DSLO consult the contract (or a timestamp + nonce predicate) on every fill, an epoch bumped by `revokeAllMakerOrders` / `setOperator` / `transferOwnership` / floor raises, and no shared unlimited allowance.
2. M-3: require `allowedSender == 0`, restrict `feeConfig`, add an operator volume cap and a pause.
3. M-4: redeem before selling; make orders conditional on no cash.
4. L-1 to L-9 as hardening; add the tests in I-7.

---

*This review was performed by an AI audit pipeline (3 context agents, 8 checklist agents, 12 blind attack agents, one reconciliation pass). AI analysis cannot verify the complete absence of vulnerabilities and no guarantee of security is given. A human review, a fix-review round on the changed code, and on-chain monitoring of `MakerOrderApproved` events are recommended.*
