# MamoExit — Security Audit Report (round 2, fix review)

**LeftClaw job:** 1330 · **Date:** 2026-12-20 · **Method:** deep-audit v3 (x-ray pre-scan → context → ethskills breadth → blind pashov V4 depth → reconciliation + coverage gate)
**Model:** every sub-agent ran on **Claude Opus 5.5** (`opus`). That is phase 0 context, phase 1 checklists and phase 2 attack agents. Fable capacity was unavailable for this run, so the phase-0/1 default of `fable` was replaced by `opus`. The orchestrator also ran on Opus 5.5.

## Audit target

- **Repo:** https://github.com/mykclawd/mamo-exit at commit `9a98fe2d63e39af69cbde6161b8517f2572f87e9`. This is the commit the job pinned. `git ls-remote` shows it is reachable as the parent of `main` (`2e00f48`, which only adds the round-2 description).
- **In scope:** `src/MamoExit.sol`, 566 lines, 418 nSLOC, Solidity 0.8.28, Base mainnet (chain id 8453).
- **Context only (not audited):** `test/MamoExit.t.sol` (24 fork tests), `scripts/kyber_build.py`, `audits/round1-report-job1329.md`.
- **Round 1 reference:** LeftClaw job 1329 on commit `dc31d07be62148f62f40de9344a812263f212254`. That commit is no longer an ancestor of `main` because history was rewritten, but the remote still serves it. It was fetched and diffed for the fix review.
- **External contracts read to check MamoExit's assumptions.** Verified source came from Sourcify, chain 8453. These contracts were not audited.
  - KyberSwap DSLOProtocol `0xcab2FA2eeab7065B45CBcF6E3936dDE2506b4f6C`
  - KyberSwap MetaAggregationRouterV2 `0x6131B5fae19EA4f9D964eAc0408E4408b66337b5`
  - Moonwell mUSDC `0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22`. Its implementation source was not read. Its live state was read with `cast` (see "On-chain facts").
- **Not done:** no tests, builds or target code were executed (audit policy). Coverage metrics are unavailable for that reason.
- **Independence:** this is a fresh, independent engagement. Every finding below comes from this job's own phase 0 map and phase 1 and phase 2 agents. The round-1 report was used only to build the fix-verification table, and the phase-2 agents never saw it.

**Severity counts:** 0 Critical · 0 High · 2 Medium · 5 Low · 9 Informational

## Summary

Round 2 fixes most of round 1. The DSLO predicate callback (`orderLive`) works as designed: DSLO evaluates it on every fill, before any transfer. Epoch bumps permanently kill old orders, even after the allowance is re-armed. Order fields are fully pinned. The router path now checks a deadline, `minUsdcOut`, the floor, a daily cap and decoded route fields. We found no path that sells below the floor through the router, that pays proceeds to anyone but the current owner, or that fills an unapproved or revoked order.

The weak point is the new **"no sale while Moonwell has cash"** guard, `getCash() != 0` in `orderLive`. It fails in two opposite directions:

1. **It is too easy to trip (M-2).** Any USDC dust in the market (1 wei is enough) switches off every maker fill and every new listing. On the audit date the live market held 10,000 units (0.01 USDC) of cash, so as deployed the maker path would not fill until someone redeems the dust. An attacker can keep it switched off at negligible cost.
2. **It is too easy to defeat (M-1).** The guard reads cash once, at predicate time, inside the taker's own transaction. Any taker who can move cash can bypass it: it empties the cash before the fill, then restores it in DSLO's `limitOrderCall` callback, then redeems the mUSDC it just bought at par. A taker who already holds mUSDC needs no borrowing to do this. The taker keeps `(1 − floor)` of the filled claim, which is exactly the loss the guard was meant to prevent.

Two smaller gaps:

- **Router flags (L-1).** `_checkRoute` does not constrain `desc.flags`. With `_SIMPLE_SWAP` (0x20) set, the router ignores `srcReceivers` and sends mUSDC to arbitrary `firstPools`, so the "one allowlisted executor" control is not enforced. The floor and the cap still bound the loss.
- **Stale rate (L-2).** The fill-time floor uses `exchangeRateStored`.

**Reconciliation summary.** Overlap (both phases): 11 · Phase-1-only: 5 · Phase-2-only: 0 · Re-examined leads kept: 5, demoted: 1 (`_redeemAvailable` redeemTokens-zero premise rejected, see I-8) · Coverage holes closed: 0 · Invariants: 17 answered (11 hold, 6 violated, 0 unverified). Reporting floor: Low and above are findings; Informational items are listed separately. Nothing at Low or above fell below confidence 50, so there is no separate Leads section.
`Completeness: 7 unique (Contract, function) in phase-2 raw output, 7 covered; all 15 deduplicated phase-1 rows covered.`
`Coverage: 20 entrypoints, 20 addressed. 15 threat rows, 15 answered. 17 inferred invariants, 17 answered. Holes closed this pass: 0.`

**Pipeline that ran.** The orchestrator did phase 0a, the x-ray pre-scan. Phase 0 had 3 context agents. Phase 1 had 8 checklist agents in waves of 3: general, precision-math, erc20, defi-amm, defi-lending, signatures, access-control, and dos + chain-specific. In phase 2, 12 of 12 blind attack agents returned in waves of 3, one pass, with no respawns: math-precision, access-control, economic-security, execution-trace, invariant, periphery, first-principles, asymmetry, boundary, numerical-gap, trust-gap, flow-gap. In total, 23 sub-agents ran. Confidence `[N]` says how sure we are that the issue is real. Severity says what it costs if it is.

### On-chain facts used (Base, read with `cast` at audit time)

| Read | Value | Used in |
|---|---|---|
| `mUSDC.getCash()` | 10,000 (0.01 USDC) | M-2: the dust condition is live now |
| `Comptroller.borrowCaps(mUSDC)` | 1 (new borrows revert) | M-1: the borrow variant is blocked today; the redeem/mint variant is not |
| `Comptroller.borrowGuardianPaused / mintGuardianPaused(mUSDC)` | false / false | M-1: the mint-back step works |
| `supplyRatePerTimestamp` | 4.967e9 (≈ 15.7 % APR) | L-2 magnitude |
| `now − accrualBlockTimestamp` | 1,932 s | L-2 magnitude |
| `exchangeRateStored` | 2.48e14 | unit checks (1 USDC unit ≈ 4,032 mUSDC units) |

---

## Fix verification (round 1 → round 2)

| Round 1 | Claimed fix | Verdict | Evidence |
|---|---|---|---|
| M-1 expiry/revocation only on first fill | predicate `DSLO.eq(1, this, orderLive(salt))` on every fill | **Fixed** | `MamoExit.sol:336` pins the predicate. DSLO `fillOrderTo` runs `checkPredicate` on every fill when `predicate.length > 0`. `orderLive` (`:237-246`) checks existence, pause, epoch and expiry. Test `test_maker_partialFillThenExpiryStopsRemainder`. |
| M-2 revokeAll undone by next approval | epoch, bumped by revokeAll / setOperator / acceptOwnership | **Fixed** | `_bumpEpoch` `:544-550`; `orderLive` `m.epoch != orderEpoch` `:239`. Re-arming the max allowance at `:376` cannot revive an older epoch. |
| M-3 operator counterparty / fees | public orders, fee rules, decoded router path, executor allowlist, daily cap, pause | **Partially fixed** | Order side fixed (`:329`, `:350-356`). Router side: `flags` is not checked, so simple mode bypasses the `srcReceivers`/allowlist checks (**L-1**). The cap applies per UTC day (**L-5**). |
| M-4 sale below par while cash exists | redeem before router sale; orders fill only while `getCash()==0` | **Partially fixed** | The router path is fixed (`:271`). The maker-path guard can be defeated within one transaction (**M-1**) and is tripped by dust (**M-2**). |
| M-5 orders survive owner / floor / operator changes | epoch bump on ownership and operator change; floor re-read on each fill | **Fixed** | `:461`, `:510`, `:244`. The fill-time floor uses the stored rate (**L-2**). |
| L-1 floor frozen at approval rate | re-check at current stored rate | **Partially fixed** | Re-checked, but at `exchangeRateStored` (**L-2**). |
| L-2 no deadline / minOut | `minUsdcOut`, `deadline` | **Fixed** | `:270`, `:290`. |
| L-3 maker-fee model | fee inside makingAmount | **Fixed** | `:348-361` matches DSLO's maker-fee branch. |
| L-4 payout push fatal | non-fatal in `redeemAvailable` | **Fixed** | `:432-436`. `sellViaRouter` still uses the strict payout (I-5). |
| L-6 revoke of unknown orders / dead hashes | known order required; `remainingRaw == 0` at approval | **Fixed** | `:384`, `:365`. |
| L-7 one-step ownership | two-step | **Fixed** | `:499-511`. No way to cancel a pending transfer (I-3). |
| L-8 unbounded setters, no events | bounds and events | **Fixed** | `:465-496`. `opDailyCap`, `kyberFeeRecipient` and `floorBps = 0` stay unbounded; these are owner choices. |
| I-1 dust sales pass floor | reject zero claim or zero proceeds | **Fixed** | `:291`, `:361`. |
| I-2 no code check | `withdrawToken` requires code | **Fixed** | `:515`. |
| L-5, L-9, I-3, I-4, I-6, I-7 | not changed (documented) | Acknowledged | `foundry.toml` still sets `ffi = true` (I-9). |
| I-5 unguarded `flushUsdc` | listed as not changed | **Actually fixed** | `flushUsdc` is now `nonReentrant` (`:406`). |

---

## Findings

### M-1 — A taker can empty Moonwell cash for one fill, buy mUSDC at the floor, and redeem it at par

**Severity:** Medium
**Confidence:** [75] · **Origin:** [both]. Phase 1: defi-lending, defi-amm, general. Phase 2: agents 4, 5, 7, 8, 9, 10, 11, 12 (findings) and 6 (lead).
**Location:** `orderLive()` `MamoExit.sol:240-241`; the guarantee is stated at `MamoExit.sol:11-12`.

```solidity
        // If Moonwell has cash, mUSDC is redeemable at par: never sell it below par then.
        if (MUSDC.getCash() != 0) return 0;
```

DSLO reads this once per fill, inside `checkPredicate`. That happens before the amounts are computed, before `_remaining` is written, before the maker→taker transfer and before the taker's `limitOrderCall` callback. After the predicate, nothing in MamoExit runs again. The whole fill transaction is controlled by the taker, so the taker controls what `getCash()` returns at that one moment.

**Exploit path (no borrowing needed; walked against the verified DSLO source).**
Setup: `floorBps = 9000`. A live public order sells mUSDC with a claim of 100,000 USDC for `takingAmount = 90,000`. A borrower repays, which leaves Moonwell cash `C = 100,000`. The attacker T is any mUSDC holder with a claim of at least 100,000. This market is stuck, so such holders exist. T obtains a Kyber op-signature for the order hash in advance; it binds only `(orderHash, opExpireTime)`.

1. T calls `mUSDC.redeemUnderlying(100,000e6)` on its own position. T gains 100,000 USDC and `getCash()` becomes 0.
2. T calls `DSLO.fillOrderTo(order, takingAmount = 90,000e6, callbackData ≠ "")`. `orderLive` returns 1: cash is 0, and `90,000·1e4 ≥ 100,000·9000`. DSLO sends the order's mUSDC to T.
3. Inside `limitOrderCall`, T calls `mUSDC.mint(100,000e6)`, which restores T's own position and sets cash back to 100,000. T then calls `redeemUnderlying(100,000e6)` against the mUSDC it just bought, which pays T 100,000 USDC.
4. DSLO pulls 90,000 USDC from T and pays it to the owner.

T ends with the same mUSDC position plus about 10,000 USDC. The owner received 90,000 for a claim that par redemption would have paid 100,000 out of cash that existed before and after the transaction. Any keeper could have collected that cash with the permissionless `redeemAvailable()`. Loss per event is `(1 − floorBps/10⁴) × min(C, remaining making)`. The attacker is an outside taker, not the operator, so this loss falls outside the documented "floor × daily cap" compromise budget.

A second variant works the same way: flash-borrow collateral, borrow all the cash, fill, repay, redeem (agents 4, 5, 8-12). On the audit date it is blocked by Moonwell's `borrowCaps(mUSDC) = 1`, but governance can lift that cap.

**Why Medium and not High.** The owner never receives less than the floor it set. The loss is measured against par cash that appears only on a repayment or liquidation. It requires a live order at the moment cash appears, plus Kyber's op-signer co-signature, which public takers get through the normal API. The fix intent behind round-1 M-4 does not hold on-chain.

**Recommendation.**

Option A — restrict: no fill in a block that touched the market (phase 2 fix, kept verbatim):

```diff
+    function accrualBlockTimestamp() external view returns (uint256); // IMToken
 ...
         if (MUSDC.getCash() != 0) return 0;
+        // borrow, repay, mint and redeem all accrue first; refuse fills in a block that touched the market
+        if (MUSDC.accrualBlockTimestamp() == block.timestamp) return 0;
```

Every step of both variants (redeem, mint, borrow, repay) accrues first, so it sets `accrualBlockTimestamp` to the current block. A fill can then only happen in a block where nobody touched the market before it. The cost is that honest fills in a block where someone else touched mUSDC first also fail and must retry. **Do not combine this with L-2 Option A, which requires the opposite.** Use L-2 Option B with it.

Option B — restrict: only a trusted filler (phase 2 fix, kept verbatim):

```diff
-        if (o.allowedSender != address(0)) revert BadOrder("allowedSender");
+        if (o.allowedSender != trustedFiller) revert BadOrder("allowedSender"); // filler re-checks getCash() after the fill
```

In both cases, change the NatSpec at `:11-12` to say that the cash check is point-in-time. Keep maker-order floors near par, and keep `maxOrderLife` short.

---

### M-2 — Any sender can switch off every maker fill and listing with one wei of USDC; the market holds dust cash today

**Severity:** Medium
**Confidence:** [85] · **Origin:** [both]. Phase 1: dos (Medium), precision-math, erc20, defi-lending, defi-amm (Low), general (Info). Phase 2: agents 3 and 6 (findings) and 1, 4, 5, 7, 9, 10, 11, 12 (leads).
**Location:** `orderLive()` `MamoExit.sol:241`; `approveMakerOrder()` `MamoExit.sol:358`; through `orderLive`, also `isValidSignature()` `MamoExit.sol:402`.

```solidity
        if (MUSDC.getCash() != 0) return 0;
 ...
        if (MUSDC.getCash() != 0) revert BadOrder("cashAvailable");
```

The test is against exact zero. In a Compound-v2-style market, `getCash()` is the market's USDC balance, so any transfer of USDC into the market makes it non-zero. 1 unit of USDC is worth nothing to redeem, yet it switches off the whole maker exit:

- every DSLO fill reverts with `LOP: predicate returned false` (first fills revert with `LOP: bad signature`);
- `approveMakerOrder` reverts.

Nothing inside the fill can clear the dust, because `orderLive` is a view under staticcall. `approveMakerOrder` also does not redeem first, unlike `sellViaRouter` at `:271`.

**State on the audit date:** `getCash()` = 10,000 units (0.01 USDC). As deployed, every order would fail its predicate until someone calls `redeemAvailable()`. Dust also comes back naturally in a stuck market, from repayments and rounding.

**Griefing path.** An attacker (for example, another stuck mUSDC holder whose own asks compete with MamoExit's) sends `USDC.transfer(mUSDC, 1)`. A keeper clears it with `redeemAvailable()`, which costs about 150k gas against the attacker's ~40k plus 1e-6 USDC. The attacker repeats every block. Standard Kyber takers do not bundle `redeemAvailable` with their fill. Maker exits stay closed for as long as the attacker pays. No funds are lost; the router path still works, but see L-3.

**Why Medium.** Exit path 2, the fix for round-1 M-4, is non-functional in the current live state, and an unprivileged party can keep it non-functional at negligible cost.

**Recommendation** (phase 2 fix, kept verbatim):

```diff
+    uint256 public cashDust = 1e6; // owner-settable; cash at or below this is not worth a redeem
 ...
-        if (MUSDC.getCash() != 0) return 0;
+        if (MUSDC.getCash() > cashDust) return 0;
 ...
-        if (MUSDC.getCash() != 0) revert BadOrder("cashAvailable");
+        _redeemAvailable(false);
+        if (MUSDC.getCash() > cashDust) revert BadOrder("cashAvailable");
```

A dust threshold only reduces M-1, by at most `cashDust`. It does not fix it.

---

### L-1 — `_checkRoute` ignores `desc.flags`; with `_SIMPLE_SWAP` the router sends mUSDC to arbitrary addresses and skips the executor allowlist

**Severity:** Low
**Confidence:** [75] · **Origin:** [both]. Phase 1: general (Medium), defi-amm (Low). Phase 2: agents 2, 4, 5, 6, 7, 12 (findings) and 1, 3, 9, 10 (leads).
**Location:** `_checkRoute()` `MamoExit.sol:298-310`. The guarantee is stated at `MamoExit.sol:13-14` and `:260-261`.

```solidity
        if (d.srcReceivers[0] != p.callTarget || d.srcAmounts[0] != mIn || d.amount != mIn) revert BadRoute("amount");
```

The router reads `srcReceivers` only on its normal path. In `MetaAggregationRouterV2.swap`:

```solidity
    if (_flagsChecked(desc.flags, _SIMPLE_SWAP)) {
      return
        swapSimpleMode(IAggregationExecutor(execution.callTarget), desc, execution.targetData, execution.clientData);
    }
```

`swapSimpleMode` → `_swapMultiSequencesWithSimpleMode` decodes `targetData` as `SimpleSwapData` and runs `_doTransferERC20(tokenIn, msg.sender, swapData.firstPools[i], swapData.firstSwapAmounts[i])`. Here `msg.sender` is MamoExit, and `firstPools` holds any addresses the operator writes into the unchecked `targetData`.

**Path.** The operator submits `flags = 0x20`, `srcReceivers = [allowlistedExecutor]`, `srcAmounts = [mIn]`, `amount = mIn` and `targetData = SimpleSwapData{firstPools: [operatorEOA], firstSwapAmounts: [mIn], …}`. Every check at `:299-309` passes. The router moves `mIn` mUSDC from MamoExit straight to `operatorEOA`; the allowlisted executor only receives `swapSingleSequence` / `finalTransactionProcessing` calls.

**Why Low.** `Overspent` (`:284`), the balance-delta floor (`:286-291`) and `_useCap` (`:292`) still hold. The operator must still return ≥ floor × claim, and the loss stays inside the documented "floor × daily cap" residual: in normal mode, `targetData` already lets the operator pick pools. The defect is that a control the client added as a round-1 fix, and relies on in its NatSpec, does not exist on-chain. The other unchecked flags (`_FEE_ON_DST`, `_PARTIAL_FILL`, `_REQUIRES_EXTRA_ETH`, …) were traced and are harmless with fees forced empty and value 0. `test_sell_rejectsOperatorExecutorAndSrcReceiver` does not cover flags.

**Recommendation** (phase 2 fix, kept verbatim):

```diff
+        if (d.flags != 0) revert BadRoute("flags"); // or at least: if (d.flags & 0x20 != 0) revert BadRoute("simpleMode");
         if (d.permit.length != 0) revert BadRoute("permit");
```

Check that the Kyber API's normal-mode calldata for this pair uses `flags == 0` (or allowlist the exact value it emits), and add a test with `flags = 0x20`.

---

### L-2 — The fill-time floor uses `exchangeRateStored`, so fills can settle below the floor by unaccrued interest

**Severity:** Low
**Confidence:** [75] · **Origin:** [both]. Phase 1: precision-math (Medium), erc20, general, defi-lending, defi-amm (Low), chain-specific (Info). Phase 2: agents 3, 10, 11 (findings) and 1, 4, 5, 6, 7, 9, 12 (leads).
**Location:** `orderLive()` `MamoExit.sol:242-244`.

```solidity
        // Floor re-checked against the current rate and current floor.
        uint256 claim = uint256(m.making) * MUSDC.exchangeRateStored() / 1e18;
        if (uint256(m.taking) * BPS < claim * floorBps) return 0;
```

The comment says "current rate", but the code reads the stored rate, which leaves out interest since the last `accrueInterest`. `orderLive` cannot call `exchangeRateCurrent` because it runs under DSLO's staticcall. Approval (`:359`) and router sales (`:274`) use the current rate, so only the maker fill path is weaker. NatSpec `:9-10` promises the floor "on every fill". A taker picks the moment and never accrues.

**Magnitude.** Shortfall ≈ supply APR × staleness. At live values (15.7% APR, accrual 32 minutes old) that is about 0.001%, which is dust. In an idle market it grows with the gap. For example, 24 h without any accrual at 15.7% APR gives about 0.043%, or about 430 USDC on a 1,000,000 USDC claim. Each fill is bounded by the gap, so the loss does not compound. Hence Low.

**Recommendation.**

Option A — validate: require a fresh rate (phase 2 fix, kept verbatim):

```diff
+        if (MUSDC.accrualBlockTimestamp() != block.timestamp) return 0; // taker must accrue in the same tx
         uint256 claim = uint256(m.making) * MUSDC.exchangeRateStored() / 1e18;
```

Option B — allow-and-handle: project the rate in the view (phase 2 fix, kept verbatim):

```diff
-        uint256 claim = uint256(m.making) * MUSDC.exchangeRateStored() / 1e18;
+        uint256 claim = uint256(m.making) * _rateNow() / 1e18; // view accrual from borrowRatePerTimestamp, totals, reserveFactor
```

**Option A conflicts with M-1 Option A**: one requires a same-block accrual and the other forbids it. If you adopt M-1 Option A, use Option B here. At a minimum, fix the comment at `:242`.

---

### L-3 — `sellViaRouter`'s mandatory redeem-first step can block router sales

**Severity:** Low
**Confidence:** [65] · **Origin:** [phase1: dos, defi-lending]; phase 2: agent 8 (lead, premise corrected). Re-examined and kept.
**Location:** `sellViaRouter()` `MamoExit.sol:271-272`; `_redeemAvailable()` `MamoExit.sol:420-428`; `_checkRoute()` `MamoExit.sol:306`.

```solidity
        _redeemAvailable(true);
        _checkRoute(mIn, routerData);
```

There are two mechanisms, with the same fix site:

1. **A full-balance quote breaks on any cash.** The route pins `amount == srcAmounts[0] == mIn`, and the operator fixed `mIn` off-chain. If any cash appears between quoting and execution, `_redeemAvailable` burns mUSDC first. A dust donation is enough: about 4,032 units per USDC unit at today's rate. The balance then drops below `mIn`, and the router's transfer of `mIn` reverts with `CallFailed`. Combined with M-2, a griefer can make "sell everything" calls fail repeatedly. Partial sales well below the balance are unaffected.
2. **Moonwell failure while cash exists halts both operator exits.** A non-zero `redeemUnderlying` code reverts with `RedeemFailed`, and an `exchangeRateCurrent` revert also stops the sale. While cash > 0 the maker path is also off (M-2), so the operator has no exit until the owner uses `withdrawToken`/`execute`. This needs a Moonwell-side failure that the audit could not reproduce (implementation not read). Phase 2 agent 8 proposed a "redeemTokens == 0" revert for dust. That premise is **rejected**: 1 wei USDC needs about 4,032 mUSDC units at the 2.48e14 rate, not 0.

**Recommendation.** After the redeem, fail early with a clear error so automation can rebuild the route: `if (MUSDC.balanceOf(address(this)) < mIn) revert BadParam();`. Skip the redeem when `cash <= cashDust` (see M-2). Consider a non-fatal redeem on the router path, documenting that a sale may then proceed while cash exists but cannot be redeemed.

---

### L-4 — The operator can permanently destroy orders the owner approved, even while paused

**Severity:** Low
**Confidence:** [80] · **Origin:** [phase1: access-control]; also dos-5. Re-examined and kept.
**Location:** `revokeMakerOrder()` `MamoExit.sol:381-391`; `revokeAllMakerOrders()` `MamoExit.sol:394-396`.

```solidity
    function revokeMakerOrder(IDSLO.Order calldata o) external onlyAuthorized nonReentrant {
        bytes32 h = DSLO.hashOrder(o);
        MakerOrder storage m = makerOrders[o.salt];
        if (m.hash != h) revert BadOrder("unknown");
        m.expiry = 0;
        bool cancelled;
        try DSLO.cancelOrder(o) {
```

Neither function checks who approved the order, and neither is pause-gated. DSLO `cancelOrder` marks the hash filled forever, and the salt can never be reused (`:335`). Owner and operator orders share one epoch, so `revokeAllMakerOrders` from the operator kills the owner's orders too. NatSpec `:13-15` describes the operator's defensive power as a pause that the owner can undo. These actions cannot be undone. Impact is availability only: the owner re-signs with a new salt and rotates the operator. **Recommendation:** record the approver in `MakerOrder` and let the operator revoke only its own orders. Alternatively, make `revokeAllMakerOrders` `onlyOwner`, since the operator already has `pause`. Or document revocation as an operator power.

---

### L-5 — Daily-cap accounting: calendar-day reset, no refunds, counters survive operator rotation

**Severity:** Low
**Confidence:** [80] · **Origin:** [both]. Phase 1: dos-3 (Low), access-control-4, precision-math-2 (Info). Phase 2: agents 3, 6, 11 (leads).
**Location:** `_useCap()` `MamoExit.sol:532-542`; `approveMakerOrder()` `MamoExit.sol:362`; `setOperator()` `MamoExit.sol:459-463`.

```solidity
        uint256 day = block.timestamp / 1 days;
        if (day != opDay) {
            opDay = day;
            opUsedToday = 0;
        }
```

- **2× around midnight.** The reset is per UTC calendar day, so a compromised operator can spend `opDailyCap` at 23:59:59 and again at 00:00:00.
- **Exposure exceeds one day of cap.** Listings stay fillable up to `maxOrderLife` (≤ 30 days), so live listed claim can reach `days × opDailyCap`. The actual loss budget is therefore floor × cap per *listing day*, not per rolling 24 h.
- **No refunds.** A listing is charged its full claim at approval and never refunded on revoke, expiry, epoch bump or a partial fill. An honest operator that re-prices (revoke and re-list) pays twice. A griefer who keeps orders dead (M-2) can make the operator burn its cap.
- **Counters survive rotation.** `setOperator` does not reset the counters, so a replacement operator inherits a used-up day.
- **Rate drift.** The approval-time claim under-counts the claim that is actually delivered at fill time, by the interest accrued while the order was open.

None of these lets the operator exceed the cap within one UTC day. **Recommendation:** document the budget as "per UTC day of listing". Optionally reset `opUsedToday` in `setOperator`, refund unfilled same-day listings on revoke using `DSLO.remainingRaw`, or use a rolling window.

---

## Informational

### I-1 — Tightening fee parameters does not stop live orders

**Severity:** Informational · **Origin:** [both] (access-control-3; agents 6, 8, 11 leads) · **Location:** `setKyberFeeRecipient()` `MamoExit.sol:488-491`, `setMaxMakerFeeUnits()` `MamoExit.sol:471-475`, `orderLive()` `MamoExit.sol:237-246`

`orderLive` re-reads `floorBps` on every fill, but it does not re-read `kyberFeeRecipient`, `maxMakerFeeUnits` or `maxOrderLife`. After a fee-recipient compromise, live orders keep paying up to 1% of making to the old recipient until they expire. Bump the epoch in these setters, or document that `revokeAllMakerOrders()` must follow them.

### I-2 — `unpause` revives every same-epoch order

**Severity:** Informational · **Origin:** [both] (dos-5; agent 8 lead) · **Location:** `pause()` / `unpause()` `MamoExit.sol:445-453`

Pause changes only the flag. After an incident, orders approved by a compromised operator fill again on `unpause` unless the owner also calls `setOperator` or `revokeAllMakerOrders`. They stay inside the floor and the cap. Document this in the incident runbook, or bump the epoch in `pause()`.

### I-3 — Role-setting edge cases

**Severity:** Informational · **Origin:** [phase1: access-control] · **Location:** `setOperator()` `MamoExit.sol:459-463`; `transferOwnership()` / `acceptOwnership()` `MamoExit.sol:499-511`

- `operator == owner` removes the daily cap entirely, because the owner is exempt at `:533`.
- `operator == address(this)` is a latent self-call route through `execute`.
- A pending ownership transfer cannot be cleared to zero. The workaround is `transferOwnership(owner)`.
- The old operator survives an ownership handover.

Reject `owner` and `this` in `setOperator` and the constructor, and add `cancelOwnershipTransfer()`.

### I-4 — `isValidSignature` ignores the signature bytes and the caller

**Severity:** Informational · **Origin:** [phase1: signatures] · **Location:** `isValidSignature()` `MamoExit.sol:399-403`

This is safe today. Only DSLO-domain EIP-712 digests can map to a stored salt, and no other protocol MamoExit touches can produce one. As hardening, add `if (msg.sender != address(DSLO)) return EIP1271_INVALID;`. That holds for direct and batch fills.

### I-5 — USDC blocklist and pause runbook

**Severity:** Informational · **Origin:** [phase1: erc20, dos] · **Location:** `_sendAllUsdcToOwner()` `MamoExit.sol:552-555`; `approveMakerOrder()` `MamoExit.sol:328`

- **Owner blocklisted:** `sellViaRouter`, `flushUsdc` and every DSLO fill revert. `redeemAvailable` defers instead. Recovery is two-step ownership rotation, which bumps the epoch, so orders must be re-listed.
- **MamoExit blocklisted, or USDC paused:** everything except `withdrawToken(MUSDC, …)` halts.

Document this. Optionally use the non-fatal payout in `sellViaRouter` as well.

### I-6 — `withdrawToken` does not validate `to`

**Severity:** Informational · **Origin:** [phase1: erc20] · **Location:** `withdrawToken()` `MamoExit.sol:514-517`

A Compound-v2 mToken accepts a transfer to `address(0)`, so an owner typo burns mUSDC. Add `if (to == address(0) || to == address(this)) revert BadParam();`.

### I-7 — A DSLO fill during the router call counts as spent

**Severity:** Informational · **Origin:** [both] (defi-amm-5; agent 4 lead) · **Location:** `sellViaRouter()` `MamoExit.sol:283-292`

If a route fills one of MamoExit's live orders, that mUSDC is counted in `spent`, and its USDC goes to the owner rather than into `got`. The floor check becomes stricter, which can cause spurious `BelowFloor` reverts, and the claim is charged to the cap twice. No loss.

### I-8 — Rejected lead: dust redeem truncating to zero tokens

**Severity:** Informational · **Origin:** [phase2: agent 8] · **Location:** `_redeemAvailable()` `MamoExit.sol:426-428`

The claim that `redeemUnderlying(dust)` truncates `redeemTokens` to 0 and reverts does not hold. At `exchangeRateStored = 2.48e14`, 1 unit of USDC needs about 4,032 mUSDC units. The real dust effects are covered by M-2 and L-3.

### I-9 — Test and tooling gaps (carried from round 1)

**Severity:** Informational · **Origin:** [phase 0a] · **Location:** `test/MamoExit.t.sol`, `foundry.toml`

The repo has 24 fork tests and no unit, fuzz or invariant tests. There are no tests for router `flags`, dust cash, same-transaction cash manipulation or stored-rate staleness. `foundry.toml` still sets `ffi = true` with read-write fs permissions, so do not run the suite on a machine that holds the owner or operator key. `evm_version` is not pinned.

---

## Checked and found sound

- **Predicate wiring.** `predicateFor` encodes `eq(uint256,address,bytes)` exactly as DSLO decodes it. `checkPredicate` requires a 32-byte result, and a 0 or a revert stops the fill. The predicate runs on every fill, before amounts, `_remaining` and transfers.
- **Order identity.** One salt maps to one order forever (`:335`). A foreign order that carries another salt's predicate cannot get a first fill, because its hash is not in `saltOfHash`. `remainingRaw == 0` at approval blocks re-registering a known hash. Only the maker (MamoExit) can cancel.
- **Epoch and allowance.** Old-epoch orders stay dead after the allowance is re-armed. `uint64` wrap is unreachable.
- **Floor arithmetic.** `taking·BPS < claim·floorBps` is the exact cross-multiplied form of the router's ceil `minRequired`. DSLO getters round in the maker's favour, so every partial fill's price is ≥ the order price. The maker fee comes out of making, so outflow per fill equals making. Units are consistent: mUSDC 8 dp → USDC 6 dp through the 1e18 mantissa.
- **Router path.** The allowance is exactly `mIn` and reset to 0. `Overspent` bounds outflow, and the router only ever pulls from `msg.sender`. Router fee paths are inert with empty fee arrays. The selector and target are fixed, and `permit` is empty.
- **Reentrancy.** Value paths are `nonReentrant`. Functions without the lock that remain callable during the router call are role-gated, and any distortion they cause only tightens the checks.
- **Proceeds.** USDC leaves only to the current `owner`: router sweep, redeem payout, DSLO `receiver == owner` with an epoch bump on owner change. The exceptions are owner-only `withdrawToken` and `execute`.

## Access-Control Inventory

| Function | Guard | Caller | Paused-gated | nonReentrant | Moves value |
|---|---|---|---|---|---|
| `sellViaRouter` | `onlyAuthorized` | owner, operator | yes | yes | mUSDC → router; USDC → owner |
| `approveMakerOrder` | `onlyAuthorized` | owner, operator | yes | yes | enables DSLO pulls (allowance max) |
| `revokeMakerOrder` | `onlyAuthorized` | owner, operator | no | yes | no |
| `revokeAllMakerOrders` | `onlyAuthorized` | owner, operator | no | no | no (epoch++, allowance 0) |
| `pause` | `onlyAuthorized` | owner, operator | — | no | no |
| `flushUsdc` | none | anyone | no | yes | USDC → owner |
| `redeemAvailable` | none | anyone | no | yes | redeem; USDC → owner (non-fatal) |
| `receive` | none | anyone | no | no | ETH in |
| `acceptOwnership` | `msg.sender == pendingOwner` | pendingOwner | no | no | no (epoch++) |
| `unpause` | `onlyOwner` | owner | — | no | no |
| `setOperator` | `onlyOwner` | owner | no | no | no (epoch++) |
| `setFloorBps` / `setMaxMakerFeeUnits` / `setMaxOrderLife` | `onlyOwner` + bounds | owner | no | no | no |
| `setOpDailyCap` / `setKyberFeeRecipient` / `setRouterExecutor` | `onlyOwner` | owner | no | no | no |
| `transferOwnership` | `onlyOwner`, ∉ {0, this} | owner | no | no | no |
| `withdrawToken` | `onlyOwner`, code > 0 | owner | no | no | any token → any address |
| `execute` | `onlyOwner` | owner | no | no | arbitrary call |
| `isValidSignature` (view) | none | DSLO (first fill) | via `orderLive` | — | gates first fill |
| `orderLive` (view) | none | DSLO predicate (every fill) | returns 0 | — | gates every fill |

**Roles.**
- **owner:** set in the constructor, two-step transfer, no renounce. It is exempt from the cap and is the only USDC recipient.
- **operator:** set in the constructor and by `setOperator`, both one-step and unvalidated. It has the five `onlyAuthorized` functions and is capped per UTC day.
- **pendingOwner:** can only call `acceptOwnership`.
- `setOperator` and `acceptOwnership` both bump the epoch.

**Coverage of entrypoints.**
- `sellViaRouter` → L-1, L-3, L-5, I-7
- `approveMakerOrder` → M-2, L-5
- `revokeMakerOrder`, `revokeAllMakerOrders` → L-4
- `pause` / `unpause` → I-2
- `flushUsdc` → I-5 (otherwise sound; now `nonReentrant`)
- `redeemAvailable` → M-1 context, L-3; sound
- `receive` → examined, no issue
- `acceptOwnership`, `transferOwnership` → I-3
- `setOperator` → I-3, L-5
- `setFloorBps` → examined, re-read on every fill; no issue
- `setMaxMakerFeeUnits`, `setKyberFeeRecipient` → I-1
- `setMaxOrderLife` → examined; applies to new orders only (I-1)
- `setOpDailyCap` → L-5
- `setRouterExecutor` → examined; owner power, no issue
- `withdrawToken` → I-6
- `execute` → examined; owner power by design
- `isValidSignature` → I-4
- `orderLive` → M-1, M-2, L-2

## Threat Model

| # | Actor | Can reach | Could gain | Result |
|---|---|---|---|---|
| T1 | Compromised operator | `sellViaRouter` with crafted routerData | mUSDC to chosen addresses | addressed by L-1 (route shape); floor holds |
| T2 | Compromised operator | repeated sells and listings, day boundary | more than the cap | addressed by L-5; per-UTC-day cap holds |
| T3 | Compromised operator | `approveMakerOrder` fields | below-floor fill, fee leak, private fills | invariant holds — all fields pinned; floor re-read on every fill (stored rate: L-2) |
| T4 | Compromised operator | pause, revoke | DoS of owner exits | addressed by L-4 |
| T5 | DSLO taker | fill timing vs Moonwell accrual | below current-claim floor | addressed by L-2 |
| T6 | Taker / mUSDC holder / borrower | fill ordering vs cash; taker callback | buy at floor, redeem at par | addressed by M-1 |
| T7 | DSLO taker | partial fills, rounding | price below order | invariant holds — getters round toward the maker |
| T8 | Former operator / owner | earlier orders | old terms, old receiver | invariant holds — epoch bump on rotation and ownership |
| T9 | Any caller | `redeemAvailable`, `flushUsdc` | forced timing | invariant holds — pays owner only, at par |
| T10 | Route callee | unlocked functions, DSLO fills during the router call | distort deltas | invariant holds — only stricter checks (I-7) |
| T11 | Any contract | `isValidSignature` elsewhere | reuse MAGIC | invariant holds — DSLO-domain digests only (I-4) |
| T12 | Order author | salt/hash binding | second order on a live predicate | invariant holds — one salt, 1:1 hash |
| T13 | Moonwell / USDC / Kyber governance; dust senders | pause, blocklist, upgrade, dust | halted exits | addressed by M-2, L-3, I-5 |
| T14 | MEV searcher | sandwich router sells | push to floor | invariant holds — `minUsdcOut` + deadline (round-1 L-2 fixed) |
| T15 | Owner (trusted) | setters, `execute` | by design; misconfiguration | addressed by I-3 |

## Invariant Verification

These are the inferred invariants from the mechanical pre-scan, each answered.

| ID | Property | On-chain (pre-scan) | Verdict |
|---|---|---|---|
| I-1 | `floorBps ∈ [0, 10_000]` | Yes | holds — both writers guard it |
| I-2 | `maxMakerFeeUnits ≤ 1_000` | Yes | holds |
| I-3 | `maxOrderLife ∈ [1h, 30d]` | Yes | holds |
| I-4 | `opUsedToday ≤ opDailyCap` at all times (per 24 h) | No | violated → L-5 (calendar-day reset; a lowered cap is not re-checked) |
| I-5 | `makerOrders[salt].hash` is write-once | Yes | holds |
| I-6 | an order is live only while `now ≤ expiry ≤ approval + maxOrderLife` | Yes | holds — enforced on every fill by the predicate |
| I-7 | `orderEpoch` is monotonic; live only at the current epoch | Yes | holds |
| I-8 | ROUTER allowance is 0 outside `sellViaRouter` | Yes | holds |
| I-9 | per sale, `0 ≤ m0 − m1 ≤ mIn` | Yes | holds |
| I-10 | both floor checks use the same fresh rate | No | violated → L-2 |
| I-11 | USDC proceeds only go to `owner` | Yes | holds |
| I-12 | no sale settles below the floor on any fill | No | violated → L-2 (by unaccrued interest only) |
| I-13 | no operator sale while cash exists; maker fills only with no cash | No | violated → M-1 (and M-2 is the opposite failure) |
| I-14 | fixed router call shape with an executor allowlist | No | violated → L-1 |
| I-15 | router sale only while `now ≤ deadline` | Yes | holds |
| E-1 | operator-compromise loss ≤ (1 − floor) × `opDailyCap` per day | No | violated → L-5 (per UTC listing day, not per rolling 24 h); L-1 adds no loss |
| E-2 | no mUSDC sold below par while par redemption is available, never below floor | No | violated → M-1, L-2 |

## Suggested fix order

1. M-2 and M-1 together, since both live in `orderLive`:
   - a dust threshold and a redeem-before-listing step;
   - the `accrualBlockTimestamp == block.timestamp` guard, or a trusted filler;
   - NatSpec that states the cash check is point-in-time.
2. L-2 with a view-projected rate. Do not use the "fresh rate required" option, because it conflicts with step 1.
3. L-1: `require(d.flags == 0)` (or the exact value the Kyber API emits), plus a test.
4. L-3, L-4, L-5 as hardening, then the Informational items. Add the tests listed in I-9.

---

*This review was performed by an AI audit pipeline: 3 context agents, 8 checklist agents, 12 blind attack agents and one reconciliation pass, all on Claude Opus 5.5. AI analysis cannot verify the complete absence of vulnerabilities, and no guarantee of security is given. We recommend a human review, fork tests for the M-1 and M-2 scenarios before redeploying, and on-chain monitoring of mUSDC cash and `MakerOrderApproved` events.*
