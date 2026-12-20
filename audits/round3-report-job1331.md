# MamoExit — Round 3 Fix Review and Full Audit (LeftClaw job 1331)

**Repo:** https://github.com/mykclawd/mamo-exit — **commit** `9c5ad7780717fab60f52f4d215b8d5466b123616`
(Reachability: `git ls-remote <url> <sha>` lists no branch or tag that points at this commit — `main` is at `759adfc48e93c33e9b4c65d730984429fea82c44` — but `git fetch origin <sha>` from that URL succeeds, and the commit is an ancestor of `main`, one commit behind the tip. It is on the remote. This report covers the pinned commit only.)
**Scope:** `src/MamoExit.sol` (587 lines, Solidity 0.8.28). Tests and prior reports in the repo were read as context only.
**Chain:** Base (chain id 8453). MamoExit itself was reviewed from source; no deployed MamoExit address was given.
**External contracts the code binds to (chain id 8453):** Moonwell mUSDC `0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22` · USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` · KyberSwap MetaAggregationRouterV2 `0x6131B5fae19EA4f9D964eAc0408E4408b66337b5` · KyberSwap DSLO `0xcab2FA2eeab7065B45CBcF6E3936dDE2506b4f6C`
**Date:** 2026-12-20
**Method:** two-phase audit — pre-scan and protocol map (phase 0), 8 checklist agents (phase 1), 12 blind attack agents (phase 2), reconciliation with a three-axis coverage gate (phase 3). Every finding below comes from this job's own agents on the pinned commit.

**Severity counts:** 0 Critical · 0 High · 0 Medium · 11 Low · 8 Informational

---

## 1. Summary

All four claimed round-2 fixes are present and do what they claim. No Critical, High or Medium issue was found. No path was found that lets anyone but `owner` receive proceeds, lets a sale or fill settle below the listed price or below `floorBps` at the rate the code checks, or lets the operator act outside the route and order shape.

Answers to the three questions in the job:

1. **Fixes verified** — see section 2. All four hold.
2. **Can the `accrualBlockTimestamp` guard be bypassed?**
   - **Inside one block or one transaction: no bypass found.** In the Moonwell reference source, USDC can leave the market through three call sites only, and each one requires the accrual stamp to equal the current block. A DSLO batch fill re-runs the predicate for every order and a fill does not touch the market, so batching gives a taker nothing.
   - **Across two blocks: yes, in principle (L-1).** The guard looks at the current block only. A taker who takes the cash out in block N can fill in block N+1 and put the cash back afterwards. The version that costs the owner something needs a Moonwell borrow, and borrowing on this market is switched off today (borrow cap = 1, read on-chain at block 72,955,842). That switch belongs to Moonwell governance, not to MamoExit.
3. **Regressions:** the new guard makes fills depend on a value any account can set (L-2: one `accrueInterest()` call per block stops all fills in that block), and the reworked redeem-first step in `sellViaRouter` reverts in a way that also undoes the redeem (L-3). Neither loses funds.

The two limits to keep in mind are stated in section 7: the Moonwell source used is the public repository, not verified against the deployed mUSDC implementation, and no target code was executed.

---

## 2. Fix verification (round 2 → round 3)

| R2 item | Claimed fix | Verdict | Evidence |
|---|---|---|---|
| M-1 drain-fill-restore | `orderLive` returns 0 when `accrualBlockTimestamp() == block.timestamp` | **Fixed for the single-block case. Residual across blocks → L-1.** | `MamoExit.sol:252`. Moonwell reference: `doTransferOut` is called from `redeemFresh`, `borrowFresh` and `_reduceReservesFresh` only, each behind a freshness check, so cash cannot drop without the stamp being the current block. DSLO evaluates the predicate before the transfer on every fill (`DSLOProtocol.sol:1417-1421`). The guard introduces L-2. |
| M-2 one wei of USDC disables fills and listing | `cashDust` threshold (default 1e6, max 100e6); `approveMakerOrder` redeems first | **Fixed.** | `MamoExit.sol:254`, `:283`, `:372-373`, setter bound at `:503-507`. The same griefing now costs more than `cashDust` per attempt and the owner collects the donation at par through `redeemAvailable`. Residual → L-3. |
| L-1 `_checkRoute` ignored `flags` | `d.flags & ~0x200 != 0` reverts | **Fixed.** | `MamoExit.sol:323`. Solidity binds `&` tighter than `!=`, so the expression is `(d.flags & ~0x200) != 0`. The router defines flags `0x01`–`0x100` only (`KyberRouter.sol:953-961`) and never reads bit `0x200`, so every defined mode — `_SIMPLE_SWAP`, fee flags, `_PARTIAL_FILL`, `_APPROVE_FUND` — is rejected. With flags `0` or `0x200` the router does one `transferFrom` of `srcAmounts[0]` to the allowlisted executor and then calls it. |
| L-3 redeem-first could block a router sale | redeem only when cash > dust; `BadParam` if balance < `mIn` | **Fixed as described. The revert it adds has a side effect → L-3.** | `MamoExit.sol:283-284`. A sale no longer fails on dust cash. When the redeem does run and the balance falls below `mIn`, the revert also rolls back the redeem. |
| L-2 stored rate at fill | accepted | Unchanged. Restated as L-8 with one new consequence. | `MamoExit.sol:255` |
| L-4 operator may revoke any order | accepted | Unchanged. Restated as L-6. | `MamoExit.sol:396-411` |
| L-5 cap accounting | accepted | Unchanged. Restated as L-4. | `MamoExit.sol:553-563` |

### Guard bypass analysis in detail

**Moonwell paths that move cash without accruing.** From the reference `MToken.sol` / `MErc20.sol`:

| Market function | Changes `getCash()` | Stamps the block first |
|---|---|---|
| `mint`, `mintWithPermit` | up | yes |
| `redeem`, `redeemUnderlying` | down | yes (a failed call still stamps) |
| `borrow` | down | yes |
| `repayBorrow`, `repayBorrowBehalf` | up | yes |
| `liquidateBorrow` | up | yes |
| `seize` | no | no accrual of its own; reachable only from a liquidation that already stamped |
| `_addReserves` | up | yes |
| `_reduceReserves` (admin) | down | yes |
| `sweepToken` (admin) | no — refuses the underlying | no |
| mToken `transfer` / `transferFrom` / `approve` | no | no |
| `accrueInterest`, `exchangeRateCurrent`, `balanceOfUnderlying`, `borrowBalanceCurrent`, `totalBorrowsCurrent` | no | yes |
| Plain USDC transfer to the market | up | **no** |

The only unstamped mover is a donation, and it moves cash **up**, which blocks fills. No path lowers cash or lowers the stored exchange rate without the stamp. Not readable from the reference files: comptroller hooks, the reward distributor, and an upgrade of the mUSDC implementation.

**DSLO batch fills and callbacks.**
- `fillBatchOrdersTo` calls `fillOrderTo` per order with empty callback data; the predicate runs for each order at its turn. A fill is an mUSDC `transferFrom` plus a USDC transfer from taker to `owner`; neither touches the Moonwell market. Several MamoExit orders can fill in one transaction, each at its own price.
- A nested fill from inside the taker callback re-runs the predicate, and DSLO writes the remaining amount before the callback, so an order cannot be over-filled.
- The predicate is evaluated once per fill, before the transfers and before the callback. What the taker does after it is not constrained. A taker that brings its own cash (repays its own debt in the callback) can redeem the mUSDC it just bought. The owner still receives its listed price, and that cash did not exist before the fill.
- Every fill also needs a Kyber operator co-signature (`DSLOProtocol.sol:1378-1388`). The signature is not bound to a block.
- MamoExit's own `sellViaRouter`, `approveMakerOrder` and `redeemAvailable` (when cash > 0) stamp the market, so no MamoExit order can fill during or after them in the same block.

---

## 3. Reconciliation summary

Overlap: 9 · Phase-1-only: 10 · Phase-2-only: 0 · Re-examined leads kept: 8, demoted: 2 · Coverage holes closed: 0 · Invariants: 23 answered (15 hold, 8 violated, 0 unverified)

Coverage: 21 entrypoints, 21 addressed. 18 threat rows, 18 answered. 23 inferred invariants, 23 answered. Holes closed this pass: 0.

- Phase 1 ran 8 checklists: general, precision-math, erc20, defi-amm, signatures, access-control, dos, flashloans. Not run: chain-specific and defi-lending (MamoExit is a supplier leaving a market, not a lending protocol; the Moonwell integration was covered by the flashloans and erc20 walks).
- Phase 2 ran all 12 lenses, 12/12 returned on the first attempt: math-precision, access-control, economic-security, execution-trace, invariant, periphery, first-principles, asymmetry, boundary, and three gap hunters (numerical, trust, flow). Phase 2 did not see phase-1 output.
- Severity changes made in reconciliation: the cross-block path (rated Medium by two phase-1 agents and reported as a finding by seven phase-2 agents) and the public-accrual veto (rated Medium by two phase-1 agents) are both reported as Low. Reasons are given in each finding. Two phase-1 Low items (dust-size rounding, blocklisted owner) were demoted to Informational.

---

## 4. Findings

Confidence is how sure we are the behaviour exists as described; it is separate from severity.

### L-1. The same-block guard does not stop a taker who removes the cash one block earlier

**Severity:** Low
**Confidence:** 80 · **Origin:** [both] (phase 1: general, defi-amm, flashloans; phase 2: agents 1, 3–12)
**Location:** `orderLive()` — `MamoExit.sol:252-254`

```solidity
252:        if (MUSDC.accrualBlockTimestamp() == block.timestamp) return 0;
253:        // If Moonwell has real cash, mUSDC is redeemable at par: never sell it below par then.
254:        if (MUSDC.getCash() > cashDust) return 0;
```

**Description.** Both checks read the market at one instant. A stamp written in block N no longer equals `block.timestamp` in block N+1, and DSLO does not re-check the predicate after the fill.

Path (borrow variant), with a live ask of 100,000 USDC claim priced at 95,000 and `floorBps = 9500`:
1. Block N: a third-party repayment leaves 100,000 USDC of cash in the market. The attacker back-runs it and borrows the 100,000 against its own collateral. Cash is back at or below `cashDust`; the stamp is N. `redeemAvailable()` now finds nothing.
2. Block N+1, first Moonwell-touching transaction: the attacker fills the ask. Stamp N ≠ N+1, cash ≤ dust, floor passes; `orderLive` returns 1.
3. Same transaction: the attacker repays the borrow, redeems the mUSDC it bought for about 100,000 USDC, and DSLO has paid `owner` 95,000.

The owner receives exactly its listed price. What it loses is the par redemption that `redeemAvailable()` would have captured: `(1 − taking/claim) × min(cash, order claim)`, here 5,000 USDC. The attacker's cost is one block of interest.

**Why Low, not Medium.**
- The borrow variant needs borrowing to be open on the mUSDC market. On-chain at block 72,955,842 the Moonwell comptroller (`0xfBb21d0380beE3312B33c4353c8936a0F13EF26C`) reports `borrowCaps(mUSDC) = 1`, which rejects any borrow. The path is not executable today. **If Moonwell governance raises that cap, this becomes a Medium issue without any change to MamoExit.**
- The no-borrow variant (the taker redeems its own mUSDC supply in block N, then buys the ask in N+1) is not a bypass. It is an ordinary mUSDC holder winning the race for the cash, after which the ask fills at a time when the market really has no cash for MamoExit — the situation the ask exists for.
- The attacker must be ordered ahead of every `redeemAvailable()` caller after the cash arrives, and first on the market in block N+1. Fills need a Kyber co-signature.
- The Moonwell behaviour is from the public repository, not the deployed implementation.

**Recommendation.** A same-block check cannot close this, and a quiet period only adds a few seconds of interest to the attacker's cost while making L-2 cheaper. Practical measures:
- Run a keeper that calls `redeemAvailable()` as a back-run of every cash-adding event. That race is the real defence.
- Monitor `borrowCaps(mUSDC)` and the borrow-pause flag; call `revokeAllMakerOrders()` if borrowing reopens.
- Optionally record `MUSDC.totalBorrows()` at approval and refuse the fill when it has grown by more than an interest allowance:
```solidity
// MakerOrder gains: uint128 borrows;   // MUSDC.totalBorrows() at approval
if (MUSDC.totalBorrows() > uint256(m.borrows) + uint256(m.borrows) * maxBorrowGrowthBps / BPS + cashDust) return 0;
```
- Keep asks short-lived and near the market, and correct the NatSpec at `MamoExit.sol:244-246` and the header at `:11-12`: the guard removes the single-block case only.

---

### L-2. Any account can stop all maker fills in a block by touching the Moonwell market first

**Severity:** Low
**Confidence:** 85 · **Origin:** [both] (phase 1: general, defi-amm, dos, flashloans; phase 2: agents 2, 4, 5, 7, 9, 10, 12)
**Location:** `orderLive()` — `MamoExit.sol:252`; reached from `isValidSignature()` — `MamoExit.sol:414-418`

```solidity
252:        if (MUSDC.accrualBlockTimestamp() == block.timestamp) return 0;
```

**Description.** This is a side effect of the M-1 fix. `accrueInterest()` on the market is public and stamps the block. So do every mint, redeem (including a failed one), borrow, repay and liquidation, and the `…Current()` getters. A fill succeeds only if it is the first Moonwell interaction of its block. A competing seller, or anyone else, can send one `accrueInterest()` per block ahead of the fill; the fill then reverts with `LOP: predicate returned false`, or is silently skipped in a batch.

Cost to the griefer: one small transaction per 2-second block, roughly 60–70k gas (estimate, not measured), on the order of $100 per day at recent Base gas prices, with no capital locked. The griefer must win every block; the taker needs to win one.

Organic interference is low at present: in 40 blocks sampled over about ten minutes before block 72,959,242, none had a market accrual, and the last accrual was 501 seconds old. That can change when the market becomes active.

No funds are at risk. `sellViaRouter`, `redeemAvailable` and the owner's recovery functions are unaffected. Reported as Low for that reason.

**Recommendation.** Keep the guard; it is what stops the single-transaction case. Treat the maker path as best-effort:
- Document that a fill must land before any market touch in its block.
- Have keepers call `redeemAvailable()` only when `getCash() > cashDust`; a call with cash between 1 wei and the dust threshold stamps the block (`MamoExit.sol:436-438`) and blocks MamoExit's own orders for nothing.
- Monitor the fill-revert rate and fall back to `sellViaRouter`.

---

### L-3. The revert after the par redeem in `sellViaRouter` also undoes the redeem

**Severity:** Low
**Confidence:** 85 · **Origin:** [both] (phase 1: general, erc20, dos, flashloans; phase 2: agents 3, 4, 5, 6, 8, 11)
**Location:** `sellViaRouter()` — `MamoExit.sol:283-284`; same pattern in `approveMakerOrder()` — `MamoExit.sol:372-373`

```solidity
283:        if (MUSDC.getCash() > cashDust) _redeemAvailable(true);
284:        if (MUSDC.balanceOf(address(this)) < mIn) revert BadParam(); // cash was redeemed; rebuild the route
```

**Description.** When cash is above `cashDust`, L283 redeems `min(cash, claim)` and burns the matching mUSDC. If `mIn` was the whole balance, or within the redeemed amount of it, L284 reverts. The revert rolls back the redeem and the payout, so the comment "cash was redeemed" is not true: the cash is still in the market and the same call fails again.

Two consequences:
- **Griefing.** Anyone can send `cashDust + 1` (1.000001 USDC by default) to the market. Every full-balance `sellViaRouter` then reverts until someone calls `redeemAvailable()` separately. While that cash sits there, `orderLive` also returns 0 (`MamoExit.sol:254`). The griefer loses the donation and the owner collects it, so a one-off costs the griefer about $1; re-arming it every block costs about $43,000 per day.
- **Lost cash window.** With real cash present, the header promise "whatever Moonwell cash exists is redeemed at par first" (`MamoExit.sol:11`) is not delivered by a reverting operator call. The cash stays available to other redeemers until a separate `redeemAvailable()` lands.

`approveMakerOrder` behaves the same way when cash exceeds MamoExit's whole claim: L372 redeems everything, L373 reverts `BadOrder("cashAvailable")`, and the redeem is rolled back.

**Recommendation.** Keep the redeem and stop instead of reverting:
```solidity
if (MUSDC.getCash() > cashDust) {
    _redeemAvailable(true);
    if (MUSDC.balanceOf(address(this)) < mIn) { emit SaleSkipped(mIn); return; } // keep the par redeem
}
if (MUSDC.balanceOf(address(this)) < mIn) revert BadParam();
```
Operationally: automation should call `redeemAvailable()` first and build the route from the balance after it, and should not route the full balance.

---

### L-4. The operator cap counts listings in a fixed UTC day, so several days of asks can settle together

**Severity:** Low
**Confidence:** 90 · **Origin:** [both] (phase 1: general, precision-math, signatures, access-control, defi-amm, dos; phase 2: agents 1, 2, 3, 5, 6, 7, 10, 11)
**Location:** `_useCap()` — `MamoExit.sol:553-563`; charged at `MamoExit.sol:305` and `MamoExit.sol:377`

```solidity
555:        uint256 day = block.timestamp / 1 days;
556:        if (day != opDay) {
557:            opDay = day;
558:            opUsedToday = 0;
559:        }
560:        uint256 used = opUsedToday + claim;
561:        if (used > opDailyCap) revert CapExceeded(used, opDailyCap);
```

**Description.** The header calls the floor and the daily cap together "the worst-case loss budget of an operator compromise" (`MamoExit.sol:18-19`). The cap does not bound what settles in a day:
- **Day boundary.** A full cap can be sold at 23:59:59 UTC and another at 00:00:00.
- **Listings, not fills.** A maker order is charged in full when listed (L377). `orderLive` never reads the cap. An order lives up to `maxOrderLife` (7 days by default, 30 at most), so a compromised operator can list one cap per day and have about `(maxOrderLife / 1 day + 1) × opDailyCap` fill in one day — 8× at defaults, 31× at the maximum.
- **No refunds.** Revoke, expiry and an epoch bump return nothing. An operator that re-prices an order, or whose order cannot fill (L-2, L-8, Kyber declining to co-sign), burns the day's cap and is locked out of `sellViaRouter` as well until 00:00 UTC. `setOperator` does not reset `opUsedToday`, so a replacement operator inherits a spent day. `setOpDailyCap(0)` does not touch listed orders.

The cumulative loss over a compromise of d days stays at about d × cap × (1 − floor); what breaks is the per-day reading. This was accepted in round 2 (L-5) and is unchanged.

**Recommendation.** If the per-day figure is meant as a bound: use a rolling window, and bound the live listed claim as well.
```solidity
uint256 decay = opDailyCap * (block.timestamp - opLastTs) / 1 days;
opLastTs = block.timestamp;
uint256 used = (opUsed > decay ? opUsed - decay : 0) + claim;
if (used > opDailyCap) revert CapExceeded(used, opDailyCap);
opUsed = used;
// approveMakerOrder: opOutstanding += claim; require(opOutstanding <= opDailyCap);
// revokeMakerOrder (unfilled, same operator): opOutstanding -= m.claim;
```
Otherwise document the worst case as `(maxOrderLife / 1 day + 1) × opDailyCap × (1 − floor)` and alert on `MakerOrderApproved`.

---

### L-5. The unlimited mUSDC allowance to DSLO outlives every order

**Severity:** Low
**Confidence:** 70 · **Origin:** [phase1: general, erc20, signatures]
**Location:** `approveMakerOrder()` — `MamoExit.sol:391`; cleared only in `_bumpEpoch()` — `MamoExit.sol:569`

```solidity
391:        _approve(address(MUSDC), address(DSLO), type(uint256).max);
```

**Description.** The allowance stays at the maximum after an order fills, expires or is revoked with `revokeMakerOrder`. Every MamoExit-side control (expiry, epoch, pause, floor, cash, accrual) reaches DSLO only through the predicate bytes. Against the verified DSLO source this holds: DSLO pulls maker funds only in `fillOrderTo`, checks the EIP-1271 signature on the first fill and the predicate on every fill, and a foreign order naming MamoExit as maker fails `isValidSignature`. No exploit was found. The point is least privilege: the whole mUSDC balance is exposed to any future defect or change at the DSLO address, also while no order is live.

**Recommendation.** Approve only what is listed, or zero the allowance when the last live order is revoked or expires:
```solidity
liveMaking += o.makingAmount;                       // approveMakerOrder
_approve(address(MUSDC), address(DSLO), liveMaking);
```
Record in the deployment notes that the DSLO address has no upgrade path.

---

### L-6. A compromised operator can deny service to the owner

**Severity:** Low
**Confidence:** 85 · **Origin:** [phase1: access-control, dos]
**Location:** `pause()` — `MamoExit.sol:460-463`; `revokeMakerOrder()` — `MamoExit.sol:396-406`; `revokeAllMakerOrders()` — `MamoExit.sol:409-411`; `approveMakerOrder()` — `MamoExit.sol:349`

```solidity
396:    function revokeMakerOrder(IDSLO.Order calldata o) external onlyAuthorized nonReentrant {
409:    function revokeAllMakerOrders() external onlyAuthorized {
460:    function pause() external onlyAuthorized {
349:        if (makerOrders[o.salt].hash != bytes32(0)) revert BadOrder("salt");
```

**Description.** `onlyAuthorized` does not record who created an order. The operator can pause again after every owner `unpause`, hard-cancel orders the owner listed (a cancelled order can never be approved again), bump the shared epoch, and front-run an owner listing with a dust order on the same salt. No funds are lost and `setOperator` ends it. Accepted in round 2 (L-4); unchanged.

**Recommendation.** Document the incident order: `setOperator` first, then `unpause`, then re-list. Optionally store the creator in `MakerOrder` and restrict operator revocation to its own orders, and key orders by hash or namespace salts by creator.

---

### L-7. `unpause` and tightening setters do not affect orders that are already live

**Severity:** Low
**Confidence:** 85 · **Origin:** [both] (phase 1: general, signatures, access-control; phase 2: agents 5, 8, 11)
**Location:** `unpause()` — `MamoExit.sol:465-468`; `orderLive()` — `MamoExit.sol:251`; `setMaxMakerFeeUnits()` — `MamoExit.sol:486-490`; `setMaxOrderLife()` — `MamoExit.sol:492-496`; `setKyberFeeRecipient()` — `MamoExit.sol:509-512`

```solidity
251:        if (m.hash == bytes32(0) || paused || m.epoch != orderEpoch || block.timestamp > m.expiry) return 0;
```

**Description.** `paused` is a gate, not a revocation. `unpause()` does not bump the epoch, so every unexpired order — including ones a suspect operator listed before the pause — is fillable again in the same block. `floorBps` and `cashDust` are read on every fill, but `maxOrderLife`, `maxMakerFeeUnits` and `kyberFeeRecipient` are read at approval only, and their setters do not bump the epoch. An order listed under a 30-day limit keeps its expiry after the limit is cut to one hour. The fee comes out of the making amount, so the owner's proceeds per fill do not change.

**Recommendation.** Bump the epoch in `unpause()` (or add `unpause(bool killOrders)`), and in the three setters when they tighten. Otherwise document that they apply to new orders and that `revokeAllMakerOrders` is the kill switch.

---

### L-8. The fill floor uses a stored rate that the guard keeps old

**Severity:** Low
**Confidence:** 85 · **Origin:** [both] (phase 1: precision-math, defi-amm, dos; phase 2: agents 1, 5, 6, 10, 12)
**Location:** `orderLive()` — `MamoExit.sol:255-256`; listing check at `MamoExit.sol:374-376`

```solidity
255:        uint256 claim = uint256(m.making) * MUSDC.exchangeRateStored() / 1e18;
256:        if (uint256(m.taking) * BPS < claim * floorBps) return 0;
```

**Description.** Accepted in round 2 (L-2) and documented in the NatSpec. Three points are new or worth restating with round-3 code:
- Because L252 refuses a fill in any block with an accrual, the rate at a fill is always at least one accrual old, and a taker has no reason to refresh it. The shortfall against the true floor is supply APR × idle time. The market's supply rate read on-chain is about 15.7% APR, so one idle hour is about 0.18 bps and one idle day about 4.3 bps.
- The stored rate only rises. An order listed exactly at the floor (L376, accrued rate) returns 0 from the next accrual onwards, with its cap charge already spent. One `accrueInterest()` call by anyone is enough.
- If Moonwell's accrual starts reverting (for example a rate-model failure), `accrualBlockTimestamp` never equals `block.timestamp` again and the stored rate freezes. L252 then always passes and listed orders stay fillable against an ever older rate, while `sellViaRouter` and `approveMakerOrder` revert at `exchangeRateCurrent()`.

**Recommendation.** Bound the age of the rate in `orderLive`, which covers the first and third points:
```solidity
if (block.timestamp - MUSDC.accrualBlockTimestamp() > maxRateAge) return 0;
```
Require headroom over the floor at listing (about APR × order life) or document that asks at the floor die on the next accrual.

---

### L-9. A failing par redeem takes both operator exits down while cash is above dust

**Severity:** Low
**Confidence:** 70 · **Origin:** [phase1: dos, general]
**Location:** `_redeemAvailable()` — `MamoExit.sol:438-443`; callers at `MamoExit.sol:283` and `MamoExit.sol:372`

```solidity
442:        uint256 code = MUSDC.redeemUnderlying(redeemed);
443:        if (code != 0) revert RedeemFailed(code);
```

**Description.** Both operator paths must redeem when cash exceeds `cashDust`. If Moonwell rejects the redeem (comptroller rejection, redeem pause) or the payout cannot be made (USDC paused, MamoExit blocklisted), `sellViaRouter` reverts at L283, `approveMakerOrder` reverts at L372, and `orderLive` returns 0 at L254 — all three at once, even though the mUSDC may still be transferable and saleable. Only Moonwell governance or Circle can cause this. `setCashDust` helps up to 100 USDC of cash; beyond that the owner must use `execute` or `withdrawToken`, which do not depend on the redeem.

**Recommendation.** Let the owner (not the operator) skip the forced redeem, for example a `skipRedeem` argument honoured only when `msg.sender == owner`.

---

### L-10. Missing sanity bounds on the parameters the operator limits rest on

**Severity:** Low
**Confidence:** 75 · **Origin:** [both] (phase 1: access-control, dos; phase 2: agent 8)
**Location:** `_useCap()` — `MamoExit.sol:554`; constructor — `MamoExit.sol:208`; `setOperator()` — `MamoExit.sol:474-478`; `setFloorBps()` — `MamoExit.sol:480-484`; `approveMakerOrder()` — `MamoExit.sol:375-377`

```solidity
554:        if (msg.sender == owner) return;
481:        if (_floorBps > BPS) revert BadParam();
```

**Description.**
- The cap is skipped by caller identity. Neither the constructor, `setOperator` nor `acceptOwnership` rejects `operator == owner`; in that case the hot key is uncapped.
- `floorBps` has an upper bound only. A slip such as 98 for 9800 is accepted and lets the operator sell the daily cap for about 1% of its claim.
- `approveMakerOrder` does not compare `makingAmount` with the mUSDC balance. An oversized order with empty getters can never fill (DSLO allows only an exact full fill) yet spends the cap; with the canonical getters it can fill later against mUSDC the owner sends afterwards, at the old price.

All three need an owner mistake or a deliberate operator act inside its budget.

**Recommendation.**
```solidity
if (_floorBps < MIN_FLOOR_BPS || _floorBps > BPS) revert BadParam();      // e.g. MIN_FLOOR_BPS = 8_000
if (_operator == owner) revert BadParam();                                 // constructor, setOperator, acceptOwnership
if (o.makingAmount > MUSDC.balanceOf(address(this))) revert BadOrder("balance");
```

---

### L-11. A pending ownership transfer cannot be cleared to zero and never expires

**Severity:** Low
**Confidence:** 80 · **Origin:** [phase1: access-control]
**Location:** `transferOwnership()` — `MamoExit.sol:520-524`; `acceptOwnership()` — `MamoExit.sol:526-532`

```solidity
521:        if (newOwner == address(0) || newOwner == address(this)) revert BadParam();
522:        pendingOwner = newOwner;
```

**Description.** `pendingOwner` is cleared only by acceptance or by overwriting. The usual cancel call `transferOwnership(address(0))` reverts; the working cancel is `transferOwnership(owner)`, which is not obvious. A nomination has no deadline. Acceptance takes `execute` and `withdrawToken`, redirects all payouts, and kills every live order through `_bumpEpoch()`.

**Recommendation.** Allow zero as "cancel" and add a deadline, or document the overwrite-to-cancel procedure.

---

## 5. Informational

Each item below is **Severity:** Informational.

- **I-1. Lenient payout decode can still revert.** `MamoExit.sol:451` — `abi.decode(ret, (bool))` reverts on return data of 1–31 bytes or a non-boolean word, which would revert the whole redeem. USDC returns a clean bool today. Use a length-checked read. [phase1: erc20, dos]
- **I-2. `_checkRoute` validates one decode and forwards the raw bytes; `targetData` is not inspected.** `MamoExit.sol:292`, `:313`. Agents in both phases compared the 0.8.28 memory decode with the router's 0.8.9 calldata decode and found no input the two read differently. Forwarding `abi.encodeCall(IKyberRouter.swap, (p))` would remove the class. Separately, the executor's own description inside `targetData` can carry a partner/positive-slippage receiver, so "with no fees" in the NatSpec covers router-level fees only; the owner still receives at least the floor. The executor's code was not reviewed. [both]
- **I-3. The redeem-first check in `sellViaRouter` is point-in-time with no same-block guard.** `MamoExit.sol:283`. A compromised operator can remove the cash, sell at the floor to a counterparty it controls and restore the cash. The loss is `(1 − floor) × claim` and is charged to the cap, which is the documented budget. [both]
- **I-4. The maker path depends on Kyber.** Every fill needs a signature from DSLO's operator signer and DSLO unpaused (`DSLOProtocol.sol:1362`, `:1378-1388`). Listing still charges the cap if Kyber never co-signs. Confirm with a minimal order that this exact order shape (EIP-1271 maker, custom predicate) is indexed and co-signed. [phase1: dos]
- **I-5. A USDC-blocklisted owner.** Router sales and fills revert, `flushUsdc` reverts, `redeemAvailable` defers the payout. `approveMakerOrder` still succeeds and spends the cap on orders that cannot settle (`MamoExit.sol:372`, `:377`). Recovery: two-step ownership transfer to a clean address, then `flushUsdc`. [phase1: erc20, dos]
- **I-6. Claim is rounded down before the floor and cap comparisons.** `MamoExit.sol:255`, `:301`, `:375`. For dust-size amounts (a few thousand mUSDC units, claim of 1 micro-USDC) the relative floor is loose and the cap is under-charged by less than one micro-USDC per call. Not economic after gas. [phase1: precision-math]
- **I-7. Expiry is inclusive.** `MamoExit.sol:251` uses `block.timestamp > m.expiry`, so an order is still fillable in the second equal to its expiry. [phase1: signatures]
- **I-8. `setOperator` and `acceptOwnership` depend on `MUSDC.approve(DSLO, 0)` succeeding.** `MamoExit.sol:569`. The reference `approve` cannot fail. If it ever did, the owner could not rotate the operator; `withdrawToken` and `execute` would still work. `setOperator` also kills the owner's own orders, which the comment at `MamoExit.sol:476` does not mention. [phase1: access-control, dos]

---

## 6. Checked and sound

- **Proceeds only to `owner`.** Route output must come to the contract (`MamoExit.sol:321`) with no fee receivers (`:320`) and no permit (`:322`), then everything is sent to `owner` (`:307`). Orders must name `owner` as receiver, and `acceptOwnership` bumps the epoch so no order pays a former owner.
- **Router floor.** Measured on the contract's own balance deltas at the accrued rate (`MamoExit.sol:287-304`). The USDC snapshot is taken after the pre-sale redeem, so redeemed cash cannot count as proceeds. `redeemAvailable` and `flushUsdc` are locked during the call. A fill of MamoExit's own order inside the route is blocked because L287 stamps the market.
- **Router allowance.** Exactly `mIn`, reset to zero after the call (`MamoExit.sol:291-294`); outflow bounded at `:297`.
- **Maker floor per fill.** DSLO rounds the maker amount down and the taker amount up; an empty getter allows only an exact full fill. Every partial fill is at or above the order's own ratio. The maker-asset fee is taken out of `making`, so the owner always receives the full taking amount; the taker-asset fee is banned (`MamoExit.sol:367`).
- **EIP-1271.** `isValidSignature` returns the magic value only for a stored DSLO digest that is live. The digest is under DSLO's EIP-712 domain; permit or other-protocol digests cannot match. Replay after fill, cancel, revoke or epoch bump is blocked.
- **Role changes.** `setOperator` and `acceptOwnership` bump the epoch and zero the DSLO allowance. `onlyAuthorized` reads live storage; `address(0)` as operator cleanly disables the role.
- **Owner recovery.** `withdrawToken` and `execute` have no pause, lock, cap, Moonwell or DSLO dependency. `unpause` is unconditional for the owner.
- **Redeem rounding.** `redeemUnderlying` burns `floor(amount / rate)`; the contract never burns more mUSDC than the USDC is worth and cannot revert on rounding.
- **Permissionless functions.** `redeemAvailable` and `flushUsdc` can only redeem at par and pay `owner`.

---

## 7. Access-Control Inventory

| Function | Caller | Guards | Notes |
|---|---|---|---|
| `redeemAvailable` | anyone | `nonReentrant` | par redeem, pays `owner` (lenient) |
| `flushUsdc` | anyone | `nonReentrant` | sends USDC balance to `owner` |
| `receive` | anyone | — | accepts ETH; owner recovers with `execute` |
| `orderLive`, `isValidSignature`, `predicateFor`, `claimOf` | anyone (views) | — | DSLO callbacks |
| `sellViaRouter` | owner / operator | `whenNotPaused`, `nonReentrant` | floor, route shape, cap (operator only) |
| `approveMakerOrder` | owner / operator | `whenNotPaused`, `nonReentrant` | order shape, floor, cap (operator only) |
| `revokeMakerOrder` | owner / operator | `nonReentrant` | any order, either creator (L-6) |
| `revokeAllMakerOrders` | owner / operator | — | epoch bump, DSLO allowance to 0 |
| `pause` | owner / operator | — | |
| `unpause` | owner | — | does not bump epoch (L-7) |
| `setOperator` | owner | — | bumps epoch |
| `setFloorBps`, `setMaxMakerFeeUnits`, `setMaxOrderLife`, `setOpDailyCap`, `setCashDust`, `setKyberFeeRecipient`, `setRouterExecutor` | owner | bounds where noted in L-10 | no timelock, events emitted |
| `transferOwnership` | owner | rejects zero and self | L-11 |
| `acceptOwnership` | pending owner | — | bumps epoch |
| `withdrawToken`, `execute` | owner | — | full escape hatches, by design |

21 state-changing or value-receiving entry points: 3 permissionless, 6 role-gated, 12 owner-only. All 21 were examined.

---

## 8. Threat Model

| # | Actor and reach | Verdict |
|---|---|---|
| T1 | Taker picks the fill block to buy while cash is only temporarily absent | Same block: holds. Across blocks: **L-1** |
| T2 | Batch fills, nested fills, taker callback | Holds — predicate per order, remaining written before callback, fills do not touch the market |
| T3 | Partial fills with chosen sizes | Holds — rounding favours the maker; fee inside `making` |
| T4 | Fill long after listing at an old stored rate | **L-8** (documented, bounded by APR × idle time) |
| T5 | Anyone donates USDC or calls `accrueInterest` | **L-2**, **L-3** (liveness only) |
| T6 | Anyone calls `redeemAvailable` / `flushUsdc` | Holds — par only, pays `owner` |
| T7 | Compromised operator: chosen `routerData` / `targetData` | Holds inside the documented budget; **I-2**, **I-3** |
| T8 | Compromised operator: chosen order terms | Holds — shape, receiver, fee and floor pinned; budget in **L-4** |
| T9 | Compromised operator: cap accounting across days | **L-4** |
| T10 | Compromised operator: pause and revokes | **L-6** |
| T11 | Non-canonical `routerData` | Holds — no decoder divergence found; hardening in **I-2** |
| T12 | Executor or route counterparty keeps mUSDC | Holds — floor on measured deltas; `Overspent` bound |
| T13 | Old operator / old owner orders | Holds — epoch bump on both role changes |
| T14 | Owner setters and escape hatches | By design; side effects in **L-7**, **L-10** |
| T15 | Pending owner | **L-11** |
| T16 | Dependency change (Moonwell, DSLO, USDC blocklist) | **L-9**, **L-8** (frozen accrual), **I-4**, **I-5**; upgrade risk noted in section 9 |
| T17 | Re-entry during a guarded call | Holds — lock, plus the market stamp blocks own-order fills mid-call |
| T18 | DSLO standing allowance | Holds against verified DSLO source; least-privilege note **L-5** |

---

## 9. Invariant Verification

| ID | Property | On-chain | Verdict |
|---|---|---|---|
| I-1 | `floorBps <= 10_000` | Yes | holds (`:208`, `:481`) |
| I-2 | `maxMakerFeeUnits <= 1_000` | Yes | holds (`:487`) |
| I-3 | `1 hours <= maxOrderLife <= 30 days` | Yes | holds (`:493`) |
| I-4 | `cashDust <= 100e6` | Yes | holds (`:504`) |
| I-5 | each operator call leaves `opUsedToday <= opDailyCap` | Yes | holds (`:560-562`) |
| I-6 | `opUsedToday <= opDailyCap` across owner parameter changes | No | violated — lowering the cap leaves usage above it; safe direction (blocks further sales), no finding |
| I-7 | ownership moves only by set → accept; pending cleared on accept | Yes | holds (see L-11 for the cancel path) |
| I-8 | a salt is used at most once | Yes | holds (`:349`) |
| I-9 | an order is never live after `expiry`; `expiry <= now + maxOrderLife` at approval | Yes | holds (inclusive second, I-7 informational) |
| I-10 | every live order's remaining life is within the current `maxOrderLife` | No | violated → L-7 |
| I-11 | USDC proceeds only go to `owner` | Yes | holds |
| I-12 | router sale: `got >= ceil(claim × floorBps / 10_000)` at the accrued rate | Yes | holds (`:301-304`) |
| I-13 | every maker fill pays at least `floorBps` of the current claim | No | violated → L-8 (stored rate) |
| I-14 | cash is redeemed at par before any operator sale; orders fill only with no cash | No | violated → L-1, L-3, I-3 |
| I-15 | operator cannot withdraw, change parameters or unpause | Yes | holds (interference with owner orders: L-6) |
| I-16 | `opUsedToday` equals the claim the operator sold today | No | violated → L-4 |
| I-17 | `orderEpoch` only increases; old-epoch orders never live again | Yes | holds |
| I-18 | DSLO can pull mUSDC only for orders passing signature and predicate | No | holds against verified DSLO source; residual exposure L-5 |
| I-19 | cash cannot be emptied before a fill and restored after it | No | violated across blocks → L-1 (holds within one block) |
| I-20 | router allowance is zero outside `sellViaRouter` | Yes | holds (`:294`) |
| I-21 | `_lock` is 1 between transactions | Yes | holds |
| E-1 | operator loss per UTC day ≤ `opDailyCap × (1 − floorBps/10_000)` | No | violated → L-4 |
| E-2 | mUSDC is never sold below par while redeemable at par | No | violated → L-1, L-3 |

15 hold · 8 violated · 0 could not verify. Rows that depend on Moonwell behaviour (I-14, I-19, E-2) were answered from the reference source; see the next section.

---

## 10. Limits of this review

- **Moonwell source not verified against the deployment.** The mUSDC implementation (`0x85B3A4D84d5A6d5a8606968b223C3b4648D59D98`) is not on Sourcify and the explorer API was not reachable. The Moonwell analysis uses `MToken.sol` / `MErc20.sol` from the public `moonwell-fi/moonwell-contracts-v2` repository. The "no cash leaves without a stamp" conclusion, on which the M-1 fix depends, should be confirmed against the verified deployed source. The mUSDC delegator can be upgraded by Moonwell governance; an upgrade is outside any guard in MamoExit.
- **KyberSwap router and DSLO** were read from their verified sources on Base. The allowlisted executor was not reviewed.
- **No target code was executed.** No build, test, fuzz or coverage run was made (audit policy). All conclusions come from reading source; gas figures are estimates.
- **On-chain reads** (borrow cap, cash, supply rate, accrual sampling) were taken on 2026-12-20 around blocks 72,955,842–72,959,242 and describe that moment only.
- **Not in scope:** deployment scripts, constructor arguments, the off-chain operator bot and the keeper.
- **Prior reviews.** The repository contains round-1 and round-2 reports. They were used to identify the claimed fixes; findings here were derived independently on the pinned commit. Items the client accepted earlier (L-4, L-6, L-8) are restated because they still describe the code.
