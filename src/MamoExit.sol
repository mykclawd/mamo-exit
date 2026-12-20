// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title MamoExit (v2)
/// @notice Holds Moonwell mUSDC (Base) recovered from a Mamo strategy and exits it to USDC.
///
/// Guarantees enforced onchain:
///   - USDC proceeds only ever go to `owner`.
///   - No sale settles below `floorBps` of the mUSDC's underlying claim, checked at execution time
///     (router sales) and on every fill (maker orders, via a DSLO predicate that calls back here).
///   - Before any operator sale, whatever Moonwell cash exists is redeemed at par first, and maker
///     orders only fill while the market has no cash.
///   - The operator (automation hot key) is bounded by: the floor, a daily claim cap, a fixed router
///     call shape with an executor allowlist, and public-only, fee-restricted maker orders. It cannot
///     withdraw, change parameters, or unpause.
///
/// Residual trust (documented, not enforceable): inside the floor, a compromised operator can still
/// route a router sale through counterparties it controls, so the floor and the daily cap together
/// are the worst-case loss budget of an operator compromise. Keep the floor close to the market.
///
/// Exit paths:
///   1. sellViaRouter     - take bids through the KyberSwap MetaAggregationRouterV2 (`swap` only)
///   2. approveMakerOrder - our own asks on KyberSwap DSLO, contract as EIP-1271 maker
///   3. redeemAvailable   - redeem from Moonwell when cash appears (permissionless)

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
    function approve(address, uint256) external returns (bool);
}

interface IMToken is IERC20 {
    function exchangeRateCurrent() external returns (uint256);
    function exchangeRateStored() external view returns (uint256);
    function getCash() external view returns (uint256);
    function redeemUnderlying(uint256) external returns (uint256);
    function accrualBlockTimestamp() external view returns (uint256);
}

interface IDSLO {
    struct Order {
        uint256 salt;
        address makerAsset;
        address takerAsset;
        address maker;
        address receiver;
        address allowedSender;
        uint256 makingAmount;
        uint256 takingAmount;
        uint256 feeConfig;
        bytes makerAssetData;
        bytes takerAssetData;
        bytes getMakerAmount;
        bytes getTakerAmount;
        bytes predicate;
        bytes interaction;
    }

    function hashOrder(Order calldata order) external view returns (bytes32);
    function cancelOrder(Order calldata order) external;
    function remainingRaw(bytes32 orderHash) external view returns (uint256);
    function getMakerAmount(uint256, uint256, uint256) external pure returns (uint256);
    function getTakerAmount(uint256, uint256, uint256) external pure returns (uint256);
    function eq(uint256 value, address target, bytes calldata data) external view returns (bool);
}

/// @dev KyberSwap MetaAggregationRouterV2 `swap` argument layout (verified source on Base).
interface IKyberRouter {
    struct SwapDescriptionV2 {
        address srcToken;
        address dstToken;
        address[] srcReceivers;
        uint256[] srcAmounts;
        address[] feeReceivers;
        uint256[] feeAmounts;
        address dstReceiver;
        uint256 amount;
        uint256 minReturnAmount;
        uint256 flags;
        bytes permit;
    }

    struct SwapExecutionParams {
        address callTarget;
        address approveTarget;
        bytes targetData;
        SwapDescriptionV2 desc;
        bytes clientData;
    }

    function swap(SwapExecutionParams calldata execution) external payable returns (uint256, uint256);
}

contract MamoExit {
    // ---- Base mainnet constants ----
    IMToken public constant MUSDC = IMToken(0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22); // Moonwell USDC
    IERC20 public constant USDC = IERC20(0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913);
    address public constant ROUTER = 0x6131B5fae19EA4f9D964eAc0408E4408b66337b5; // KyberSwap MetaAggregationRouterV2
    IDSLO public constant DSLO = IDSLO(0xcab2FA2eeab7065B45CBcF6E3936dDE2506b4f6C); // KyberSwap DS limit orders

    uint256 private constant BPS = 10_000;
    uint256 private constant FEE_UNITS = 100_000; // DSLO fee precision
    uint32 private constant MAX_FEE_UNITS_CAP = 1_000; // owner can never allow more than a 1% maker fee
    uint256 private constant ALLOWED_ROUTE_FLAGS = 0x200; // only the tracking bit the Kyber API sets; bans _SIMPLE_SWAP etc.
    uint256 private constant MAX_CASH_DUST = 100e6; // owner can't treat more than $100 of market cash as dust
    bytes4 private constant EIP1271_MAGIC = 0x1626ba7e;
    bytes4 private constant EIP1271_INVALID = 0xffffffff;

    struct MakerOrder {
        bytes32 hash;
        uint64 expiry;
        uint64 epoch;
        uint128 making;
        uint128 taking;
    }

    // ---- roles ----
    address public owner;
    address public pendingOwner;
    address public operator;
    bool public paused;

    // ---- risk parameters (owner-set) ----
    uint16 public floorBps; // min USDC per 1 USDC of underlying claim, in bps
    uint32 public maxMakerFeeUnits; // max DSLO maker-asset fee (FEE_UNITS precision)
    uint32 public maxOrderLife; // max seconds a maker order stays fillable
    uint256 public opDailyCap; // max underlying claim (USDC, 6dp) the operator may sell or list per UTC day
    address public kyberFeeRecipient; // only fee recipient a maker order may name
    uint256 public cashDust; // market cash at or below this is ignored by the maker path (anti-grief)
    mapping(address => bool) public routerExecutor; // allowed Kyber executors (callTarget / srcReceiver)

    // ---- operator accounting ----
    uint256 public opDay;
    uint256 public opUsedToday;

    // ---- maker orders ----
    uint64 public orderEpoch; // bumping it kills every outstanding maker order
    mapping(uint256 => MakerOrder) public makerOrders; // by salt
    mapping(bytes32 => uint256) public saltOfHash;

    uint256 private _lock = 1;

    event OwnershipTransferStarted(address indexed from, address indexed to);
    event OwnershipTransferred(address indexed from, address indexed to);
    event OperatorSet(address operator);
    event Paused(address by);
    event Unpaused();
    event FloorSet(uint16 floorBps);
    event MaxMakerFeeUnitsSet(uint32 v);
    event MaxOrderLifeSet(uint32 v);
    event OpDailyCapSet(uint256 v);
    event KyberFeeRecipientSet(address v);
    event RouterExecutorSet(address executor, bool allowed);
    event OrderEpochBumped(uint64 epoch);
    event CashDustSet(uint256 v);
    event Sold(uint256 mUsdcSpent, uint256 claimUsdc, uint256 usdcReceived);
    event Redeemed(uint256 usdcRedeemed);
    event PayoutDeferred(uint256 amount);
    event MakerOrderApproved(
        bytes32 indexed orderHash, uint256 indexed salt, uint256 makingAmount, uint256 takingAmount, uint256 expiry, uint256 feeConfig
    );
    event MakerOrderRevoked(bytes32 indexed orderHash, bool hardCancelled);

    error NotOwner();
    error NotAuthorized();
    error Reentrancy();
    error IsPaused();
    error Expired();
    error BelowFloor(uint256 usdcReceived, uint256 minRequired);
    error BadOrder(string reason);
    error BadRoute(string reason);
    error CapExceeded(uint256 used, uint256 cap);
    error CallFailed(bytes data);
    error Overspent();
    error RedeemFailed(uint256 code);
    error BadParam();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyAuthorized() {
        if (msg.sender != owner && msg.sender != operator) revert NotAuthorized();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert IsPaused();
        _;
    }

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(
        address _owner,
        address _operator,
        uint16 _floorBps,
        uint256 _opDailyCap,
        address _executor,
        address _kyberFeeRecipient
    ) {
        if (_owner == address(0) || _floorBps > BPS) revert BadParam();
        owner = _owner;
        operator = _operator;
        floorBps = _floorBps;
        maxMakerFeeUnits = 300; // 0.3%, what KyberSwap charges makers today
        maxOrderLife = 7 days;
        opDailyCap = _opDailyCap;
        kyberFeeRecipient = _kyberFeeRecipient;
        cashDust = 1e6; // $1
        if (_executor != address(0)) routerExecutor[_executor] = true;
        emit OwnershipTransferred(address(0), _owner);
        emit OperatorSet(_operator);
        emit FloorSet(_floorBps);
        emit MaxMakerFeeUnitsSet(300);
        emit MaxOrderLifeSet(7 days);
        emit OpDailyCapSet(_opDailyCap);
        emit KyberFeeRecipientSet(_kyberFeeRecipient);
        emit CashDustSet(1e6);
        if (_executor != address(0)) emit RouterExecutorSet(_executor, true);
    }

    // ------------------------------------------------------------------
    // Views
    // ------------------------------------------------------------------

    /// @notice Underlying USDC claim of `mAmount` mUSDC at the stored exchange rate (may lag; see exchangeRateCurrent).
    function claimOf(uint256 mAmount) public view returns (uint256) {
        return mAmount * MUSDC.exchangeRateStored() / 1e18;
    }

    function totalClaim() external view returns (uint256) {
        return claimOf(MUSDC.balanceOf(address(this)));
    }

    /// @notice DSLO predicate target: 1 if the maker order with `salt` may be filled right now.
    ///         DSLO evaluates the predicate on every fill, so this is re-checked for partial fills too.
    /// @dev    The cash check is point-in-time. To stop a taker from emptying cash before the fill and
    ///         restoring it in the fill callback, fills are refused in any block where the Moonwell market
    ///         was already touched (every mint/redeem/borrow/repay accrues first and stamps the block).
    ///         The floor uses the stored rate (this runs under staticcall); its staleness is bounded by
    ///         the time since the market's last accrual, i.e. supply APR x idle time.
    function orderLive(uint256 salt) public view returns (uint256) {
        MakerOrder memory m = makerOrders[salt];
        if (m.hash == bytes32(0) || paused || m.epoch != orderEpoch || block.timestamp > m.expiry) return 0;
        if (MUSDC.accrualBlockTimestamp() == block.timestamp) return 0;
        // If Moonwell has real cash, mUSDC is redeemable at par: never sell it below par then.
        if (MUSDC.getCash() > cashDust) return 0;
        uint256 claim = uint256(m.making) * MUSDC.exchangeRateStored() / 1e18;
        if (uint256(m.taking) * BPS < claim * floorBps) return 0;
        return 1;
    }

    /// @notice The exact predicate bytes a maker order with `salt` must carry.
    function predicateFor(uint256 salt) public view returns (bytes memory) {
        return abi.encodeWithSelector(
            IDSLO.eq.selector, uint256(1), address(this), abi.encodeWithSelector(this.orderLive.selector, salt)
        );
    }

    // ------------------------------------------------------------------
    // Exit path 1: take bids via KyberSwap aggregator
    // ------------------------------------------------------------------

    /// @notice Sell up to `mIn` mUSDC through KyberSwap `swap` with API-built calldata.
    ///         Any Moonwell cash is redeemed at par first. The calldata is decoded and must send
    ///         exactly `mIn` mUSDC to one allowlisted executor, with no fees and output to this
    ///         contract. Proceeds are measured by balance delta and must clear both `minUsdcOut`
    ///         and the floor.
    function sellViaRouter(uint256 mIn, uint256 minUsdcOut, uint256 deadline, bytes calldata routerData)
        external
        onlyAuthorized
        whenNotPaused
        nonReentrant
    {
        if (block.timestamp > deadline) revert Expired();
        if (MUSDC.getCash() > cashDust) _redeemAvailable(true);
        if (MUSDC.balanceOf(address(this)) < mIn) revert BadParam(); // cash was redeemed; rebuild the route
        _checkRoute(mIn, routerData);

        uint256 rate = MUSDC.exchangeRateCurrent();
        uint256 m0 = MUSDC.balanceOf(address(this));
        uint256 u0 = USDC.balanceOf(address(this));

        _approve(address(MUSDC), ROUTER, mIn);
        (bool ok, bytes memory ret) = ROUTER.call(routerData);
        if (!ok) revert CallFailed(ret);
        _approve(address(MUSDC), ROUTER, 0);

        uint256 m1 = MUSDC.balanceOf(address(this));
        if (m1 > m0 || m0 - m1 > mIn) revert Overspent();
        uint256 spent = m0 - m1;
        uint256 got = USDC.balanceOf(address(this)) - u0;

        uint256 claim = spent * rate / 1e18;
        uint256 minRequired = (claim * floorBps + BPS - 1) / BPS;
        if (minUsdcOut > minRequired) minRequired = minUsdcOut;
        if (claim == 0 || got == 0 || got < minRequired) revert BelowFloor(got, minRequired);
        _useCap(claim);

        _sendAllUsdcToOwner();
        emit Sold(spent, claim, got);
    }

    function _checkRoute(uint256 mIn, bytes calldata routerData) internal view {
        if (routerData.length < 4 || bytes4(routerData[:4]) != IKyberRouter.swap.selector) revert BadRoute("selector");
        IKyberRouter.SwapExecutionParams memory p = abi.decode(routerData[4:], (IKyberRouter.SwapExecutionParams));
        IKyberRouter.SwapDescriptionV2 memory d = p.desc;
        if (!routerExecutor[p.callTarget]) revert BadRoute("executor");
        if (p.approveTarget != address(0)) revert BadRoute("approveTarget");
        if (d.srcToken != address(MUSDC) || d.dstToken != address(USDC)) revert BadRoute("tokens");
        if (d.srcReceivers.length != 1 || d.srcAmounts.length != 1) revert BadRoute("srcReceivers");
        if (d.srcReceivers[0] != p.callTarget || d.srcAmounts[0] != mIn || d.amount != mIn) revert BadRoute("amount");
        if (d.feeReceivers.length != 0 || d.feeAmounts.length != 0) revert BadRoute("fees");
        if (d.dstReceiver != address(this)) revert BadRoute("dstReceiver");
        if (d.permit.length != 0) revert BadRoute("permit");
        if (d.flags & ~ALLOWED_ROUTE_FLAGS != 0) revert BadRoute("flags"); // no _SIMPLE_SWAP / fee / partial modes
    }

    // ------------------------------------------------------------------
    // Exit path 2: our own asks on KyberSwap limit orders (EIP-1271 maker)
    // ------------------------------------------------------------------

    /// @notice Approve a public KyberSwap DSLO ask for which this contract is the maker.
    ///         The order must carry `predicateFor(o.salt)`, so DSLO asks this contract on every fill.
    function approveMakerOrder(IDSLO.Order calldata o, uint256 expiry)
        external
        onlyAuthorized
        whenNotPaused
        nonReentrant
        returns (bytes32 orderHash)
    {
        if (o.maker != address(this)) revert BadOrder("maker");
        if (o.makerAsset != address(MUSDC)) revert BadOrder("makerAsset");
        if (o.takerAsset != address(USDC)) revert BadOrder("takerAsset");
        if (o.receiver != owner) revert BadOrder("receiver");
        if (o.allowedSender != address(0)) revert BadOrder("allowedSender");
        if (o.makingAmount == 0 || o.takingAmount == 0) revert BadOrder("amount");
        if (o.makingAmount > type(uint128).max || o.takingAmount > type(uint128).max) revert BadOrder("amount");
        if (o.makerAssetData.length != 0 || o.takerAssetData.length != 0) revert BadOrder("assetData");
        if (o.interaction.length != 0) revert BadOrder("interaction");
        if (expiry <= block.timestamp || expiry > block.timestamp + maxOrderLife) revert BadOrder("expiry");
        if (makerOrders[o.salt].hash != bytes32(0)) revert BadOrder("salt");
        if (keccak256(o.predicate) != keccak256(predicateFor(o.salt))) revert BadOrder("predicate");

        // Getters: empty, or the canonical proportional getters bound to this order's own amounts.
        if (o.getMakerAmount.length != 0) {
            bytes memory exp = abi.encodeWithSelector(IDSLO.getMakerAmount.selector, o.makingAmount, o.takingAmount);
            if (keccak256(o.getMakerAmount) != keccak256(exp)) revert BadOrder("getMakerAmount");
        }
        if (o.getTakerAmount.length != 0) {
            bytes memory exp = abi.encodeWithSelector(IDSLO.getTakerAmount.selector, o.makingAmount, o.takingAmount);
            if (keccak256(o.getTakerAmount) != keccak256(exp)) revert BadOrder("getTakerAmount");
        }

        // Fees: none, or a maker-asset fee to the KyberSwap fee recipient within the cap. DSLO takes a
        // maker-asset fee out of makingAmount, so our total outflow per fill is exactly the fill's making.
        if (o.feeConfig != 0) {
            address feeRecipient = address(uint160(o.feeConfig));
            uint32 feeUnits = uint32(o.feeConfig >> 160);
            if ((o.feeConfig >> 192) != 0) revert BadOrder("takerFee");
            if (feeRecipient != kyberFeeRecipient || feeRecipient == address(0)) revert BadOrder("feeRecipient");
            if (feeUnits > maxMakerFeeUnits) revert BadOrder("fee");
        }

        if (MUSDC.getCash() > cashDust) _redeemAvailable(false);
        if (MUSDC.getCash() > cashDust) revert BadOrder("cashAvailable");
        uint256 rate = MUSDC.exchangeRateCurrent();
        uint256 claim = o.makingAmount * rate / 1e18;
        if (claim == 0 || o.takingAmount * BPS < claim * floorBps) revert BadOrder("belowFloor");
        _useCap(claim);

        orderHash = DSLO.hashOrder(o);
        if (DSLO.remainingRaw(orderHash) != 0) revert BadOrder("used");
        makerOrders[o.salt] = MakerOrder({
            hash: orderHash,
            expiry: uint64(expiry),
            epoch: orderEpoch,
            making: uint128(o.makingAmount),
            taking: uint128(o.takingAmount)
        });
        saltOfHash[orderHash] = o.salt;

        // DSLO can only pull mUSDC for orders that pass isValidSignature (first fill) and orderLive (every fill).
        _approve(address(MUSDC), address(DSLO), type(uint256).max);
        emit MakerOrderApproved(orderHash, o.salt, o.makingAmount, o.takingAmount, expiry, o.feeConfig);
    }

    /// @notice Revoke one approved order and hard-cancel it on DSLO.
    function revokeMakerOrder(IDSLO.Order calldata o) external onlyAuthorized nonReentrant {
        bytes32 h = DSLO.hashOrder(o);
        MakerOrder storage m = makerOrders[o.salt];
        if (m.hash != h) revert BadOrder("unknown");
        m.expiry = 0;
        bool cancelled;
        try DSLO.cancelOrder(o) {
            cancelled = true;
        } catch {}
        emit MakerOrderRevoked(h, cancelled);
    }

    /// @notice Kill every outstanding maker order and remove DSLO's allowance.
    function revokeAllMakerOrders() external onlyAuthorized {
        _bumpEpoch();
    }

    /// @notice EIP-1271: valid only for an approved order that is live right now.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        uint256 salt = saltOfHash[hash];
        if (makerOrders[salt].hash != hash || hash == bytes32(0)) return EIP1271_INVALID;
        return orderLive(salt) == 1 ? EIP1271_MAGIC : EIP1271_INVALID;
    }

    /// @notice Forward any USDC held here to the owner.
    function flushUsdc() external nonReentrant {
        _sendAllUsdcToOwner();
    }

    // ------------------------------------------------------------------
    // Exit path 3: redeem from Moonwell when cash appears (permissionless)
    // ------------------------------------------------------------------

    function redeemAvailable() external nonReentrant returns (uint256) {
        return _redeemAvailable(false);
    }

    /// @dev Redeems min(cash, our claim). The USDC push to owner is non-fatal so a blocked transfer can't
    ///      cost us a cash window; deferred USDC stays here until `flushUsdc`.
    function _redeemAvailable(bool strictPayout) internal returns (uint256 redeemed) {
        uint256 cash = MUSDC.getCash();
        if (cash == 0) return 0;
        uint256 rate = MUSDC.exchangeRateCurrent();
        uint256 mine = MUSDC.balanceOf(address(this)) * rate / 1e18;
        if (mine == 0) return 0;
        redeemed = cash < mine ? cash : mine;
        uint256 code = MUSDC.redeemUnderlying(redeemed);
        if (code != 0) revert RedeemFailed(code);
        emit Redeemed(redeemed);
        if (strictPayout) {
            _sendAllUsdcToOwner();
        } else {
            uint256 bal = USDC.balanceOf(address(this));
            (bool ok, bytes memory ret) =
                address(USDC).call(abi.encodeWithSelector(IERC20.transfer.selector, owner, bal));
            if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) emit PayoutDeferred(bal);
        }
    }

    // ------------------------------------------------------------------
    // Pause
    // ------------------------------------------------------------------

    /// @notice Owner or operator can pause; only the owner can unpause.
    function pause() external onlyAuthorized {
        paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external onlyOwner {
        paused = false;
        emit Unpaused();
    }

    // ------------------------------------------------------------------
    // Owner controls
    // ------------------------------------------------------------------

    function setOperator(address _operator) external onlyOwner {
        operator = _operator;
        _bumpEpoch(); // orders approved under the old operator die with it
        emit OperatorSet(_operator);
    }

    function setFloorBps(uint16 _floorBps) external onlyOwner {
        if (_floorBps > BPS) revert BadParam();
        floorBps = _floorBps;
        emit FloorSet(_floorBps);
    }

    function setMaxMakerFeeUnits(uint32 v) external onlyOwner {
        if (v > MAX_FEE_UNITS_CAP) revert BadParam();
        maxMakerFeeUnits = v;
        emit MaxMakerFeeUnitsSet(v);
    }

    function setMaxOrderLife(uint32 v) external onlyOwner {
        if (v < 1 hours || v > 30 days) revert BadParam();
        maxOrderLife = v;
        emit MaxOrderLifeSet(v);
    }

    function setOpDailyCap(uint256 v) external onlyOwner {
        opDailyCap = v;
        emit OpDailyCapSet(v);
    }

    function setCashDust(uint256 v) external onlyOwner {
        if (v > MAX_CASH_DUST) revert BadParam();
        cashDust = v;
        emit CashDustSet(v);
    }

    function setKyberFeeRecipient(address v) external onlyOwner {
        kyberFeeRecipient = v;
        emit KyberFeeRecipientSet(v);
    }

    function setRouterExecutor(address executor, bool allowed) external onlyOwner {
        routerExecutor[executor] = allowed;
        emit RouterExecutorSet(executor, allowed);
    }

    /// @notice Two-step ownership transfer.
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0) || newOwner == address(this)) revert BadParam();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotOwner();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        pendingOwner = address(0);
        _bumpEpoch(); // outstanding orders name the old owner as receiver
    }

    /// @notice Withdraw any token (including mUSDC) to any address.
    function withdrawToken(address token, address to, uint256 amount) external onlyOwner {
        if (token.code.length == 0) revert BadParam();
        _safeTransfer(token, to, amount);
    }

    /// @notice Escape hatch for anything unforeseen.
    function execute(address target, uint256 value, bytes calldata data) external onlyOwner returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
        return ret;
    }

    receive() external payable {}

    // ------------------------------------------------------------------
    // Internal
    // ------------------------------------------------------------------

    function _useCap(uint256 claim) internal {
        if (msg.sender == owner) return;
        uint256 day = block.timestamp / 1 days;
        if (day != opDay) {
            opDay = day;
            opUsedToday = 0;
        }
        uint256 used = opUsedToday + claim;
        if (used > opDailyCap) revert CapExceeded(used, opDailyCap);
        opUsedToday = used;
    }

    function _bumpEpoch() internal {
        unchecked {
            orderEpoch += 1;
        }
        _approve(address(MUSDC), address(DSLO), 0);
        emit OrderEpochBumped(orderEpoch);
    }

    function _sendAllUsdcToOwner() internal {
        uint256 bal = USDC.balanceOf(address(this));
        if (bal != 0) _safeTransfer(address(USDC), owner, bal);
    }

    function _approve(address token, address spender, uint256 amount) internal {
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(IERC20.approve.selector, spender, amount));
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "approve failed");
    }

    function _safeTransfer(address token, address to, uint256 amount) internal {
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(IERC20.transfer.selector, to, amount));
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "transfer failed");
    }
}
