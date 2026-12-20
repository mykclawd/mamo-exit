// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title MamoExit
/// @notice Holds Moonwell mUSDC (Base) recovered from a Mamo strategy and exits it to USDC under hard,
///         onchain guarantees:
///           - every USDC proceed goes to `owner`, nowhere else
///           - no sale happens below `floorBps` of the mUSDC's underlying claim
///         An `operator` (hot key run by an automation) can trigger sales but can never move funds
///         elsewhere or sell under the floor. The owner can withdraw anything at any time.
///
///         Exit paths:
///           1. sellViaRouter   - take existing bids through the KyberSwap aggregator router (taker side)
///           2. approveMakerOrder + EIP-1271 - post our own asks on KyberSwap limit orders (maker side)
///           3. redeemAvailable - redeem directly from Moonwell whenever the market has cash (permissionless)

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
    function getMakerAmount(uint256, uint256, uint256) external pure returns (uint256);
    function getTakerAmount(uint256, uint256, uint256) external pure returns (uint256);
}

contract MamoExit {
    // ---- Base mainnet constants ----
    IMToken public constant MUSDC = IMToken(0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22); // Moonwell USDC
    IERC20 public constant USDC = IERC20(0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913);
    address public constant ROUTER = 0x6131B5fae19EA4f9D964eAc0408E4408b66337b5; // KyberSwap MetaAggregationRouterV2
    IDSLO public constant DSLO = IDSLO(0xcab2FA2eeab7065B45CBcF6E3936dDE2506b4f6C); // KyberSwap DS limit orders

    uint256 private constant BPS = 10_000;
    uint256 private constant FEE_UNITS = 100_000; // DSLO fee precision
    bytes4 private constant EIP1271_MAGIC = 0x1626ba7e;

    address public owner;
    address public operator;
    uint16 public floorBps; // min USDC paid per 1 USDC of underlying claim, in bps (e.g. 8800 = 88c)
    uint32 public maxMakerFeeUnits; // max DSLO maker-asset fee we accept (FEE_UNITS precision)
    uint32 public maxOrderLife; // seconds an approved maker order stays signable

    mapping(bytes32 => uint256) public makerOrderExpiry; // orderHash => unix expiry (0 = not approved)

    uint256 private _lock = 1;

    event OperatorSet(address operator);
    event FloorSet(uint16 floorBps);
    event OwnershipTransferred(address indexed from, address indexed to);
    event Sold(uint256 mUsdcSpent, uint256 claimUsdc, uint256 usdcReceived);
    event Redeemed(uint256 usdcReceived);
    event MakerOrderApproved(bytes32 indexed orderHash, uint256 makingAmount, uint256 takingAmount, uint256 expiry);
    event MakerOrderRevoked(bytes32 indexed orderHash);

    error NotOwner();
    error NotAuthorized();
    error Reentrancy();
    error BelowFloor(uint256 usdcReceived, uint256 minRequired);
    error BadOrder(string reason);
    error CallFailed(bytes data);
    error Overspent();
    error RedeemFailed(uint256 code);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyAuthorized() {
        if (msg.sender != owner && msg.sender != operator) revert NotAuthorized();
        _;
    }

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(address _owner, address _operator, uint16 _floorBps) {
        require(_owner != address(0), "owner=0");
        require(_floorBps <= BPS, "floor>100%");
        owner = _owner;
        operator = _operator;
        floorBps = _floorBps;
        maxMakerFeeUnits = 1_000; // 1%
        maxOrderLife = 7 days;
        emit OwnershipTransferred(address(0), _owner);
        emit OperatorSet(_operator);
        emit FloorSet(_floorBps);
    }

    // ------------------------------------------------------------------
    // Views
    // ------------------------------------------------------------------

    /// @notice Underlying USDC claim of `mAmount` mUSDC at the stored exchange rate.
    function claimOf(uint256 mAmount) public view returns (uint256) {
        return mAmount * MUSDC.exchangeRateStored() / 1e18;
    }

    /// @notice Total underlying USDC claim held by this contract.
    function totalClaim() external view returns (uint256) {
        return claimOf(MUSDC.balanceOf(address(this)));
    }

    // ------------------------------------------------------------------
    // Exit path 1: take bids via KyberSwap aggregator
    // ------------------------------------------------------------------

    /// @notice Sell up to `mIn` mUSDC through the KyberSwap router using API-built calldata.
    ///         The calldata is untrusted: the contract only approves `mIn` to the router and then checks
    ///         the actual USDC received against the floor. Proceeds go to `owner`.
    function sellViaRouter(uint256 mIn, bytes calldata routerData) external onlyAuthorized nonReentrant {
        uint256 rate = MUSDC.exchangeRateCurrent(); // accrue so the claim is not understated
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
        if (spent == 0 || got < minRequired) revert BelowFloor(got, minRequired);

        _sendAllUsdcToOwner();
        emit Sold(spent, claim, got);
    }

    // ------------------------------------------------------------------
    // Exit path 2: our own asks on KyberSwap limit orders (EIP-1271 maker)
    // ------------------------------------------------------------------

    /// @notice Approve a KyberSwap DSLO order for which this contract is the maker.
    ///         All economically relevant fields are validated onchain; the order hash is computed by DSLO.
    function approveMakerOrder(IDSLO.Order calldata o, uint256 lifetime)
        external
        onlyAuthorized
        nonReentrant
        returns (bytes32 orderHash)
    {
        if (o.maker != address(this)) revert BadOrder("maker");
        if (o.makerAsset != address(MUSDC)) revert BadOrder("makerAsset");
        if (o.takerAsset != address(USDC)) revert BadOrder("takerAsset");
        if (o.receiver != owner) revert BadOrder("receiver");
        if (o.makingAmount == 0 || o.takingAmount == 0) revert BadOrder("amount");
        if (o.makerAssetData.length != 0 || o.takerAssetData.length != 0) revert BadOrder("assetData");
        if (o.interaction.length != 0) revert BadOrder("interaction");
        if (lifetime == 0 || lifetime > maxOrderLife) revert BadOrder("lifetime");

        // Getters must be empty or the canonical proportional getters bound to this order's own amounts,
        // so the fill rate is always exactly takingAmount/makingAmount.
        if (o.getMakerAmount.length != 0) {
            bytes memory exp = abi.encodeWithSelector(IDSLO.getMakerAmount.selector, o.makingAmount, o.takingAmount);
            if (keccak256(o.getMakerAmount) != keccak256(exp)) revert BadOrder("getMakerAmount");
        }
        if (o.getTakerAmount.length != 0) {
            bytes memory exp = abi.encodeWithSelector(IDSLO.getTakerAmount.selector, o.makingAmount, o.takingAmount);
            if (keccak256(o.getTakerAmount) != keccak256(exp)) revert BadOrder("getTakerAmount");
        }

        // Maker-asset fees are pulled from us on top of makingAmount; count them against the price.
        uint256 makerCost = o.makingAmount;
        address feeRecipient = address(uint160(o.feeConfig));
        uint32 feeUnits = uint32(o.feeConfig >> 160);
        bool takerAssetFee = (o.feeConfig >> 192) != 0;
        if (feeRecipient != address(0) && feeUnits != 0 && !takerAssetFee) {
            if (feeUnits > maxMakerFeeUnits) revert BadOrder("fee");
            makerCost += (o.makingAmount * feeUnits + FEE_UNITS - 1) / FEE_UNITS;
        }

        uint256 rate = MUSDC.exchangeRateCurrent();
        uint256 claim = makerCost * rate / 1e18;
        if (o.takingAmount * BPS < claim * floorBps) revert BadOrder("belowFloor");

        orderHash = DSLO.hashOrder(o);
        uint256 expiry = block.timestamp + lifetime;
        makerOrderExpiry[orderHash] = expiry;

        // DSLO can only pull mUSDC for orders this contract signs (see isValidSignature).
        _approve(address(MUSDC), address(DSLO), type(uint256).max);
        emit MakerOrderApproved(orderHash, o.makingAmount, o.takingAmount, expiry);
    }

    /// @notice Revoke our signature for an order and hard-cancel it on DSLO.
    function revokeMakerOrder(IDSLO.Order calldata o) external onlyAuthorized nonReentrant {
        bytes32 h = DSLO.hashOrder(o);
        makerOrderExpiry[h] = 0;
        if (o.maker == address(this)) {
            try DSLO.cancelOrder(o) {} catch {}
        }
        emit MakerOrderRevoked(h);
    }

    /// @notice Stop all maker orders at once by removing DSLO's allowance.
    function revokeAllMakerOrders() external onlyAuthorized {
        _approve(address(MUSDC), address(DSLO), 0);
    }

    /// @notice EIP-1271. Only orders approved via approveMakerOrder and not yet expired are valid.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        uint256 exp = makerOrderExpiry[hash];
        if (exp != 0 && block.timestamp <= exp) return EIP1271_MAGIC;
        return 0xffffffff;
    }

    /// @notice Forward USDC that DSLO fills may have left here (receiver is owner, so normally none).
    function flushUsdc() external {
        _sendAllUsdcToOwner();
    }

    // ------------------------------------------------------------------
    // Exit path 3: redeem from Moonwell when cash appears (permissionless; proceeds always to owner)
    // ------------------------------------------------------------------

    function redeemAvailable() external nonReentrant returns (uint256 redeemed) {
        uint256 cash = MUSDC.getCash();
        if (cash == 0) return 0;
        uint256 rate = MUSDC.exchangeRateCurrent();
        uint256 mine = MUSDC.balanceOf(address(this)) * rate / 1e18;
        if (mine == 0) return 0;
        redeemed = cash < mine ? cash : mine;
        uint256 code = MUSDC.redeemUnderlying(redeemed);
        if (code != 0) revert RedeemFailed(code);
        _sendAllUsdcToOwner();
        emit Redeemed(redeemed);
    }

    // ------------------------------------------------------------------
    // Owner controls
    // ------------------------------------------------------------------

    function setOperator(address _operator) external onlyOwner {
        operator = _operator;
        emit OperatorSet(_operator);
    }

    function setFloorBps(uint16 _floorBps) external onlyOwner {
        require(_floorBps <= BPS, "floor>100%");
        floorBps = _floorBps;
        emit FloorSet(_floorBps);
    }

    function setMaxMakerFeeUnits(uint32 v) external onlyOwner {
        maxMakerFeeUnits = v;
    }

    function setMaxOrderLife(uint32 v) external onlyOwner {
        maxOrderLife = v;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "owner=0");
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }

    /// @notice Withdraw any token (including mUSDC) to any address.
    function withdrawToken(address token, address to, uint256 amount) external onlyOwner {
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
