// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import {MamoExit, IDSLO, IMToken, IERC20, IKyberRouter} from "../src/MamoExit.sol";

interface IStrategy {
    function recoverERC20(address token, address to, uint256 amount) external;
}

interface IDSLOFull {
    struct Signature { bytes orderSignature; bytes opSignature; }
    struct AmountData { uint256 makingAmount; uint256 takingAmount; uint256 thresholdAmount; }
    struct FillOrderParams { IDSLO.Order order; Signature signature; uint32 opExpireTime; address target; bytes callbackData; }
    struct DSOrder { bytes32 orderHash; uint32 opExpireTime; }
    function fillOrderTo(FillOrderParams calldata params, AmountData memory amountData, address sender)
        external returns (uint256, uint256, uint256);
    function updateDSOrderSigner(address) external;
    function hashDSOrder(DSOrder memory) external view returns (bytes32);
    function owner() external view returns (address);
}

contract MamoExitForkTest is Test {
    address constant OWNER = 0x10f76316eB9f132a72E62481018F00cfEe326E15; // Pawthereum 2-of-4 Safe
    IStrategy constant STRAT = IStrategy(0xA5CF54d5EE226F695BC6Ad2931F9520d0f2C1B53);
    IMToken constant MUSDC = IMToken(0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22);
    IERC20 constant USDC = IERC20(0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913);
    IDSLOFull constant DSLO = IDSLOFull(0xcab2FA2eeab7065B45CBcF6E3936dDE2506b4f6C);
    address constant EXECUTOR = 0x8F10B468b06c6FD214B65F87778827F7D113f996; // Kyber executor
    address constant KYBER_FEE = 0x1111110f0f73C0b2eF09eC012Eae758b3E03A902;
    address constant BORROWER = 0x6f859aCDDD93a106777Da55c98Fd51f2A504fD7A; // performing Moonwell borrower

    address operator = makeAddr("operator");
    address attacker = makeAddr("attacker");
    address kyberOp;
    uint256 kyberOpKey;
    MamoExit exit;

    function setUp() public {
        vm.createSelectFork(vm.envString("BASE_RPC"));
        address deployed = vm.envOr("DEPLOYED", address(0));
        if (deployed != address(0)) {
            exit = MamoExit(payable(deployed)); // run the suite against the live deployment
            operator = exit.operator();
            vm.prank(OWNER);
            exit.setOpDailyCap(100_000e6); // match the suite's assumption (fork-only)
        } else {
            exit = new MamoExit(OWNER, operator, 8800, 100_000e6, EXECUTOR, KYBER_FEE);
        }
        uint256 bal = MUSDC.balanceOf(address(STRAT));
        vm.prank(OWNER);
        STRAT.recoverERC20(address(MUSDC), address(exit), bal);
        (kyberOp, kyberOpKey) = makeAddrAndKey("kyberOp");
    }

    // ---------------- helpers ----------------
    function _mForClaim(uint256 usdc) internal view returns (uint256) {
        return usdc * 1e18 / MUSDC.exchangeRateStored();
    }

    function _build(uint256 mIn, address recipient) internal returns (uint256 out, bytes memory data) {
        string[] memory cmd = new string[](7);
        cmd[0] = "python3"; cmd[1] = "-I"; cmd[2] = "scripts/kyber_build.py";
        cmd[3] = vm.toString(address(exit)); cmd[4] = vm.toString(mIn); cmd[5] = "50";
        cmd[6] = vm.toString(recipient);
        (out, data) = abi.decode(vm.ffi(cmd), (uint256, bytes));
    }

    function _decode(bytes memory data) internal pure returns (IKyberRouter.SwapExecutionParams memory p) {
        bytes memory args = new bytes(data.length - 4);
        for (uint256 i = 4; i < data.length; i++) args[i - 4] = data[i];
        p = abi.decode(args, (IKyberRouter.SwapExecutionParams));
    }

    function _encode(IKyberRouter.SwapExecutionParams memory p) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IKyberRouter.swap.selector, p);
    }

    function _repay(uint256 amount) internal {
        address payer = makeAddr("payer");
        deal(address(USDC), payer, amount);
        vm.startPrank(payer);
        USDC.approve(address(MUSDC), amount);
        (bool ok,) = address(MUSDC).call(abi.encodeWithSignature("repayBorrowBehalf(address,uint256)", BORROWER, amount));
        require(ok, "repay failed");
        vm.stopPrank();
    }

    function _order(uint256 salt, uint256 making, uint256 taking) internal view returns (IDSLO.Order memory o) {
        o.salt = salt;
        o.makerAsset = address(MUSDC);
        o.takerAsset = address(USDC);
        o.maker = address(exit);
        o.receiver = OWNER;
        o.makingAmount = making;
        o.takingAmount = taking;
        o.feeConfig = (uint256(300) << 160) | uint160(KYBER_FEE);
        o.getMakerAmount = abi.encodeWithSelector(IDSLO.getMakerAmount.selector, making, taking);
        o.getTakerAmount = abi.encodeWithSelector(IDSLO.getTakerAmount.selector, making, taking);
        o.predicate = exit.predicateFor(salt);
    }

    function _nextBlock() internal {
        vm.roll(block.number + 1);
        vm.warp(block.timestamp + 2);
    }

    function _fillSameBlock(IDSLO.Order memory o, uint256 takingAmount) internal returns (bool ok) {
        vm.prank(DSLO.owner());
        DSLO.updateDSOrderSigner(kyberOp);
        uint32 exp = uint32(block.timestamp + 300);
        IDSLOFull.FillOrderParams memory params =
            IDSLOFull.FillOrderParams(o, IDSLOFull.Signature("", _opSig(o, exp)), exp, makeAddr("taker"), "");
        address taker = makeAddr("taker");
        deal(address(USDC), taker, 200_000e6);
        vm.startPrank(taker);
        USDC.approve(address(DSLO), type(uint256).max);
        (ok,) = address(DSLO).call(
            abi.encodeWithSelector(IDSLOFull.fillOrderTo.selector, params, IDSLOFull.AmountData(0, takingAmount, 0), address(0))
        );
        vm.stopPrank();
    }

    function _opSig(IDSLO.Order memory o, uint32 exp) internal view returns (bytes memory) {
        bytes32 h = IDSLO(address(DSLO)).hashOrder(o);
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(kyberOpKey, DSLO.hashDSOrder(IDSLOFull.DSOrder(h, exp)));
        return abi.encodePacked(r, s_, v);
    }

    function _fill(IDSLO.Order memory o, uint256 takingAmount) internal returns (bool ok) {
        // Stand in for Kyber's off-chain co-signer (maker tests only; real routes need the real one).
        vm.prank(DSLO.owner());
        DSLO.updateDSOrderSigner(kyberOp);
        _nextBlock(); // fills are refused in a block that already touched the Moonwell market
        uint32 exp = uint32(block.timestamp + 300);
        IDSLOFull.FillOrderParams memory params =
            IDSLOFull.FillOrderParams(o, IDSLOFull.Signature("", _opSig(o, exp)), exp, makeAddr("taker"), "");
        address taker = makeAddr("taker");
        deal(address(USDC), taker, 200_000e6);
        vm.startPrank(taker);
        USDC.approve(address(DSLO), type(uint256).max);
        (ok,) = address(DSLO).call(
            abi.encodeWithSelector(IDSLOFull.fillOrderTo.selector, params, IDSLOFull.AmountData(0, takingAmount, 0), address(0))
        );
        vm.stopPrank();
    }

    // ---------------- recovery ----------------
    function test_recoverMovesWholePosition() public view {
        assertEq(MUSDC.balanceOf(address(STRAT)), 0);
        assertGt(exit.totalClaim(), 117_000e6);
    }

    // ---------------- taker path ----------------
    function test_sell_live75k() public {
        uint256 mIn = _mForClaim(75_000e6);
        (uint256 quoted, bytes memory data) = _build(mIn, address(exit));
        uint256 before = USDC.balanceOf(OWNER);
        vm.prank(operator);
        exit.sellViaRouter(mIn, quoted * 995 / 1000, block.timestamp + 60, data);
        uint256 got = USDC.balanceOf(OWNER) - before;
        console.log("75k claim quoted", quoted, "received", got);
        assertGe(got, 66_000e6);
        assertEq(USDC.balanceOf(address(exit)), 0);
    }

    function test_sell_minOutAndDeadline() public {
        uint256 mIn = _mForClaim(10_000e6);
        (uint256 quoted, bytes memory data) = _build(mIn, address(exit));
        vm.startPrank(operator);
        vm.expectRevert();
        exit.sellViaRouter(mIn, quoted * 2, block.timestamp + 60, data); // minUsdcOut unmet
        vm.expectRevert(MamoExit.Expired.selector);
        exit.sellViaRouter(mIn, 0, block.timestamp - 1, data);
        vm.stopPrank();
    }

    function test_sell_rejectsRedirectedOutput() public {
        uint256 mIn = _mForClaim(10_000e6);
        (, bytes memory data) = _build(mIn, attacker);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadRoute.selector, "dstReceiver"));
        exit.sellViaRouter(mIn, 0, block.timestamp + 60, data);
    }

    function test_sell_rejectsOperatorExecutorAndSrcReceiver() public {
        // Audit M-3: operator-chosen executor / srcReceivers / fees
        uint256 mIn = _mForClaim(10_000e6);
        (, bytes memory data) = _build(mIn, address(exit));
        IKyberRouter.SwapExecutionParams memory p = _decode(data);

        IKyberRouter.SwapExecutionParams memory q = _decode(data);
        q.callTarget = attacker;
        q.desc.srcReceivers[0] = attacker;
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadRoute.selector, "executor"));
        exit.sellViaRouter(mIn, 0, block.timestamp + 60, _encode(q));

        q = _decode(data);
        q.desc.srcReceivers[0] = attacker;
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadRoute.selector, "amount"));
        exit.sellViaRouter(mIn, 0, block.timestamp + 60, _encode(q));

        q = _decode(data);
        q.desc.feeReceivers = new address[](1);
        q.desc.feeReceivers[0] = attacker;
        q.desc.feeAmounts = new uint256[](1);
        q.desc.feeAmounts[0] = 1;
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadRoute.selector, "fees"));
        exit.sellViaRouter(mIn, 0, block.timestamp + 60, _encode(q));

        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadRoute.selector, "selector"));
        exit.sellViaRouter(mIn, 0, block.timestamp + 60, hex"8af033fb");
        assertEq(p.callTarget, EXECUTOR);
    }

    function test_sell_floorEnforced() public {
        vm.prank(OWNER);
        exit.setFloorBps(9990);
        uint256 mIn = _mForClaim(10_000e6);
        (, bytes memory data) = _build(mIn, address(exit));
        vm.prank(operator);
        vm.expectRevert();
        exit.sellViaRouter(mIn, 0, block.timestamp + 60, data);
    }

    function test_sell_dailyCap() public {
        vm.prank(OWNER);
        exit.setOpDailyCap(5_000e6);
        uint256 mIn = _mForClaim(10_000e6);
        (, bytes memory data) = _build(mIn, address(exit));
        vm.prank(operator);
        vm.expectRevert();
        exit.sellViaRouter(mIn, 0, block.timestamp + 60, data);
    }

    function test_sell_redeemsCashFirst() public {
        // Audit M-4: cash in the market is taken at par before any discounted sale.
        _repay(3_000e6);
        uint256 mIn = _mForClaim(5_000e6);
        (, bytes memory data) = _build(mIn, address(exit));
        uint256 before = USDC.balanceOf(OWNER);
        vm.prank(operator);
        exit.sellViaRouter(mIn, 0, block.timestamp + 60, data);
        assertEq(MUSDC.getCash(), 0);
        assertGe(USDC.balanceOf(OWNER) - before, 3_000e6 + 4_400e6);
    }

    function test_pause() public {
        vm.prank(operator);
        exit.pause();
        vm.prank(operator);
        vm.expectRevert(MamoExit.IsPaused.selector);
        exit.sellViaRouter(1, 0, block.timestamp, "");
        vm.prank(operator);
        vm.expectRevert(MamoExit.NotOwner.selector);
        exit.unpause();
        vm.prank(OWNER);
        exit.unpause();
        assertFalse(exit.paused());
    }

    function test_sell_onlyAuthorized() public {
        vm.prank(attacker);
        vm.expectRevert(MamoExit.NotAuthorized.selector);
        exit.sellViaRouter(1, 0, block.timestamp, "");
    }

    // ---------------- maker path ----------------
    function test_maker_fullFill() public {
        uint256 making = _mForClaim(5_000e6);
        IDSLO.Order memory o = _order(1, making, 4_750e6);
        vm.prank(operator);
        exit.approveMakerOrder(o, block.timestamp + 1 days);
        uint256 before = USDC.balanceOf(OWNER);
        assertTrue(_fill(o, 4_750e6));
        assertEq(USDC.balanceOf(OWNER) - before, 4_750e6);
    }

    function test_maker_partialFillThenExpiryStopsRemainder() public {
        // Audit M-1: after a partial fill, expiry must still stop the rest.
        uint256 making = _mForClaim(10_000e6);
        IDSLO.Order memory o = _order(2, making, 9_500e6);
        vm.prank(operator);
        exit.approveMakerOrder(o, block.timestamp + 1 hours);
        assertTrue(_fill(o, 1_000e6));
        vm.warp(block.timestamp + 2 hours);
        assertFalse(_fill(o, 1_000e6));
    }

    function test_maker_revokeAllSurvivesNewApproval() public {
        // Audit M-2: revokeAll then approving a new order must not re-arm the old one.
        IDSLO.Order memory a = _order(3, _mForClaim(5_000e6), 4_750e6);
        vm.prank(operator);
        exit.approveMakerOrder(a, block.timestamp + 1 days);
        assertTrue(_fill(a, 100e6)); // partially filled
        vm.prank(OWNER);
        exit.revokeAllMakerOrders();
        IDSLO.Order memory b = _order(4, _mForClaim(1_000e6), 990e6);
        vm.prank(operator);
        exit.approveMakerOrder(b, block.timestamp + 1 days);
        assertFalse(_fill(a, 100e6));
        assertTrue(_fill(b, 990e6));
    }

    function test_maker_ownerOperatorChangesKillOrders() public {
        // Audit M-5
        IDSLO.Order memory a = _order(5, _mForClaim(5_000e6), 4_750e6);
        vm.prank(operator);
        exit.approveMakerOrder(a, block.timestamp + 1 days);
        vm.prank(OWNER);
        exit.setOperator(makeAddr("newOperator"));
        assertFalse(_fill(a, 100e6));
    }

    function test_maker_noFillWhileCashAvailable() public {
        // Audit M-4
        IDSLO.Order memory a = _order(6, _mForClaim(5_000e6), 4_750e6);
        vm.prank(operator);
        exit.approveMakerOrder(a, block.timestamp + 1 days);
        _repay(1_000e6);
        assertFalse(_fill(a, 100e6));
    }

    function test_maker_floorRecheckedAtFill() public {
        // Audit L-1: raising the floor stops orders priced under it.
        IDSLO.Order memory a = _order(7, _mForClaim(5_000e6), 4_500e6); // 90c
        vm.prank(operator);
        exit.approveMakerOrder(a, block.timestamp + 1 days);
        vm.prank(OWNER);
        exit.setFloorBps(9500);
        assertFalse(_fill(a, 100e6));
    }

    function test_maker_rejectsBadOrders() public {
        uint256 m = _mForClaim(5_000e6);
        IDSLO.Order memory o = _order(10, m, 4_000e6);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "belowFloor"));
        exit.approveMakerOrder(o, block.timestamp + 1 days);

        o = _order(11, m, 4_750e6); o.receiver = attacker;
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "receiver"));
        exit.approveMakerOrder(o, block.timestamp + 1 days);

        o = _order(12, m, 4_750e6); o.allowedSender = attacker;
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "allowedSender"));
        exit.approveMakerOrder(o, block.timestamp + 1 days);

        o = _order(13, m, 4_750e6); o.feeConfig = (uint256(1) << 192) | (uint256(7_900) << 160) | uint160(attacker);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "takerFee"));
        exit.approveMakerOrder(o, block.timestamp + 1 days);

        o = _order(14, m, 4_750e6); o.feeConfig = (uint256(300) << 160) | uint160(attacker);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "feeRecipient"));
        exit.approveMakerOrder(o, block.timestamp + 1 days);

        o = _order(15, m, 4_750e6); o.predicate = "";
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "predicate"));
        exit.approveMakerOrder(o, block.timestamp + 1 days);

        o = _order(16, m, 4_750e6);
        o.getTakerAmount = abi.encodeWithSelector(IDSLO.getTakerAmount.selector, m, 1);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "getTakerAmount"));
        exit.approveMakerOrder(o, block.timestamp + 1 days);

        o = _order(17, m, 4_750e6); o.interaction = hex"01";
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "interaction"));
        exit.approveMakerOrder(o, block.timestamp + 1 days);

        o = _order(18, m, 4_750e6);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "expiry"));
        exit.approveMakerOrder(o, block.timestamp + 30 days);
    }

    function test_maker_unapprovedHashInvalid() public view {
        IDSLO.Order memory o = _order(20, _mForClaim(5_000e6), 1);
        assertEq(exit.isValidSignature(IDSLO(address(DSLO)).hashOrder(o), ""), bytes4(0xffffffff));
        assertEq(exit.isValidSignature(bytes32(0), ""), bytes4(0xffffffff));
    }

    function test_maker_revokeRequiresKnownOrder() public {
        // Audit L-6
        IDSLO.Order memory o = _order(21, _mForClaim(5_000e6), 4_750e6);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "unknown"));
        exit.revokeMakerOrder(o);
    }

    function test_r2_M1_noFillInBlockThatTouchedMarket() public {
        // Round-2 M-1: a taker can't drain cash, fill, and restore it in one transaction/block.
        IDSLO.Order memory a = _order(30, _mForClaim(5_000e6), 4_750e6);
        vm.prank(operator);
        exit.approveMakerOrder(a, block.timestamp + 1 days);
        _nextBlock();
        (bool ok,) = address(MUSDC).call(abi.encodeWithSignature("accrueInterest()"));
        require(ok);
        assertFalse(_fillSameBlock(a, 100e6)); // market touched earlier in this block
        assertTrue(_fill(a, 100e6)); // next block, untouched: fills
    }

    function test_r2_M2_dustDoesNotBlockMakerPath() public {
        // Round-2 M-2: dust cash (<= cashDust) must not switch off listings or fills.
        _repay(500_000); // $0.50 of real cash
        assertGt(MUSDC.getCash(), 0);
        IDSLO.Order memory a = _order(31, _mForClaim(5_000e6), 4_750e6);
        vm.prank(operator);
        exit.approveMakerOrder(a, block.timestamp + 1 days);
        assertTrue(_fill(a, 100e6));
    }

    function test_r2_M2_realCashRedeemedBeforeListing() public {
        _repay(2_000e6);
        uint256 before = USDC.balanceOf(OWNER);
        IDSLO.Order memory a = _order(32, _mForClaim(5_000e6), 4_750e6);
        vm.prank(operator);
        exit.approveMakerOrder(a, block.timestamp + 1 days);
        assertGe(USDC.balanceOf(OWNER) - before, 1_999e6); // cash taken at par first
        assertLe(MUSDC.getCash(), exit.cashDust());
    }

    function test_r2_L1_simpleSwapFlagRejected() public {
        uint256 mIn = _mForClaim(10_000e6);
        (, bytes memory data) = _build(mIn, address(exit));
        IKyberRouter.SwapExecutionParams memory q = _decode(data);
        q.desc.flags = q.desc.flags | 0x20;
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadRoute.selector, "flags"));
        exit.sellViaRouter(mIn, 0, block.timestamp + 60, _encode(q));
    }

    function test_r2_L3_cashRedeemedThenShortBalanceFailsClearly() public {
        uint256 bal = MUSDC.balanceOf(address(exit));
        (, bytes memory data) = _build(bal, address(exit)); // full-balance route
        _repay(2_000e6);
        vm.prank(operator);
        vm.expectRevert(MamoExit.BadParam.selector);
        exit.sellViaRouter(bal, 0, block.timestamp + 60, data);
    }

    // ---------------- redeem path ----------------
    function test_redeemAvailable() public {
        exit.redeemAvailable(); // clear any live dust cash first
        _repay(5_000e6);
        uint256 cash = MUSDC.getCash();
        uint256 before = USDC.balanceOf(OWNER);
        vm.prank(attacker);
        uint256 r = exit.redeemAvailable();
        assertEq(r, cash);
        assertEq(USDC.balanceOf(OWNER) - before, r);
        assertEq(USDC.balanceOf(attacker), 0);
    }

    // ---------------- owner controls ----------------
    function test_twoStepOwnership() public {
        address next = makeAddr("next");
        vm.prank(OWNER);
        exit.transferOwnership(next);
        assertEq(exit.owner(), OWNER);
        vm.prank(attacker);
        vm.expectRevert(MamoExit.NotOwner.selector);
        exit.acceptOwnership();
        vm.prank(next);
        exit.acceptOwnership();
        assertEq(exit.owner(), next);
    }

    function test_boundedSetters() public {
        vm.startPrank(OWNER);
        vm.expectRevert(MamoExit.BadParam.selector);
        exit.setMaxMakerFeeUnits(5_000);
        vm.expectRevert(MamoExit.BadParam.selector);
        exit.setMaxOrderLife(0);
        vm.expectRevert(MamoExit.BadParam.selector);
        exit.setFloorBps(10_001);
        vm.expectRevert(MamoExit.BadParam.selector);
        exit.withdrawToken(makeAddr("noCode"), OWNER, 1);
        vm.stopPrank();
    }

    function test_ownerCanWithdrawEverything() public {
        uint256 bal = MUSDC.balanceOf(address(exit));
        vm.prank(OWNER);
        exit.withdrawToken(address(MUSDC), OWNER, bal);
        assertEq(MUSDC.balanceOf(OWNER), bal);
    }

    function test_operatorCannotWithdrawOrReconfigure() public {
        vm.startPrank(operator);
        vm.expectRevert(MamoExit.NotOwner.selector);
        exit.withdrawToken(address(MUSDC), operator, 1);
        vm.expectRevert(MamoExit.NotOwner.selector);
        exit.setFloorBps(0);
        vm.expectRevert(MamoExit.NotOwner.selector);
        exit.setOperator(operator);
        vm.expectRevert(MamoExit.NotOwner.selector);
        exit.setRouterExecutor(attacker, true);
        vm.expectRevert(MamoExit.NotOwner.selector);
        exit.setOpDailyCap(type(uint256).max);
        vm.expectRevert(MamoExit.NotOwner.selector);
        exit.execute(address(MUSDC), 0, "");
        vm.stopPrank();
    }
}
