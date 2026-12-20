// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import {MamoExit, IDSLO, IMToken, IERC20} from "../src/MamoExit.sol";

interface IStrategy {
    function recoverERC20(address token, address to, uint256 amount) external;
    function owner() external view returns (address);
}

interface IDSLOFull {
    struct Signature { bytes orderSignature; bytes opSignature; }
    struct AmountData { uint256 makingAmount; uint256 takingAmount; uint256 thresholdAmount; }
    struct FillOrderParams { IDSLO.Order order; Signature signature; uint32 opExpireTime; address target; bytes callbackData; }
    function fillOrderTo(FillOrderParams calldata params, AmountData memory amountData, address sender)
        external returns (uint256, uint256, uint256);
    function updateDSOrderSigner(address) external;
    function hashDSOrder(DSOrder memory) external view returns (bytes32);
    function owner() external view returns (address);
    struct DSOrder { bytes32 orderHash; uint32 opExpireTime; }
}

contract MamoExitForkTest is Test {
    address constant OWNER = 0x10f76316eB9f132a72E62481018F00cfEe326E15;
    IStrategy constant STRAT = IStrategy(0xA5CF54d5EE226F695BC6Ad2931F9520d0f2C1B53);
    IMToken constant MUSDC = IMToken(0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22);
    IERC20 constant USDC = IERC20(0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913);
    IDSLOFull constant DSLO = IDSLOFull(0xcab2FA2eeab7065B45CBcF6E3936dDE2506b4f6C);

    address operator = makeAddr("operator");
    address attacker = makeAddr("attacker");
    MamoExit exit;

    function setUp() public {
        vm.createSelectFork(vm.envString("BASE_RPC"));
        exit = new MamoExit(OWNER, operator, 8800);
        uint256 bal = MUSDC.balanceOf(address(STRAT));
        vm.prank(OWNER);
        STRAT.recoverERC20(address(MUSDC), address(exit), bal);
    }

    function _mForClaim(uint256 usdc) internal view returns (uint256) {
        return usdc * 1e18 / MUSDC.exchangeRateStored();
    }

    function _build(uint256 mIn, uint256 slip, address recipient) internal returns (uint256 out, bytes memory data) {
        string[] memory cmd = new string[](7);
        cmd[0] = "python3"; cmd[1] = "-I"; cmd[2] = "scripts/kyber_build.py";
        cmd[3] = vm.toString(address(exit)); cmd[4] = vm.toString(mIn); cmd[5] = vm.toString(slip);
        cmd[6] = vm.toString(recipient);
        (out, data) = abi.decode(vm.ffi(cmd), (uint256, bytes));
    }

    // ---------------- recovery ----------------
    function test_recoverMovesWholePosition() public view {
        assertEq(MUSDC.balanceOf(address(STRAT)), 0);
        uint256 claim = exit.totalClaim();
        console.log("claim USDC (6dp)", claim);
        assertGt(claim, 117_000e6);
    }

    // ---------------- taker path ----------------
    function test_sellViaRouter_live10k() public {
        uint256 mIn = _mForClaim(10_000e6);
        (uint256 quoted, bytes memory data) = _build(mIn, 50, address(exit));
        uint256 before = USDC.balanceOf(OWNER);
        vm.prank(operator);
        exit.sellViaRouter(mIn, data);
        uint256 got = USDC.balanceOf(OWNER) - before;
        console.log("quoted", quoted, "received by owner", got);
        assertGe(got, 8_800e6);
        assertEq(USDC.balanceOf(address(exit)), 0);
    }

    function test_sellViaRouter_live80k() public {
        uint256 mIn = _mForClaim(80_000e6);
        (uint256 quoted, bytes memory data) = _build(mIn, 50, address(exit));
        uint256 before = USDC.balanceOf(OWNER);
        vm.prank(operator);
        exit.sellViaRouter(mIn, data);
        console.log("80k quoted", quoted, "received", USDC.balanceOf(OWNER) - before);
    }

    function test_sellViaRouter_recipientRedirect_reverts() public {
        uint256 mIn = _mForClaim(10_000e6);
        (, bytes memory data) = _build(mIn, 50, attacker);
        vm.prank(operator);
        vm.expectRevert();
        exit.sellViaRouter(mIn, data);
        assertEq(USDC.balanceOf(attacker), 0);
    }

    function test_sellViaRouter_floorEnforced() public {
        vm.prank(OWNER);
        exit.setFloorBps(9990);
        uint256 mIn = _mForClaim(10_000e6);
        (, bytes memory data) = _build(mIn, 50, address(exit));
        vm.prank(operator);
        vm.expectRevert();
        exit.sellViaRouter(mIn, data);
    }

    function test_sellViaRouter_onlyAuthorized() public {
        vm.prank(attacker);
        vm.expectRevert(MamoExit.NotAuthorized.selector);
        exit.sellViaRouter(1, "");
    }

    // ---------------- maker path ----------------
    function _order(uint256 making, uint256 taking) internal view returns (IDSLO.Order memory o) {
        o.salt = 123;
        o.makerAsset = address(MUSDC);
        o.takerAsset = address(USDC);
        o.maker = address(exit);
        o.receiver = OWNER;
        o.makingAmount = making;
        o.takingAmount = taking;
        o.getMakerAmount = abi.encodeWithSelector(IDSLO.getMakerAmount.selector, making, taking);
        o.getTakerAmount = abi.encodeWithSelector(IDSLO.getTakerAmount.selector, making, taking);
    }

    function test_makerOrder_fullFillThroughDSLO() public {
        uint256 making = _mForClaim(5_000e6);
        IDSLO.Order memory o = _order(making, 4_750e6); // 95c
        vm.prank(operator);
        bytes32 h = exit.approveMakerOrder(o, 1 days);
        assertEq(exit.isValidSignature(h, ""), bytes4(0x1626ba7e));

        // Stand in for Kyber's operator co-signer on the fork.
        (address opSigner, uint256 opKey) = makeAddrAndKey("kyberOp");
        vm.prank(DSLO.owner());
        DSLO.updateDSOrderSigner(opSigner);
        uint32 exp = uint32(block.timestamp + 300);
        bytes32 dsHash = DSLO.hashDSOrder(IDSLOFull.DSOrder(h, exp));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(opKey, dsHash);

        address taker = makeAddr("taker");
        deal(address(USDC), taker, 10_000e6);
        vm.startPrank(taker);
        USDC.approve(address(DSLO), type(uint256).max);
        uint256 before = USDC.balanceOf(OWNER);
        DSLO.fillOrderTo(
            IDSLOFull.FillOrderParams(o, IDSLOFull.Signature("", abi.encodePacked(r, s, v)), exp, taker, ""),
            IDSLOFull.AmountData(making, 0, 4_750e6),
            address(0)
        );
        vm.stopPrank();
        assertEq(USDC.balanceOf(OWNER) - before, 4_750e6);
        assertEq(MUSDC.balanceOf(taker), making);
    }

    function test_makerOrder_unapprovedOrderCannotFill() public {
        // An order that was never approved must not validate.
        IDSLO.Order memory o = _order(_mForClaim(5_000e6), 1);
        bytes32 h = DSLO_hash(o);
        assertEq(exit.isValidSignature(h, ""), bytes4(0xffffffff));
    }

    function DSLO_hash(IDSLO.Order memory o) internal view returns (bytes32) {
        return IDSLO(address(DSLO)).hashOrder(o);
    }

    function test_makerOrder_rejectsBadOrders() public {
        uint256 m = _mForClaim(5_000e6);
        IDSLO.Order memory o = _order(m, 4_000e6); // 80c < 88c floor
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "belowFloor"));
        exit.approveMakerOrder(o, 1 days);

        o = _order(m, 4_750e6);
        o.receiver = attacker;
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "receiver"));
        exit.approveMakerOrder(o, 1 days);

        o = _order(m, 4_750e6);
        o.getTakerAmount = abi.encodeWithSelector(IDSLO.getTakerAmount.selector, m, 1); // rate tamper
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "getTakerAmount"));
        exit.approveMakerOrder(o, 1 days);

        o = _order(m, 4_750e6);
        o.interaction = hex"01";
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "interaction"));
        exit.approveMakerOrder(o, 1 days);

        o = _order(m, 4_750e6);
        o.feeConfig = (uint256(5_000) << 160) | uint160(attacker); // 5% maker fee
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "fee"));
        exit.approveMakerOrder(o, 1 days);

        o = _order(m, 4_750e6);
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(MamoExit.BadOrder.selector, "lifetime"));
        exit.approveMakerOrder(o, 30 days);
    }

    function test_makerOrder_expiresAndRevokes() public {
        IDSLO.Order memory o = _order(_mForClaim(5_000e6), 4_750e6);
        vm.prank(operator);
        bytes32 h = exit.approveMakerOrder(o, 1 hours);
        vm.warp(block.timestamp + 2 hours);
        assertEq(exit.isValidSignature(h, ""), bytes4(0xffffffff));

        o.salt = 999;
        vm.prank(operator);
        h = exit.approveMakerOrder(o, 1 hours);
        vm.prank(OWNER);
        exit.revokeMakerOrder(o);
        assertEq(exit.isValidSignature(h, ""), bytes4(0xffffffff));
    }

    // ---------------- redeem path ----------------
    function test_redeemAvailable_takesCashToOwner() public {
        assertEq(exit.redeemAvailable(), 0); // market has no cash today
        // Simulate a real repayment (donations don't count: Moonwell tracks cash internally).
        address payer = makeAddr("payer");
        deal(address(USDC), payer, 5_000e6);
        vm.startPrank(payer);
        USDC.approve(address(MUSDC), 5_000e6);
        (bool ok,) = address(MUSDC).call(abi.encodeWithSignature("repayBorrowBehalf(address,uint256)", 0x6f859aCDDD93a106777Da55c98Fd51f2A504fD7A, 5_000e6));
        require(ok, "repay failed");
        vm.stopPrank();
        uint256 cash = MUSDC.getCash();
        console.log("cash after repay", cash);
        uint256 before = USDC.balanceOf(OWNER);
        vm.prank(attacker); // permissionless, but proceeds still go to owner
        uint256 r = exit.redeemAvailable();
        assertEq(r, cash);
        assertGe(r, 4_999e6);
        assertEq(USDC.balanceOf(OWNER) - before, r);
        assertEq(USDC.balanceOf(attacker), 0);
    }

    // ---------------- owner controls ----------------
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
        exit.execute(address(MUSDC), 0, "");
        vm.stopPrank();
    }
}
