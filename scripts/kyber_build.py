#!/usr/bin/env python3
"""Fetch a KyberSwap route mUSDC->USDC and build router calldata.
usage: kyber_build.py <sender/recipient> <mUSDC raw amount> [slippage_bps]
prints ABI-encoded (uint256 amountOut, bytes data) as 0x-hex for forge ffi, or JSON with --json."""
import json, sys, urllib.request
M = "0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22"; U = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
H = {"User-Agent": "curl/8", "x-client-id": "mamo-exit", "Content-Type": "application/json"}
def req(url, body=None):
    r = urllib.request.Request(url, data=json.dumps(body).encode() if body else None, headers=H)
    return json.load(urllib.request.urlopen(r, timeout=30))
args = [a for a in sys.argv[1:] if not a.startswith("--")]
who, amt = args[0], int(args[1]); slip = int(args[2]) if len(args) > 2 else 50
recip = args[3] if len(args) > 3 else who
rt = req(f"https://aggregator-api.kyberswap.com/base/api/v1/routes?tokenIn={M}&tokenOut={U}&amountIn={amt}")["data"]
b = req("https://aggregator-api.kyberswap.com/base/api/v1/route/build",
        {"routeSummary": rt["routeSummary"], "sender": who, "recipient": recip, "slippageTolerance": slip})
d = b["data"]
if "--json" in sys.argv:
    print(json.dumps({"router": d["routerAddress"], "amountIn": d["amountIn"], "amountOut": d["amountOut"], "data": d["data"]}))
else:
    out = int(d["amountOut"]); data = bytes.fromhex(d["data"][2:])
    enc = out.to_bytes(32, "big") + (64).to_bytes(32, "big") + len(data).to_bytes(32, "big") + data + b"\0" * ((32 - len(data) % 32) % 32)
    print("0x" + enc.hex())
