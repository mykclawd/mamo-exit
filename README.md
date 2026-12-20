# MamoExit

Exit contract for a Moonwell mUSDC (Base) position recovered from a Mamo strategy.

- `src/MamoExit.sol` — the contract (owner-controlled; operator can only sell to owner above a price floor)
- `test/MamoExit.t.sol` — Base fork tests (`BASE_RPC=<rpc> forge test`, needs `forge install foundry-rs/forge-std`)
- `scripts/kyber_build.py` — KyberSwap route + calldata builder used by tests/operator
