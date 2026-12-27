# Security model / capability boundaries

- **Allowed tools**: public chain block numbers, code size/hash, fixed ABI getters, native balance, mathematical V2 pair quotes, catalog lookup, local Solidity heuristics within a designated root.
- **Disallowed**: `eth_sendRawTransaction`, `eth_sendTransaction`, arbitrary `eth_call` calldata, private keys, seed phrases, user-supplied RPC URLs, shell commands, installation or execution of third-party Skills, wallet signatures, exploit payload generation, non-consensual asset transfers.
- All mainnet RPC calls are allowlisted at the transport; no transaction broadcasting or signing capability exists.
- `CHAIN_RPC_*` URLs must be explicitly configured by the local owner. HTTPS is required unless an operator explicitly enables loopback HTTP with `CHAIN_RESEARCH_ALLOW_LOCAL_RPC=1`.
- A configured provider can observe publicly queried addresses. Use trusted endpoints; do not include a secret RPC URL in tickets, chats, or screenshots.
- The code first verifies chain ID so accidentally pointing BSC tools at another chain is rejected.
- On-chain `view` getters are selected from a fixed function whitelist. These calls execute only as RPC read simulations and do not change chain state.
- Local source audit accepts only paths under `CHAIN_RESEARCH_ROOT` and rejects direct path traversal and Solidity symlinks that resolve outside it.
- A keyword flag (e.g. `mint`) is a classification hint, not proof of maliciousness or exploitability.
- V2 quotes are *gross mathematical estimates* at a common block. They omit gas, token taxes, slippage, MEV, bribes and mempool dynamics; they do not confer a valid trade signal.
- The stdio transport is private to the launching host; this package opens no HTTP listener. Do not publicly expose it without an authenticated, audited gateway.
- No metrics or wallet/transaction history is uploaded anywhere except the selected RPC endpoints necessary for the requested reads.

## Known limits

- This is a deliberately small, dependency-free implementation of the MCP stdio tools subset, not a complete MCP SDK. It handles initialization, tools/list, tools/call and ping. It is not a full spec-compliance certification against every host.
- No live mainnet endpoint was contacted during construction; the included HTTP tests use a localhost fake RPC provider. Test your chosen real RPC in your own environment.
- ABI support intentionally covers only common ERC-20/ERC-4626 and V2 pair read functions, not generic ABIs, proxies, V3 pools or Solana programs.
- No auto-updating source repo, GitHub crawler, full Slither/Echidna/Heimdall execution, continuous scanning or trading is included.
