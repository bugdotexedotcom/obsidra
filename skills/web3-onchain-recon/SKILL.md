---
name: web3-onchain-recon
category: tooling
aliases: ["web3-onchain-recon"]
description: On-chain reconnaissance — block explorer APIs, proxy detection, admin discovery, transaction analysis, contract relationship mapping.
depends_on: []
---

# Web3 On-Chain Reconnaissance

Systematic on-chain recon for deployed smart contracts. Maps the attack surface before touching code.

## Phase 1: Contract Identification

### From a URL or dApp

1. Open the target dApp in the browser
2. Interact with it (connect wallet, view pages)
3. Check browser proxy/network logs for contract addresses in RPC calls
4. Look for `eth_call`, `eth_sendTransaction` targets
5. Check frontend JS source for hardcoded addresses:
   ```bash
   # After downloading JS bundles
   grep -oE '0x[a-fA-F0-9]{40}' bundle.js | sort -u
   ```

### From Etherscan / Block Explorer

```bash
# If you have an ETHERSCAN_API_KEY:
# Get contract source (verified contracts)
curl "https://api.etherscan.io/api?module=contract&action=getsourcecode&address=<addr>&apikey=$ETHERSCAN_API_KEY"

# Get ABI
curl "https://api.etherscan.io/api?module=contract&action=getabi&address=<addr>&apikey=$ETHERSCAN_API_KEY"

# Get creation tx (deployer address, constructor args)
curl "https://api.etherscan.io/api?module=contract&action=getcontractcreation&contractaddresses=<addr>&apikey=$ETHERSCAN_API_KEY"

# Get recent transactions
curl "https://api.etherscan.io/api?module=account&action=txlist&address=<addr>&startblock=0&endblock=99999999&sort=desc&page=1&offset=20&apikey=$ETHERSCAN_API_KEY"
```

Chain-specific API endpoints:
| Chain | API Base |
|-------|---------|
| Ethereum | `api.etherscan.io` |
| BSC | `api.bscscan.com` |
| Polygon | `api.polygonscan.com` |
| Arbitrum | `api.arbiscan.io` |
| Optimism | `api-optimistic.etherscan.io` |
| Base | `api.basescan.org` |
| Avalanche | `api.snowtrace.io` |

### Without API Key (browser-based)

Navigate to the block explorer directly:
- `etherscan.io/address/<addr>` — source, ABI, transactions
- `etherscan.io/address/<addr>#readContract` — call view functions
- `etherscan.io/address/<addr>#code` — verified source code

## Phase 2: Proxy and Upgrade Detection

Most production DeFi contracts are proxies. Identifying the implementation is required before auditing.

### Detection Checklist

1. **Is the bytecode minimal?** (<500 bytes usually means proxy)
2. **Does it have an `implementation()` function?**
3. **Check EIP-1967 storage slots** (see cast_onchain skill)
4. **Check EIP-1822 (UUPS)**: `proxiableUUID()` returns the implementation slot
5. **Check Diamond (EIP-2535)**: `facetAddresses()`, `facetFunctionSelectors()`

### Upgrade History

```bash
# Search for UpgradeEvent in transaction logs
# Topic0 for Upgraded(address): 0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b
curl "https://api.etherscan.io/api?module=logs&action=getLogs&address=<proxy_addr>&topic0=0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b&fromBlock=0&toBlock=latest&apikey=$ETHERSCAN_API_KEY"
```

Each log entry reveals a past implementation address — diff old vs new implementation to see what changed.

## Phase 3: Admin and Privilege Mapping

### Identify All Privileged Roles

```
owner() → single address (often multisig)
admin() → proxy admin
governance() → governance contract
guardian() → emergency actions
pauser() → can pause the protocol
```

### Classify Each Role

| Question | Why It Matters |
|----------|---------------|
| Is it an EOA or multisig? | EOA = single point of compromise |
| What can this role do? | Map every function it can call |
| Can it drain user funds directly? | Rug pull risk |
| Can it pause withdrawals? | Griefing/censorship risk |
| Is there a timelock? | Gives users time to exit |
| Can it upgrade the implementation? | Full code replacement = maximum risk |

### Timelock Detection

```bash
# Check if admin is a timelock
# Common timelock function signatures:
cast call <admin_addr> "delay()(uint256)" --rpc-url $RPC 2>/dev/null
cast call <admin_addr> "MINIMUM_DELAY()(uint256)" --rpc-url $RPC 2>/dev/null
```

## Phase 4: Transaction Pattern Analysis

### Recent Activity Profiling

Look at the last 50-100 transactions to understand:
- **What functions are called most?** (protocol's hot path)
- **Who calls them?** (users, bots, keepers, admin)
- **What's the typical value flow?** (ETH amounts, token amounts)
- **Any failed transactions?** (potential edge cases, reverts)
- **Admin actions?** (parameter changes, pauses, upgrades)

### High-Value Transaction Search

```bash
# Get internal transactions (token transfers, ETH movements)
curl "https://api.etherscan.io/api?module=account&action=txlistinternal&address=<addr>&startblock=0&endblock=99999999&sort=desc&page=1&offset=20&apikey=$ETHERSCAN_API_KEY"

# Get ERC20 token transfers
curl "https://api.etherscan.io/api?module=account&action=tokentx&address=<addr>&startblock=0&endblock=99999999&sort=desc&page=1&offset=20&apikey=$ETHERSCAN_API_KEY"
```

## Phase 5: Contract Relationship Mapping

### Dependency Graph

For the target contract, map:
1. **What contracts does it call?** (external dependencies)
2. **What contracts call it?** (upstream integrators)
3. **What oracles does it use?** (price feeds, VRF, automation)
4. **What tokens does it interact with?** (ERC20s, LP tokens, receipt tokens)
5. **What other protocols does it integrate with?** (Uniswap, Aave, Chainlink)

### Trust Boundaries

Draw the trust boundary:
- **Inside trust boundary**: contracts owned by the same team, covered by the same audit
- **Outside trust boundary**: external protocols, oracles, token contracts
- **Attack surface**: every cross-boundary call is a potential exploit vector

## Output Format

Document recon findings as:
```
## On-Chain Recon: <contract name>
- **Address**: 0x...
- **Chain**: Ethereum / BSC / Polygon / ...
- **Type**: Proxy (EIP-1967) / Direct / Diamond
- **Implementation**: 0x... (if proxy)
- **Admin**: 0x... (EOA / Multisig / Timelock)
- **Key roles**: owner, guardian, pauser
- **Timelock**: Yes (48h) / No
- **Verified source**: Yes / No
- **Dependencies**: Chainlink (price feed), Uniswap V3 (swap router)
- **TVL indicators**: X ETH in contract, Y USDC token balance
```
