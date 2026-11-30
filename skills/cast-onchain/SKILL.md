---
name: cast-onchain
category: tooling
aliases: ["cast-onchain"]
description: Cast CLI playbook for on-chain interaction — read storage, decode ABIs, query contracts, trace transactions.
depends_on: []
---

# Cast CLI Playbook

Cast is Foundry's CLI for interacting with deployed contracts and on-chain state. Essential for black-box web3 recon.

## Read Contract State

```bash
# Call a view function (no tx, free)
cast call <contract> "balanceOf(address)(uint256)" <address> --rpc-url https://eth.llamarpc.com

# Read raw storage slot
cast storage <contract> <slot> --rpc-url https://eth.llamarpc.com

# Read storage slot 0 (often owner or implementation)
cast storage <contract> 0 --rpc-url https://eth.llamarpc.com

# Read EIP-1967 implementation slot (proxy detection)
cast storage <contract> 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url https://eth.llamarpc.com

# Read EIP-1967 admin slot
cast storage <contract> 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103 --rpc-url https://eth.llamarpc.com

# Read multiple storage slots (map entire layout)
for i in $(seq 0 20); do echo "Slot $i: $(cast storage <contract> $i --rpc-url https://eth.llamarpc.com)"; done
```

## Contract Inspection

```bash
# Get contract bytecode (is it a proxy? is it self-destructed?)
cast code <contract> --rpc-url https://eth.llamarpc.com

# Get deployed bytecode size
cast code <contract> --rpc-url https://eth.llamarpc.com | wc -c

# Decode function signature from selector
cast 4byte 0xa9059cbb

# Decode calldata
cast calldata-decode "transfer(address,uint256)" <calldata>

# Get ABI from Etherscan-verified contract
cast interface <contract> --etherscan-api-key <key>

# Get full source from Etherscan
cast etherscan-source <contract> --etherscan-api-key <key>
```

## Transaction Analysis

```bash
# Get transaction details
cast tx <txhash> --rpc-url https://eth.llamarpc.com

# Get transaction receipt (logs, gas used, status)
cast receipt <txhash> --rpc-url https://eth.llamarpc.com

# Decode transaction input
cast calldata-decode "functionName(type1,type2)" <input_data>

# Pretty-print transaction
cast run <txhash> --rpc-url https://eth.llamarpc.com
```

## Proxy Detection Flow

Identifying proxies is critical — the implementation contract has the real logic.

```bash
CONTRACT="0x..."
RPC="https://eth.llamarpc.com"

# 1. Check EIP-1967 implementation slot
IMPL=$(cast storage $CONTRACT 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url $RPC)
echo "EIP-1967 implementation: $IMPL"

# 2. If zero, check EIP-1967 beacon slot
BEACON=$(cast storage $CONTRACT 0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50 --rpc-url $RPC)
echo "Beacon: $BEACON"

# 3. Check slot 0 (OpenZeppelin legacy proxy)
SLOT0=$(cast storage $CONTRACT 0 --rpc-url $RPC)
echo "Slot 0: $SLOT0"

# 4. Try calling implementation() directly
cast call $CONTRACT "implementation()(address)" --rpc-url $RPC 2>/dev/null

# 5. Try admin()
cast call $CONTRACT "admin()(address)" --rpc-url $RPC 2>/dev/null

# 6. Try owner()
cast call $CONTRACT "owner()(address)" --rpc-url $RPC 2>/dev/null
```

## Admin and Privilege Discovery

```bash
CONTRACT="0x..."
RPC="https://eth.llamarpc.com"

# Common admin getters
cast call $CONTRACT "owner()(address)" --rpc-url $RPC 2>/dev/null
cast call $CONTRACT "admin()(address)" --rpc-url $RPC 2>/dev/null
cast call $CONTRACT "governance()(address)" --rpc-url $RPC 2>/dev/null
cast call $CONTRACT "guardian()(address)" --rpc-url $RPC 2>/dev/null
cast call $CONTRACT "pendingOwner()(address)" --rpc-url $RPC 2>/dev/null

# AccessControl: check DEFAULT_ADMIN_ROLE
cast call $CONTRACT "getRoleMemberCount(bytes32)(uint256)" 0x0000000000000000000000000000000000000000000000000000000000000000 --rpc-url $RPC 2>/dev/null

# Pausable state
cast call $CONTRACT "paused()(bool)" --rpc-url $RPC 2>/dev/null
```

## Encoding and Conversion

```bash
# ABI-encode function call
cast calldata "transfer(address,uint256)" 0xRecipient 1000000

# Keccak256
cast keccak "Transfer(address,address,uint256)"

# Convert between formats
cast --to-wei 1.5 ether          # 1500000000000000000
cast --from-wei 1500000000000000000  # 1.5
cast --to-hex 255                 # 0xff
cast --to-dec 0xff                # 255
cast --to-base 255 16             # ff
cast --to-bytes32 "hello"         # 0x68656c6c6f...

# Address checksum
cast --to-checksum-address 0xdead...
```

## Chain-Specific RPCs (free, no key)

| Chain | RPC |
|-------|-----|
| Ethereum | `https://eth.llamarpc.com` |
| BSC | `https://bsc-dataseed.binance.org` |
| Polygon | `https://rpc.ankr.com/polygon` |
| Arbitrum | `https://arb1.arbitrum.io/rpc` |
| Optimism | `https://mainnet.optimism.io` |
| Avalanche | `https://rpc.ankr.com/avalanche` |
| Base | `https://mainnet.base.org` |
| Fantom | `https://rpc.ftm.tools` |
| Gnosis | `https://rpc.gnosischain.com` |

## Block Explorer APIs

```bash
# Set for cast etherscan-source / cast interface
export ETHERSCAN_API_KEY="..."  # etherscan.io

# Chain-specific explorers (cast uses these automatically by chain ID)
# Polygon: polygonscan.com
# BSC: bscscan.com
# Arbitrum: arbiscan.io
# Optimism: optimistic.etherscan.io
```

## Worked Deep-Dive: The Storage-Read Investigation

A proxy-contract hypothesis ("admin slot mismatch after upgrade") closes
with four cast calls:

1. `cast storage <proxy> <slot>` — the raw slot from `slither-static`'s
   storage-layout output.
2. `cast abi-decode`/`--abi-decode` on the raw value against the
   expected type (address vs bytes32 confusion is the finding's
   mechanism).
3. `cast call <impl> "owner()"` — the implementation's view, vs the
   proxy's stored value: the mismatch is the takeover/precondition
   evidence.
4. `cast logs`/`cast run` for the upgrade transaction that produced the
   split (when required for the timeline).

Read-only throughout; every call and its raw output recorded in the work
directory as the finding's evidence chain.

## Discipline

On-chain interaction stays read-only unless the engagement includes the
contract's test scope; state-changing proofs run on forks
(`foundry-forge` pairing). RPC endpoints come from the engagement's
config; block numbers are recorded with every read so the evidence is
reproducible at that height.
