---
name: foundry-forge
category: tooling
aliases: ["foundry-forge"]
description: Foundry/Forge CLI playbook for building, testing, and fork-testing Solidity projects inside the sandbox.
depends_on: []
---

# Foundry / Forge CLI Playbook

Foundry is the standard Solidity development toolkit. Forge is the test runner and build tool.

## Installation (sandbox)

```bash
# Install Foundry via foundryup
curl -L https://foundry.paradigm.xyz | bash
source ~/.bashrc
foundryup

# Verify
forge --version
cast --version
```

If `foundryup` is already installed, just run `foundryup` to update.

## Project Detection

Look for these markers:
- `foundry.toml` — Foundry project root
- `remappings.txt` — dependency remapping
- `lib/` directory — git submodule dependencies (forge-std, openzeppelin, solmate)
- `src/` or `contracts/` — source directories

If only `hardhat.config.*` exists (no `foundry.toml`), Foundry can still compile:
```bash
forge build --contracts contracts/ --out out/
```

## Build

```bash
# Standard build
forge build

# Force rebuild (clear cache)
forge build --force

# Build with specific Solidity version
forge build --use 0.8.20

# Build with via-ir (needed for some stack-too-deep issues)
forge build --via-ir

# Show contract sizes (useful for spotting deployment bloat)
forge build --sizes
```

Common build failures and fixes:
- **Missing remappings**: `forge remappings > remappings.txt` then check paths
- **Missing deps**: `forge install OpenZeppelin/openzeppelin-contracts --no-commit`
- **Solc version mismatch**: check `pragma solidity` in source, set `solc_version` in `foundry.toml`
- **Stack too deep**: add `--via-ir` flag or set `via_ir = true` in `foundry.toml`

## Testing

```bash
# Run all tests
forge test

# Verbose output (show traces for failing tests)
forge test -vvv

# Maximum verbosity (show all traces including passing)
forge test -vvvv

# Run specific test function
forge test --match-test testTransferFrom -vvv

# Run specific test contract
forge test --match-contract VaultTest -vvv

# Run specific test file
forge test --match-path test/Vault.t.sol -vvv

# Gas report
forge test --gas-report
```

## Fork Testing (critical for exploit validation)

Fork testing runs against real mainnet state — proves exploits work against deployed contracts.

```bash
# Fork mainnet at latest block
forge test --fork-url https://eth.llamarpc.com -vvv

# Fork at specific block (reproducible)
forge test --fork-url https://eth.llamarpc.com --fork-block-number 19000000 -vvv

# Fork other chains
forge test --fork-url https://bsc-dataseed.binance.org -vvv          # BSC
forge test --fork-url https://rpc.ankr.com/polygon -vvv              # Polygon
forge test --fork-url https://arb1.arbitrum.io/rpc -vvv              # Arbitrum
forge test --fork-url https://mainnet.optimism.io -vvv               # Optimism
forge test --fork-url https://rpc.ankr.com/avalanche -vvv            # Avalanche
forge test --fork-url https://mainnet.base.org -vvv                  # Base
```

Free public RPCs (no API key needed):
- `https://eth.llamarpc.com` — Ethereum mainnet
- `https://rpc.ankr.com/eth` — Ethereum (Ankr)
- `https://bsc-dataseed.binance.org` — BSC
- `https://rpc.ankr.com/polygon` — Polygon

## Writing PoC Tests

Standard PoC structure for exploit validation:

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "forge-std/Test.sol";

contract ExploitTest is Test {
    // Target contracts
    address target = 0x...;  // deployed address (fork test)

    function setUp() public {
        // Fork setup: label addresses for trace readability
        vm.label(target, "TargetContract");
    }

    function testExploit() public {
        // 1. Snapshot initial state
        uint256 balanceBefore = token.balanceOf(attacker);

        // 2. Execute attack sequence
        vm.startPrank(attacker);
        // ... attack steps ...
        vm.stopPrank();

        // 3. Assert the HARM, not just the mechanism
        uint256 balanceAfter = token.balanceOf(attacker);
        assertGt(balanceAfter, balanceBefore, "Attacker should profit");
    }
}
```

Key cheatcodes for exploit PoCs:
- `vm.prank(addr)` / `vm.startPrank(addr)` — impersonate caller
- `vm.deal(addr, amount)` — set ETH balance
- `deal(address token, address to, uint256 amount)` — set ERC20 balance
- `vm.warp(timestamp)` — set block.timestamp
- `vm.roll(blockNumber)` — set block.number
- `vm.createSelectFork(rpcUrl, blockNumber)` — fork from specific block
- `vm.snapshot()` / `vm.revertTo(id)` — state snapshots
- `vm.expectRevert()` — assert revert
- `vm.record()` / `vm.accesses(addr)` — track storage access

## Inspection Commands

```bash
# ABI of a contract
forge inspect ContractName abi

# Storage layout (critical for proxy/upgrade audits)
forge inspect ContractName storage-layout

# Method identifiers (selector collisions)
forge inspect ContractName methods

# Bytecode
forge inspect ContractName bytecode
```

## Script Execution

```bash
# Dry run a script (no broadcast)
forge script script/Deploy.s.sol -vvv

# Simulate against fork
forge script script/Deploy.s.sol --fork-url https://eth.llamarpc.com -vvv
```

## Worked Deep-Dive: The Fork-Test Proof Pattern

A live hypothesis (say, a storage-confusion bug on a proxy upgrade):

1. `forge test --fork-url $RPC --match-test test_<hypothesis> -vvv` with
   the fork pinned to the current block (record the block number — the
   proof's timestamp).
2. The test executes the suspected sequence against the forked state: a
   benign assertion (an invariant or a marker value) that flips exactly
   when the bug exists.
3. The fork transcript (`-vvvv` trace) is the PoC evidence: deployed
   addresses, the exact call sequence, the state diff. Reports cite the
   test file + the trace; the live-chain proof (when required) repeats
   the sequence read-only or within the engagement's contract scope.

Sandbox discipline: forks run against RPC endpoints the engagement
provides; write transactions happen only on the fork or on the
engagement's test chain — never on mainnet state.

## Recording

PoC test files live in the task work directory (`test/PoC_*.t.sol` with
the fork URL/block recorded in the header comment); the forge command
line and the trace output are the evidence artifacts findings bind to.
