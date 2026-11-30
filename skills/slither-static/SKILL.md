---
name: slither-static
category: tooling
aliases: ["slither-static"]
description: Slither static analysis playbook — installation, high-signal detectors, output interpretation, false positive triage.
depends_on: []
---

# Slither Static Analysis Playbook

Slither is Trail of Bits' static analysis framework for Solidity. Runs in seconds, catches real bugs.

## Installation (sandbox)

```bash
pip install slither-analyzer
# or
pip3 install slither-analyzer

# Verify
slither --version

# Slither needs solc — install via solc-select
pip install solc-select
solc-select install 0.8.20
solc-select use 0.8.20
```

If the project uses a specific Solidity version, match it:
```bash
# Check pragma in source
grep -rn "pragma solidity" contracts/ src/ | head -5
# Install matching version
solc-select install <version>
solc-select use <version>
```

## Running Slither

```bash
# Full analysis (all detectors)
slither .

# Foundry project
slither . --foundry-compile-all

# Hardhat project
slither . --hardhat-ignore-compile

# Specific contract
slither contracts/Vault.sol

# JSON output for parsing
slither . --json slither-output.json

# Exclude test/mock files
slither . --filter-paths "test|mock|script"
```

## High-Signal Detectors (prioritize these)

Run only the detectors most likely to find real bugs, skip the noise:

```bash
# Critical — almost always real bugs when they trigger
slither . --detect reentrancy-eth,reentrancy-no-eth,suicidal,arbitrary-send-eth,controlled-delegatecall,uninitialized-state

# High — real bugs but may need manual verification
slither . --detect locked-ether,incorrect-equality,reentrancy-events,unchecked-transfer,unused-return

# Access control focused
slither . --detect protected-vars,missing-zero-check,unprotected-upgrade,reused-constructor
```

### Detector Priority Tiers

**Tier 1 — Almost always exploitable:**
| Detector | What it finds |
|----------|--------------|
| `reentrancy-eth` | Reentrancy with ETH transfer |
| `reentrancy-no-eth` | Reentrancy without ETH (state manipulation) |
| `suicidal` | Unprotected selfdestruct |
| `arbitrary-send-eth` | Functions that send ETH to arbitrary addresses |
| `controlled-delegatecall` | User-controlled delegatecall target |
| `uninitialized-state` | State variables used before assignment |

**Tier 2 — Usually real, verify context:**
| Detector | What it finds |
|----------|--------------|
| `locked-ether` | Contract receives ETH but cannot send it |
| `incorrect-equality` | Dangerous strict equality (==) on balances |
| `unchecked-transfer` | ERC20 transfer return value not checked |
| `unused-return` | Return value of external call ignored |
| `unprotected-upgrade` | Upgrade function without access control |

**Tier 3 — Informational, useful for audit context:**
| Detector | What it finds |
|----------|--------------|
| `reentrancy-benign` | Reentrancy that only affects events |
| `shadowing-state` | State variable shadows parent |
| `missing-zero-check` | Address parameter not checked for zero |
| `calls-loop` | External calls inside loops (DoS risk) |

## Printers (information extraction)

```bash
# Human-readable summary of all contracts
slither . --print human-summary

# Function summary with visibility, modifiers, state changes
slither . --print function-summary

# Contract inheritance graph
slither . --print inheritance-graph

# Call graph
slither . --print call-graph

# All state variables with their readers and writers
slither . --print vars-and-auth

# Data dependency analysis
slither . --print data-dependency
```

`vars-and-auth` is the most useful for audit — shows which functions read/write each variable.

## False Positive Triage

Slither has a high false positive rate on some detectors. Triage order:

1. **Is the flagged function reachable?** Check if it's `internal` only called from safe contexts
2. **Is the flagged variable actually attacker-controlled?** Trace input sources
3. **Does the project use reentrancy guards?** Check for `nonReentrant` modifier
4. **Is the flagged transfer using SafeERC20?** `safeTransfer` handles return values
5. **Is it a test/mock file?** Skip findings in `test/`, `mock/`, `script/`

When reporting Slither findings:
- Always note the detector name: `[slither: reentrancy-eth]`
- Include the actual source line, not just the Slither output
- Verify the finding manually before reporting at Medium+ severity

## Common Build Issues

| Error | Fix |
|-------|-----|
| `solc not found` | `pip install solc-select && solc-select install <version>` |
| `Source not found` | Check remappings: `forge remappings` or check `remappings.txt` |
| `Compilation failed` | Try `forge build` first to verify the project compiles |
| `Permission denied` | `chmod +x $(which slither)` |
| `node_modules not found` | `npm install` first (Hardhat projects) |

## Worked Deep-Dive: Detector-Driven Triage on a Proxy Contract

`slither contracts/Target.sol` prints the detector set; the triage that
converts to live tests:

1. `delegatecall-loop`, `controlled-delegatecall` → ownership/takeover
   hypothesis: identify the caller-controlled target (from the storage
   layout printers) and the live entry that reaches it.
2. `uninitialized-state`, `uninitialized-local` → value-confusion
   hypothesis: which storage slot, what value does the live contract
   actually hold (read it on-chain — `cast-onchain` skills pair here).
3. Reentrancy detectors → the live race battery only where the external
   call is reachable from a state-changing entry with value.

The pattern: detector output names the mechanism; storage/ABI printers
(`--print storage-layout`, `--print function-summary`) give the concrete
addresses/slots; the live probes close. Reports cite the detector line +
the live proof, never the detector alone.

## Evidence Discipline

Slither runs on source the engagement provides (repo or
decompiled-reconstructed source — see `decompilers` for the pipeline).
Every finding binds: the detector output line, the printer evidence
(slot/ABI), and the live transaction/response. Detector-only findings are
`NEEDS-EVIDENCE` by definition.
