---
name: halmos-symbolic
category: tooling
description: Halmos symbolic execution for mechanically proving/disproving EVM smart contract properties — bounded model checking via symbolic EVM execution
depends_on: [foundry-forge]
---

# Halmos Symbolic Execution

Halmos is a symbolic testing tool for EVM smart contracts. It uses symbolic execution to explore all possible execution paths within bounded loops and call depths, proving whether a property holds for ALL inputs rather than just specific test cases. Foundry tests that pass with concrete values may fail under symbolic execution when edge-case inputs are found.

## When to Use

- A finding needs mechanical proof/disproof beyond concrete PoCs
- You need to verify an invariant holds for ALL possible inputs, not just tested ones
- Concrete fuzzing (Foundry fuzz) hasn't found a counterexample but the property is suspect
- Arithmetic overflow/underflow analysis with complex expressions
- Access control verification (does ANY path bypass the check?)

## Installation (sandbox)

```bash
pip install halmos

# Verify
halmos --version

# Halmos requires a Foundry project (forge build artifacts)
forge build
```

## Writing Symbolic Tests

Halmos runs standard Foundry test functions but treats all inputs as symbolic (unconstrained) values. The convention is `check_` prefix instead of `test_`.

### Basic Property Check

```solidity
// test/Halmos.t.sol
import "forge-std/Test.sol";
import "../src/Vault.sol";

contract VaultSymbolic is Test {
    Vault vault;

    function setUp() public {
        vault = new Vault();
    }

    // Halmos proves this for ALL uint256 values of amount
    function check_deposit_increases_balance(uint256 amount) public {
        vm.assume(amount > 0);
        vm.assume(amount <= address(this).balance);

        uint256 balBefore = vault.balanceOf(address(this));
        vault.deposit{value: amount}();
        uint256 balAfter = vault.balanceOf(address(this));

        assert(balAfter >= balBefore);
    }

    // Prove no unauthorized withdrawal is possible
    function check_no_unauthorized_withdraw(
        address caller,
        uint256 amount
    ) public {
        vm.assume(caller != address(this));

        uint256 ownerBalBefore = vault.balanceOf(address(this));
        vm.prank(caller);
        try vault.withdraw(amount) {
            // If it succeeded, owner balance must not decrease
            assert(vault.balanceOf(address(this)) >= ownerBalBefore);
        } catch {
            // Revert is acceptable
        }
    }
}
```

### Arithmetic Invariant

```solidity
// Prove share calculation is monotonic
function check_shares_monotonic(
    uint256 amount1,
    uint256 amount2,
    uint256 totalAssets,
    uint256 totalSupply
) public {
    vm.assume(totalAssets > 0);
    vm.assume(totalSupply > 0);
    vm.assume(amount1 <= amount2);
    vm.assume(amount2 <= type(uint128).max);
    vm.assume(totalAssets <= type(uint128).max);

    uint256 shares1 = (amount1 * totalSupply) / totalAssets;
    uint256 shares2 = (amount2 * totalSupply) / totalAssets;

    assert(shares2 >= shares1);
}
```

### Finding-Specific Verification

When verifying a specific finding:

```solidity
// Prove the finding: can rounding steal from depositors?
function check_rounding_steals(
    uint256 donationAmount,
    uint256 victimDeposit,
    uint256 attackerDeposit
) public {
    vm.assume(attackerDeposit > 0 && attackerDeposit <= 1e18);
    vm.assume(donationAmount > 0 && donationAmount <= 1e24);
    vm.assume(victimDeposit > 0 && victimDeposit <= 1e24);

    // Attacker deposits first
    vm.prank(attacker);
    vault.deposit(attackerDeposit);

    // Attacker donates to inflate share price
    token.transfer(address(vault), donationAmount);

    // Victim deposits
    vm.prank(victim);
    vault.deposit(victimDeposit);

    // Check: victim gets 0 shares (rounding attack succeeds)
    uint256 victimShares = vault.balanceOf(victim);

    // If this assert FAILS, Halmos found inputs where the attack works
    assert(victimShares > 0);
}
```

## Running Halmos

```bash
# Run all symbolic tests
halmos --contract VaultSymbolic

# Run specific check
halmos --contract VaultSymbolic --function check_deposit_increases_balance

# Increase loop bound (default 2, increase for complex loops)
halmos --loop 5

# Increase call depth for cross-contract calls
halmos --depth 3

# Set solver timeout (seconds)
halmos --solver-timeout-assertion 300

# Verbose output (shows counterexamples)
halmos -v

# Use specific solc version
halmos --solc-version 0.8.20
```

## Interpreting Results

| Result | Meaning | Action |
|--------|---------|--------|
| `[PASS]` | Property holds for all inputs within bounds | Finding is REFUTED (mechanically) |
| `[FAIL]` with counterexample | Property violated — Halmos found concrete inputs | Finding is CONFIRMED (mechanically) |
| `[ERROR]` timeout | Solver couldn't decide within time limit | Inconclusive — try reducing bounds or simplifying |
| `[ERROR]` unsupported opcode | Halmos doesn't support the opcode | Fall back to Foundry fuzz testing |

### Counterexample Extraction

When Halmos finds a `[FAIL]`, it prints the concrete counterexample values:
```
Counterexample:
  p_amount_uint256 = 0x0000...0001
  p_totalAssets_uint256 = 0x0000...ffff
```

Use these values to write a concrete Foundry test that reproduces the issue — this is your mechanical PoC.

## Limitations

- **Bounded**: Halmos checks up to `--loop N` iterations and `--depth N` call depth. A property that holds at bound 2 might fail at bound 10.
- **External calls**: Limited support for calls to unknown contracts. Mock external dependencies.
- **Storage**: Complex storage patterns (mappings of mappings, dynamic arrays) may be slow.
- **Gas**: Halmos ignores gas — a property that "holds" symbolically might revert on-chain due to gas limits.
- **Timeouts**: Complex arithmetic (division, modulo) can cause solver timeouts. Bound inputs with `vm.assume`.

## Workflow: Finding Verification

1. Read the finding's claimed vulnerability
2. Write a `check_` function that asserts the NEGATION of the claim (if the finding says X is possible, assert X is impossible)
3. Run Halmos — if it finds a counterexample, the finding is confirmed with mechanical proof
4. If Halmos passes, the finding is refuted within the tested bounds
5. Record the result: `[HALMOS-PASS]` (confirmed) or `[HALMOS-SAFE]` (refuted within bounds)

## Key Commands

```bash
# Install
pip install halmos

# Build first (Halmos needs Foundry artifacts)
forge build

# Run all checks
halmos

# Specific contract and function
halmos --contract MyTest --function check_invariant

# Increase bounds for thorough check
halmos --loop 10 --depth 5 --solver-timeout-assertion 600

# Get counterexample details
halmos -v --contract MyTest --function check_failing_property
```
