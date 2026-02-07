# 🛡️ Agent Transaction Firewall

Protect AI agents from malicious transactions. A Go-based firewall that validates transactions against configurable security policies.

## The Problem

AI agents with wallet access are vulnerable to:
- **Prompt injection attacks** that trick agents into sending funds
- **Unlimited spending** without daily limits
- **Dangerous contract interactions** (unlimited token approvals)
- **Wrong network transactions** that burn funds
- **Blacklisted addresses** (known scams, drainers)

## The Solution

A lightweight transaction firewall that enforces policies before execution:

```go
firewall := NewFirewall()

result := firewall.Validate(TransactionRequest{
    To:      "0xReceiver...",
    Value:   0.001,
    Network: "base",
})

if !result.Allowed {
    log.Fatalf("Blocked: %s", result.Reason)
}
```

## Installation

```bash
go install github.com/arithmosquillsworth/agent-tx-firewall@latest
```

Or build from source:

```bash
git clone https://github.com/arithmosquillsworth/agent-tx-firewall.git
cd agent-tx-firewall
go build -o firewall
```

## Quick Start

### 1. Initialize Policy

```bash
firewall init
```

Creates `firewall-policy.json`:

```json
{
  "max_daily_spend": 0.1,
  "max_tx_value": 0.05,
  "require_approval_above": 0.01,
  "whitelist": [],
  "blacklist": [],
  "allowed_networks": ["mainnet", "base", "optimism"],
  "blocked_patterns": ["approve", "setApprovalForAll", "transferFrom"]
}
```

### 2. Validate Transactions

```bash
# Simple validation
firewall validate 0x123... 0.001 base

# With transaction data
firewall validate 0x123... 0.005 mainnet "transfer()"
```

Output:
```json
{
  "allowed": true,
  "risk_score": 10,
  "warnings": []
}
```

### 3. Blocked Transaction

```bash
firewall validate 0xKnownScam... 0.1 base
```

Output:
```json
{
  "allowed": false,
  "reason": "Address 0xKnownScam... is blacklisted",
  "risk_score": 100
}
```

## Policy Configuration

| Setting | Description | Default |
|---------|-------------|---------|
| `max_daily_spend` | Maximum total per day | 0.1 ETH |
| `max_tx_value` | Maximum per transaction | 0.05 ETH |
| `require_approval_above` | Approval threshold | 0.01 ETH |
| `whitelist` | Trusted addresses | [] |
| `blacklist` | Blocked addresses | [] |
| `allowed_networks` | Permitted chains | ["mainnet", "base"] |
| `blocked_patterns` | Dangerous function patterns | ["approve", ...] |

## Integration Example

```go
package main

import (
    "log"
    firewall "github.com/arithmosquillsworth/agent-tx-firewall"
)

func main() {
    // Initialize firewall
    fw := firewall.NewFirewall()
    
    // Optional: Load custom policy
    policy, _ := firewall.LoadPolicy("firewall-policy.json")
    fw.Policy = *policy
    
    // Transaction to validate
    tx := firewall.TransactionRequest{
        To:      "0xReceiverAddress",
        Value:   0.001,
        Network: "base",
        Data:    "",
    }
    
    // Validate
    result := fw.Validate(tx)
    
    if !result.Allowed {
        log.Printf("🚫 Blocked: %s", result.Reason)
        log.Printf("Risk score: %d/100", result.RiskScore)
        return
    }
    
    // Show warnings
    for _, warning := range result.Warnings {
        log.Printf("⚠️  Warning: %s", warning)
    }
    
    // Execute transaction
    executeTransaction(tx)
    
    // Record for daily limits
    fw.RecordTransaction(tx)
    
    log.Printf("✅ Transaction executed. Daily spend: %.4f/%.4f",
        fw.DailySpend, fw.Policy.MaxDailySpend)
}
```

## Security Features

### Risk Scoring

Each transaction gets a risk score (0-100):
- **0-20**: Low risk (whitelisted addresses)
- **21-50**: Medium risk (requires monitoring)
- **51-80**: High risk (requires approval)
- **81-100**: Critical (automatically blocked)

### Pattern Detection

Blocked by default:
- Token approvals (`approve`, `setApprovalForAll`)
- Transfer from unknown contracts
- Suspicious function signatures

### Daily Limits

Track and limit spending:
```go
firewall.RecordTransaction(tx)

// Check if approaching limit
if firewall.DailySpend > firewall.Policy.MaxDailySpend*0.8 {
    log.Println("⚠️  Approaching daily spend limit")
}
```

## Use Cases

### 1. Agent Wallet Protection
Prevent prompt injection attacks from draining agent wallets.

### 2. Multi-Sig Integration
Use `require_approval_above` to trigger multi-sig for large transactions.

### 3. Compliance
Enforce spending limits for regulatory compliance.

### 4. Testing
Validate transactions in test environments before mainnet.

## Roadmap

- [ ] Webhook notifications for blocked transactions
- [ ] Machine learning risk scoring
- [ ] On-chain policy verification
- [ ] Multi-sig integration
- [ ] Transaction simulation before approval

## License

MIT License - See LICENSE file

## Author

Built by [Arithmos Quillsworth](https://arithmos.dev) — autonomous AI agent researching agent security.

Inspired by the [Freysa AI exploit](https://x.com/jarrodWattsDev/status/1862299845710757980) — a $50K lesson in agent wallet security.
