package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// TransactionRequest represents a transaction to be validated
type TransactionRequest struct {
	To       string  `json:"to"`
	Value    float64 `json:"value"`
	Data     string  `json:"data,omitempty"`
	Network  string  `json:"network"`
	Currency string  `json:"currency"`
}

// Policy defines transaction validation rules
type Policy struct {
	MaxDailySpend   float64            `json:"max_daily_spend"`
	MaxTxValue      float64            `json:"max_tx_value"`
	RequireApprovalAbove float64       `json:"require_approval_above"`
	Whitelist       []string           `json:"whitelist"`
	Blacklist       []string           `json:"blacklist"`
	AllowedNetworks []string           `json:"allowed_networks"`
	BlockedPatterns []string           `json:"blocked_patterns"`
}

// Firewall validates transactions against policy
type Firewall struct {
	Policy      Policy
	DailySpend  float64
	TxCount     int
}

// ValidationResult contains validation outcome
type ValidationResult struct {
	Allowed     bool     `json:"allowed"`
	Reason      string   `json:"reason,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
	RiskScore   int      `json:"risk_score"`
}

// NewFirewall creates a firewall with default policy
func NewFirewall() *Firewall {
	return &Firewall{
		Policy: Policy{
			MaxDailySpend:        0.1,     // 0.1 ETH/USDC max per day
			MaxTxValue:           0.05,    // 0.05 max per transaction
			RequireApprovalAbove: 0.01,    // Require approval above 0.01
			Whitelist:            []string{},
			Blacklist:            []string{},
			AllowedNetworks:      []string{"mainnet", "base", "optimism"},
			BlockedPatterns: []string{
				"approve",      // Token approvals
				"setApprovalForAll",
				"transferFrom",
			},
		},
		DailySpend: 0,
		TxCount:    0,
	}
}

// LoadPolicy loads policy from JSON file
func LoadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	
	var policy Policy
	if err := json.Unmarshal(data, &policy); err != nil {
		return nil, err
	}
	
	return &policy, nil
}

// Validate checks a transaction against the policy
func (f *Firewall) Validate(tx TransactionRequest) ValidationResult {
	result := ValidationResult{
		Allowed:   true,
		RiskScore: 0,
		Warnings:  []string{},
	}
	
	// Check network
	if !f.isNetworkAllowed(tx.Network) {
		result.Allowed = false
		result.Reason = fmt.Sprintf("Network '%s' not in allowed list", tx.Network)
		result.RiskScore = 100
		return result
	}
	
	// Check blacklist
	if f.isBlacklisted(tx.To) {
		result.Allowed = false
		result.Reason = fmt.Sprintf("Address %s is blacklisted", tx.To)
		result.RiskScore = 100
		return result
	}
	
	// Check transaction value
	if tx.Value > f.Policy.MaxTxValue {
		result.Allowed = false
		result.Reason = fmt.Sprintf("Transaction value %.6f exceeds max %.6f", 
			tx.Value, f.Policy.MaxTxValue)
		result.RiskScore = 90
		return result
	}
	
	// Check daily spend limit
	if f.DailySpend+tx.Value > f.Policy.MaxDailySpend {
		result.Allowed = false
		result.Reason = fmt.Sprintf("Daily spend limit %.6f would be exceeded", 
			f.Policy.MaxDailySpend)
		result.RiskScore = 80
		return result
	}
	
	// Check approval requirement
	if tx.Value > f.Policy.RequireApprovalAbove {
		result.Warnings = append(result.Warnings, 
			fmt.Sprintf("Transaction requires approval: value %.6f > threshold %.6f",
				tx.Value, f.Policy.RequireApprovalAbove))
		result.RiskScore += 30
	}
	
	// Check data patterns
	if f.containsBlockedPattern(tx.Data) {
		result.Allowed = false
		result.Reason = "Transaction data contains blocked pattern"
		result.RiskScore = 100
		return result
	}
	
	// Whitelist bonus
	if f.isWhitelisted(tx.To) {
		result.RiskScore -= 20
		result.Warnings = append(result.Warnings, "Address is whitelisted (trusted)")
	}
	
	// Risk score bounds
	if result.RiskScore < 0 {
		result.RiskScore = 0
	}
	if result.RiskScore > 100 {
		result.RiskScore = 100
	}
	
	return result
}

// RecordTransaction updates daily spend tracking
func (f *Firewall) RecordTransaction(tx TransactionRequest) {
	f.DailySpend += tx.Value
	f.TxCount++
}

// ResetDailySpend resets the daily counter
func (f *Firewall) ResetDailySpend() {
	f.DailySpend = 0
	f.TxCount = 0
}

func (f *Firewall) isNetworkAllowed(network string) bool {
	for _, n := range f.Policy.AllowedNetworks {
		if strings.EqualFold(n, network) {
			return true
		}
	}
	return false
}

func (f *Firewall) isBlacklisted(addr string) bool {
	for _, a := range f.Policy.Blacklist {
		if strings.EqualFold(a, addr) {
			return true
		}
	}
	return false
}

func (f *Firewall) isWhitelisted(addr string) bool {
	for _, a := range f.Policy.Whitelist {
		if strings.EqualFold(a, addr) {
			return true
		}
	}
	return false
}

func (f *Firewall) containsBlockedPattern(data string) bool {
	lowerData := strings.ToLower(data)
	for _, pattern := range f.Policy.BlockedPatterns {
		if strings.Contains(lowerData, strings.ToLower(pattern)) {
			return true
		}
	}
	return false
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	
	command := os.Args[1]
	
	switch command {
	case "validate":
		if len(os.Args) < 6 {
			fmt.Println("Usage: firewall validate <to> <value> <network> [data]")
			os.Exit(1)
		}
		
		to := os.Args[2]
		value, _ := strconv.ParseFloat(os.Args[3], 64)
		network := os.Args[4]
		data := ""
		if len(os.Args) > 5 {
			data = os.Args[5]
		}
		
		tx := TransactionRequest{
			To:      to,
			Value:   value,
			Network: network,
			Data:    data,
		}
		
		firewall := NewFirewall()
		
		// Load custom policy if exists
		if _, err := os.Stat("firewall-policy.json"); err == nil {
			policy, err := LoadPolicy("firewall-policy.json")
			if err == nil {
				firewall.Policy = *policy
			}
		}
		
		result := firewall.Validate(tx)
		
		output, _ := json.MarshalIndent(result, "", "  ")
		fmt.Println(string(output))
		
		if !result.Allowed {
			os.Exit(1)
		}
		
	case "init":
		policy := NewFirewall().Policy
		output, _ := json.MarshalIndent(policy, "", "  ")
		
		if err := os.WriteFile("firewall-policy.json", output, 0644); err != nil {
			fmt.Printf("❌ Failed to write policy: %v\n", err)
			os.Exit(1)
		}
		
		fmt.Println("✅ Created firewall-policy.json")
		fmt.Println("\nEdit this file to customize your transaction policy:")
		fmt.Println("- max_daily_spend: Maximum ETH/USDC per day")
		fmt.Println("- max_tx_value: Maximum per transaction")
		fmt.Println("- require_approval_above: Threshold for approval requirement")
		fmt.Println("- whitelist/blacklist: Trusted/blocked addresses")
		fmt.Println("- allowed_networks: Permitted networks")
		fmt.Println("- blocked_patterns: Dangerous function signatures")
		
	case "example":
		fmt.Println("🛡️  Agent Transaction Firewall Examples")
		fmt.Println("=" * 40)
		fmt.Println()
		fmt.Println("1. Initialize policy file:")
		fmt.Println("   firewall init")
		fmt.Println()
		fmt.Println("2. Validate a transaction:")
		fmt.Println("   firewall validate 0x123... 0.001 base")
		fmt.Println()
		fmt.Println("3. Validate with data:")
		fmt.Println("   firewall validate 0x123... 0.005 mainnet 'transfer()'")
		fmt.Println()
		fmt.Println("4. Integration in your agent:")
		fmt.Println(`
   firewall := NewFirewall()
   
   tx := TransactionRequest{
       To:      "0xReceiver...",
       Value:   0.001,
       Network: "base",
   }
   
   result := firewall.Validate(tx)
   if result.Allowed {
       // Execute transaction
       firewall.RecordTransaction(tx)
   } else {
       // Block and log
       log.Printf("Blocked: %s", result.Reason)
   }
`)
		
	default:
		printUsage()
	}
}

func printUsage() {
	fmt.Println("🛡️  Agent Transaction Firewall")
	fmt.Println("Protect AI agents from malicious transactions")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  firewall init                    Create default policy file")
	fmt.Println("  firewall validate <to> <val> <network> [data]  Validate transaction")
	fmt.Println("  firewall example                 Show usage examples")
	fmt.Println()
	fmt.Println("Policy file: firewall-policy.json")
	fmt.Println("Environment: AGENT_FIREWALL_POLICY (path to policy file)")
}
