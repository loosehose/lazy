package config

import (
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// AzureConfig holds Azure-specific configuration for API calls.
type AzureConfig struct {
	TenantID       string
	SubscriptionID string
	Cred           *azidentity.DefaultAzureCredential
	Cloud          string
	OPSEC          *OPSECConfig
}

// OPSECConfig holds OPSEC-related settings for stealth operations.
type OPSECConfig struct {
	Enabled    bool
	MinDelayMs int
	MaxDelayMs int
	JitterPct  float64
	Quiet      bool
	Verbose    bool
}

// NewOPSECConfig returns default OPSEC configuration.
func NewOPSECConfig() *OPSECConfig {
	return &OPSECConfig{
		Enabled:    true,
		MinDelayMs: 100,
		MaxDelayMs: 500,
		JitterPct:  0.2,
		Quiet:      false,
		Verbose:    false,
	}
}
