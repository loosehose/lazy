package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/loosehose/lazy/internal/config"
	"github.com/loosehose/lazy/internal/opsec"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// OutputFormat represents the output format type.
type OutputFormat int

const (
	OutputJSON OutputFormat = iota
	OutputYAML
	OutputSignal
)

// Signal represents the output wrapper for structured results.
type Signal struct {
	Content      any       `json:"content"`
	StartedAt    time.Time `json:"started_at"`
	CompletedAt  time.Time `json:"completed_at,omitempty"`
	Status       int       `json:"status"`
	ErrorMessage *string   `json:"error_message,omitempty"`
}

// Lazy is the main application struct.
type Lazy struct {
	Version      string
	RootCmd      *cobra.Command
	AzureConfig  *config.AzureConfig
	OPSECConfig  *config.OPSECConfig
	OPSECClient  *opsec.Client
	OutputSignal *Signal
	OutputFormat OutputFormat
	OutputFile   *string
	StartedAt    time.Time
}

// NewLazy creates a new Lazy instance with default configuration.
func NewLazy(version string) *Lazy {
	return &Lazy{
		Version:      version,
		AzureConfig:  &config.AzureConfig{},
		OPSECConfig:  config.NewOPSECConfig(),
		OutputSignal: &Signal{Status: 0},
		OutputFormat: OutputJSON,
	}
}

// InitRootCommand initializes the root cobra command with global flags.
func (l *Lazy) InitRootCommand() {
	l.RootCmd = &cobra.Command{
		Use:   "lazy",
		Short: "Azure storage reconnaissance with OPSEC features",
		Long: `lazy is an Azure storage reconnaissance tool with OPSEC-aware features
for red team operations.

Features:
  - Storage account enumeration
  - Public access detection
  - Container and blob listing
  - Request jittering and UA rotation
  - Rate limit handling with backoff`,
		PersistentPreRunE:  l.persistentPreRun,
		PersistentPostRunE: l.persistentPostRun,
		SilenceUsage:       true,
		SilenceErrors:      true,
	}

	l.RootCmd.PersistentFlags().StringP("output", "o", "json", "Output format (json, yaml, signal)")
	l.RootCmd.PersistentFlags().StringP("file", "f", "", "Output file path (default: stdout)")
	l.RootCmd.PersistentFlags().String("cloud", "AzurePublic", "Azure cloud (AzurePublic, AzureGovernment, AzureChina)")

	l.RootCmd.PersistentFlags().Bool("opsec", true, "Enable OPSEC features (jitter, UA rotation)")
	l.RootCmd.PersistentFlags().Int("min-delay", 100, "Minimum delay between requests (ms)")
	l.RootCmd.PersistentFlags().Int("max-delay", 500, "Maximum delay between requests (ms)")
	l.RootCmd.PersistentFlags().Bool("quiet", false, "Suppress non-essential output")
	l.RootCmd.PersistentFlags().BoolP("verbose", "v", false, "Enable verbose output")

	l.RootCmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("lazy version %s\n", l.Version)
		},
	})
}

// persistentPreRun runs before any subcommand to set up auth and config.
func (l *Lazy) persistentPreRun(cmd *cobra.Command, args []string) error {
	l.StartedAt = time.Now()
	l.OutputSignal.StartedAt = l.StartedAt

	if err := l.parseOutputFormat(cmd); err != nil {
		return err
	}

	if err := l.parseOPSECConfig(cmd); err != nil {
		return err
	}

	l.OPSECClient = opsec.NewClient(l.OPSECConfig)
	l.AzureConfig.OPSEC = l.OPSECConfig

	if cmd.Name() == "version" || cmd.Name() == "help" {
		return nil
	}

	tenantID := os.Getenv("AZURE_TENANT_ID")
	if tenantID == "" {
		return fmt.Errorf("AZURE_TENANT_ID environment variable is required")
	}
	l.AzureConfig.TenantID = tenantID

	cloud, _ := cmd.Flags().GetString("cloud")
	l.AzureConfig.Cloud = cloud

	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return fmt.Errorf("failed to create Azure credentials: %w", err)
	}
	l.AzureConfig.Cred = cred

	return nil
}

// persistentPostRun runs after any subcommand to write output.
func (l *Lazy) persistentPostRun(cmd *cobra.Command, args []string) error {
	if cmd.Name() == "version" || cmd.Name() == "help" {
		return nil
	}

	l.OutputSignal.CompletedAt = time.Now()

	return l.writeOutput()
}

// parseOutputFormat parses and validates the output format flag.
func (l *Lazy) parseOutputFormat(cmd *cobra.Command) error {
	format, _ := cmd.Flags().GetString("output")
	switch strings.ToLower(format) {
	case "json":
		l.OutputFormat = OutputJSON
	case "yaml":
		l.OutputFormat = OutputYAML
	case "signal":
		l.OutputFormat = OutputSignal
	default:
		return fmt.Errorf("unsupported output format: %s (use json, yaml, or signal)", format)
	}

	if filePath, _ := cmd.Flags().GetString("file"); filePath != "" {
		l.OutputFile = &filePath
	}

	return nil
}

// parseOPSECConfig parses OPSEC-related flags.
func (l *Lazy) parseOPSECConfig(cmd *cobra.Command) error {
	l.OPSECConfig.Enabled, _ = cmd.Flags().GetBool("opsec")
	l.OPSECConfig.MinDelayMs, _ = cmd.Flags().GetInt("min-delay")
	l.OPSECConfig.MaxDelayMs, _ = cmd.Flags().GetInt("max-delay")
	l.OPSECConfig.Quiet, _ = cmd.Flags().GetBool("quiet")
	l.OPSECConfig.Verbose, _ = cmd.Flags().GetBool("verbose")

	return nil
}

// writeOutput writes the signal output to file or stdout.
func (l *Lazy) writeOutput() error {
	var data []byte
	var err error

	switch l.OutputFormat {
	case OutputJSON, OutputSignal:
		data, err = json.MarshalIndent(l.OutputSignal, "", "  ")
	case OutputYAML:
		data, err = yaml.Marshal(l.OutputSignal)
	}

	if err != nil {
		return fmt.Errorf("failed to marshal output: %w", err)
	}

	if l.OutputFormat != OutputYAML {
		data = append(data, '\n')
	}

	if l.OutputFile != nil {
		return os.WriteFile(*l.OutputFile, data, 0644)
	}

	_, err = os.Stdout.Write(data)
	return err
}

// SetError sets an error on the output signal.
func (l *Lazy) SetError(err error) {
	msg := err.Error()
	l.OutputSignal.ErrorMessage = &msg
	l.OutputSignal.Status = 1
}

// Context returns a context with timeout for operations.
func (l *Lazy) Context() context.Context {
	ctx, _ := context.WithTimeout(context.Background(), 5*time.Minute)
	return ctx
}
