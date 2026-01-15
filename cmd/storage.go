package cmd

import (
	"github.com/loosehose/lazy/internal/storage"
	"github.com/spf13/cobra"
)

// InitStorageCommand initializes the storage subcommands.
func (l *Lazy) InitStorageCommand() {
	storageCmd := &cobra.Command{
		Use:   "storage",
		Short: "Azure storage reconnaissance",
		Long:  `Enumerate and analyze Azure storage accounts, containers, and blobs.`,
	}

	storageCmd.AddCommand(l.newEnumerateCmd())
	storageCmd.AddCommand(l.newContainersCmd())
	storageCmd.AddCommand(l.newBlobsCmd())
	storageCmd.AddCommand(l.newCheckPublicCmd())

	l.RootCmd.AddCommand(storageCmd)
}

func (l *Lazy) newEnumerateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "enumerate",
		Short: "Enumerate storage accounts in a subscription",
		Long:  `List all storage accounts in the specified Azure subscription with security-relevant configuration details.`,
		Run: func(cmd *cobra.Command, args []string) {
			subscriptionID, err := cmd.Flags().GetString("subscription-id")
			if err != nil || subscriptionID == "" {
				l.SetError(errSubscriptionRequired)
				return
			}

			l.AzureConfig.SubscriptionID = subscriptionID

			if !l.OPSECConfig.Quiet {
				cmd.PrintErrf("[*] Enumerating storage accounts in subscription %s\n", subscriptionID)
			}

			report, err := storage.EnumerateStorageAccounts(l.Context(), l.AzureConfig)
			if err != nil {
				l.SetError(err)
				return
			}

			if !l.OPSECConfig.Quiet {
				cmd.PrintErrf("[+] Found %d storage accounts\n", len(report.StorageAccounts))
			}

			l.OutputSignal.Content = report
		},
	}

	cmd.Flags().StringP("subscription-id", "s", "", "Azure subscription ID (required)")
	cmd.MarkFlagRequired("subscription-id")

	return cmd
}

func (l *Lazy) newContainersCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "containers",
		Short: "List containers in a storage account",
		Long:  `List all blob containers in the specified storage account with access configuration.`,
		Run: func(cmd *cobra.Command, args []string) {
			accountName, _ := cmd.Flags().GetString("account")
			if accountName == "" {
				l.SetError(errAccountRequired)
				return
			}

			if !l.OPSECConfig.Quiet {
				cmd.PrintErrf("[*] Listing containers in storage account %s\n", accountName)
			}

			containers, err := storage.ListContainers(l.Context(), l.AzureConfig, accountName)
			if err != nil {
				l.SetError(err)
				return
			}

			if !l.OPSECConfig.Quiet {
				cmd.PrintErrf("[+] Found %d containers\n", len(containers))
			}

			l.OutputSignal.Content = map[string]any{
				"account_name": accountName,
				"containers":   containers,
				"count":        len(containers),
			}
		},
	}

	cmd.Flags().StringP("account", "a", "", "Storage account name (required)")
	cmd.MarkFlagRequired("account")

	return cmd
}

func (l *Lazy) newBlobsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "blobs",
		Short: "List blobs in a container",
		Long:  `List blobs in the specified container with metadata.`,
		Run: func(cmd *cobra.Command, args []string) {
			accountName, _ := cmd.Flags().GetString("account")
			containerName, _ := cmd.Flags().GetString("container")
			maxResults, _ := cmd.Flags().GetInt("max")

			if accountName == "" {
				l.SetError(errAccountRequired)
				return
			}
			if containerName == "" {
				l.SetError(errContainerRequired)
				return
			}

			if !l.OPSECConfig.Quiet {
				cmd.PrintErrf("[*] Listing blobs in %s/%s\n", accountName, containerName)
			}

			report, err := storage.ListBlobs(l.Context(), l.AzureConfig, accountName, containerName, maxResults)
			if err != nil {
				l.SetError(err)
				return
			}

			if !l.OPSECConfig.Quiet {
				cmd.PrintErrf("[+] Found %d blobs (%.2f MB total)\n", report.BlobCount, float64(report.TotalSize)/(1024*1024))
			}

			l.OutputSignal.Content = report
		},
	}

	cmd.Flags().StringP("account", "a", "", "Storage account name (required)")
	cmd.Flags().StringP("container", "c", "", "Container name (required)")
	cmd.Flags().IntP("max", "m", 100, "Maximum number of blobs to list (0 for unlimited)")
	cmd.MarkFlagRequired("account")
	cmd.MarkFlagRequired("container")

	return cmd
}

func (l *Lazy) newCheckPublicCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "check-public",
		Short: "Find storage accounts with public access enabled",
		Long:  `Scan subscription for storage accounts that allow public blob access - a common misconfiguration.`,
		Run: func(cmd *cobra.Command, args []string) {
			subscriptionID, err := cmd.Flags().GetString("subscription-id")
			if err != nil || subscriptionID == "" {
				l.SetError(errSubscriptionRequired)
				return
			}

			l.AzureConfig.SubscriptionID = subscriptionID

			if !l.OPSECConfig.Quiet {
				cmd.PrintErrf("[*] Checking for public storage accounts in subscription %s\n", subscriptionID)
			}

			report, err := storage.CheckPublicAccess(l.Context(), l.AzureConfig)
			if err != nil {
				l.SetError(err)
				return
			}

			if !l.OPSECConfig.Quiet {
				cmd.PrintErrf("[+] Found %d/%d storage accounts with public access enabled\n",
					report.PublicCount, report.TotalAccounts)
			}

			l.OutputSignal.Content = report
		},
	}

	cmd.Flags().StringP("subscription-id", "s", "", "Azure subscription ID (required)")
	cmd.MarkFlagRequired("subscription-id")

	return cmd
}

// Common errors
var (
	errSubscriptionRequired = &lazyError{"subscription-id is required"}
	errAccountRequired      = &lazyError{"account name is required"}
	errContainerRequired    = &lazyError{"container name is required"}
)

type lazyError struct {
	msg string
}

func (e *lazyError) Error() string {
	return e.msg
}
