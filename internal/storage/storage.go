package storage

import (
	"context"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/storage/armstorage"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/service"
	"github.com/loosehose/lazy/internal/config"
	"github.com/loosehose/lazy/internal/opsec"
)

// StorageReport contains the results of storage enumeration.
type StorageReport struct {
	SubscriptionID  string            `json:"subscription_id"`
	StorageAccounts []StorageAccount  `json:"storage_accounts"`
	Errors          []string          `json:"errors,omitempty"`
}

// StorageAccount represents an Azure storage account with security-relevant details.
type StorageAccount struct {
	ID                     string            `json:"id"`
	Name                   string            `json:"name"`
	Location               string            `json:"location"`
	ResourceGroup          string            `json:"resource_group"`
	Kind                   string            `json:"kind"`
	SKU                    string            `json:"sku"`
	AllowBlobPublicAccess  *bool             `json:"allow_blob_public_access"`
	PublicNetworkAccess    string            `json:"public_network_access"`
	MinTLSVersion          string            `json:"min_tls_version"`
	HTTPSOnly              bool              `json:"https_only"`
	Containers             []Container       `json:"containers,omitempty"`
	Tags                   map[string]string `json:"tags,omitempty"`
}

// Container represents a blob container.
type Container struct {
	Name              string `json:"name"`
	PublicAccess      string `json:"public_access"`
	LeaseState        string `json:"lease_state"`
	HasImmutability   bool   `json:"has_immutability"`
	BlobCount         int    `json:"blob_count,omitempty"`
}

// Blob represents a blob item.
type Blob struct {
	Name         string `json:"name"`
	Size         int64  `json:"size"`
	ContentType  string `json:"content_type"`
	LastModified string `json:"last_modified"`
	AccessTier   string `json:"access_tier"`
}

// ContainerReport contains blobs for a specific container.
type ContainerReport struct {
	AccountName   string `json:"account_name"`
	ContainerName string `json:"container_name"`
	Blobs         []Blob `json:"blobs"`
	TotalSize     int64  `json:"total_size"`
	BlobCount     int    `json:"blob_count"`
}

// PublicAccessReport contains storage accounts with public access enabled.
type PublicAccessReport struct {
	SubscriptionID   string           `json:"subscription_id"`
	PublicAccounts   []StorageAccount `json:"public_accounts"`
	TotalAccounts    int              `json:"total_accounts"`
	PublicCount      int              `json:"public_count"`
}

// EnumerateStorageAccounts lists all storage accounts in a subscription.
func EnumerateStorageAccounts(ctx context.Context, cfg *config.AzureConfig) (*StorageReport, error) {
	opts := &arm.ClientOptions{
		ClientOptions: azcore.ClientOptions{
			PerCallPolicies: buildPolicies(cfg.OPSEC),
		},
	}

	clientFactory, err := armstorage.NewClientFactory(cfg.SubscriptionID, cfg.Cred, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create storage client: %w", err)
	}

	client := clientFactory.NewAccountsClient()
	pager := client.NewListPager(nil)

	report := &StorageReport{
		SubscriptionID:  cfg.SubscriptionID,
		StorageAccounts: []StorageAccount{},
	}

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("failed to list storage accounts: %v", err))
			break
		}

		for _, account := range page.Value {
			sa := parseStorageAccount(account)
			report.StorageAccounts = append(report.StorageAccounts, sa)
		}
	}

	return report, nil
}

// ListContainers lists containers for a storage account.
func ListContainers(ctx context.Context, cfg *config.AzureConfig, accountName string) ([]Container, error) {
	serviceURL := fmt.Sprintf("https://%s.blob.core.windows.net/", accountName)

	opts := &azblob.ClientOptions{
		ClientOptions: azcore.ClientOptions{
			PerCallPolicies: buildPolicies(cfg.OPSEC),
		},
	}

	client, err := azblob.NewClient(serviceURL, cfg.Cred, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create blob client: %w", err)
	}

	pager := client.NewListContainersPager(&azblob.ListContainersOptions{
		Include: azblob.ListContainersInclude{Metadata: true},
	})

	var containers []Container
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return containers, fmt.Errorf("failed to list containers: %w", err)
		}

		for _, c := range page.ContainerItems {
			containers = append(containers, parseContainer(c))
		}
	}

	return containers, nil
}

// ListBlobs lists blobs in a container.
func ListBlobs(ctx context.Context, cfg *config.AzureConfig, accountName, containerName string, maxResults int) (*ContainerReport, error) {
	serviceURL := fmt.Sprintf("https://%s.blob.core.windows.net/", accountName)

	opts := &azblob.ClientOptions{
		ClientOptions: azcore.ClientOptions{
			PerCallPolicies: buildPolicies(cfg.OPSEC),
		},
	}

	client, err := azblob.NewClient(serviceURL, cfg.Cred, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create blob client: %w", err)
	}

	containerClient := client.ServiceClient().NewContainerClient(containerName)
	pager := containerClient.NewListBlobsFlatPager(nil)

	report := &ContainerReport{
		AccountName:   accountName,
		ContainerName: containerName,
		Blobs:         []Blob{},
	}

	count := 0
	for pager.More() {
		if maxResults > 0 && count >= maxResults {
			break
		}

		page, err := pager.NextPage(ctx)
		if err != nil {
			return report, fmt.Errorf("failed to list blobs: %w", err)
		}

		for _, item := range page.Segment.BlobItems {
			if maxResults > 0 && count >= maxResults {
				break
			}

			blob := parseBlob(item)
			report.Blobs = append(report.Blobs, blob)
			report.TotalSize += blob.Size
			count++
		}
	}

	report.BlobCount = len(report.Blobs)
	return report, nil
}

// CheckPublicAccess finds storage accounts with public access enabled.
func CheckPublicAccess(ctx context.Context, cfg *config.AzureConfig) (*PublicAccessReport, error) {
	enumReport, err := EnumerateStorageAccounts(ctx, cfg)
	if err != nil {
		return nil, err
	}

	report := &PublicAccessReport{
		SubscriptionID: cfg.SubscriptionID,
		PublicAccounts: []StorageAccount{},
		TotalAccounts:  len(enumReport.StorageAccounts),
	}

	for _, account := range enumReport.StorageAccounts {
		if account.AllowBlobPublicAccess != nil && *account.AllowBlobPublicAccess {
			report.PublicAccounts = append(report.PublicAccounts, account)
		}
	}

	report.PublicCount = len(report.PublicAccounts)
	return report, nil
}

// parseStorageAccount converts SDK storage account to our type.
func parseStorageAccount(account *armstorage.Account) StorageAccount {
	sa := StorageAccount{
		Tags: make(map[string]string),
	}

	if account.ID != nil {
		sa.ID = *account.ID
		sa.ResourceGroup = extractResourceGroup(*account.ID)
	}
	if account.Name != nil {
		sa.Name = *account.Name
	}
	if account.Location != nil {
		sa.Location = *account.Location
	}
	if account.Kind != nil {
		sa.Kind = string(*account.Kind)
	}
	if account.SKU != nil && account.SKU.Name != nil {
		sa.SKU = string(*account.SKU.Name)
	}
	if account.Properties != nil {
		sa.AllowBlobPublicAccess = account.Properties.AllowBlobPublicAccess
		if account.Properties.PublicNetworkAccess != nil {
			sa.PublicNetworkAccess = string(*account.Properties.PublicNetworkAccess)
		}
		if account.Properties.MinimumTLSVersion != nil {
			sa.MinTLSVersion = string(*account.Properties.MinimumTLSVersion)
		}
		if account.Properties.EnableHTTPSTrafficOnly != nil {
			sa.HTTPSOnly = *account.Properties.EnableHTTPSTrafficOnly
		}
	}
	for k, v := range account.Tags {
		if v != nil {
			sa.Tags[k] = *v
		}
	}

	return sa
}

// parseContainer converts SDK container item to our type.
func parseContainer(c *service.ContainerItem) Container {
	cont := Container{}

	if c.Name != nil {
		cont.Name = *c.Name
	}
	if c.Properties != nil {
		if c.Properties.PublicAccess != nil {
			cont.PublicAccess = string(*c.Properties.PublicAccess)
		} else {
			cont.PublicAccess = "None"
		}
		if c.Properties.LeaseState != nil {
			cont.LeaseState = string(*c.Properties.LeaseState)
		}
		cont.HasImmutability = c.Properties.HasImmutabilityPolicy != nil && *c.Properties.HasImmutabilityPolicy
	}

	return cont
}

// parseBlob converts SDK blob item to our type.
func parseBlob(item *container.BlobItem) Blob {
	b := Blob{}

	if item.Name != nil {
		b.Name = *item.Name
	}
	if item.Properties != nil {
		if item.Properties.ContentLength != nil {
			b.Size = *item.Properties.ContentLength
		}
		if item.Properties.ContentType != nil {
			b.ContentType = *item.Properties.ContentType
		}
		if item.Properties.LastModified != nil {
			b.LastModified = item.Properties.LastModified.Format("2006-01-02T15:04:05Z")
		}
		if item.Properties.AccessTier != nil {
			b.AccessTier = string(*item.Properties.AccessTier)
		}
	}

	return b
}

// extractResourceGroup extracts resource group from Azure resource ID.
func extractResourceGroup(resourceID string) string {
	// /subscriptions/{sub}/resourceGroups/{rg}/providers/...
	lower := strings.ToLower(resourceID)
	idx := strings.Index(lower, "/resourcegroups/")
	if idx == -1 {
		return ""
	}

	start := idx + len("/resourcegroups/")
	rest := resourceID[start:]
	end := strings.Index(rest, "/")
	if end == -1 {
		return rest
	}
	return rest[:end]
}

// buildPolicies creates the policy slice for Azure SDK clients.
func buildPolicies(cfg *config.OPSECConfig) []policy.Policy {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	return []policy.Policy{opsec.NewPolicy(cfg)}
}
