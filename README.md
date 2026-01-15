# lazy

Azure storage reconnaissance tool with OPSEC features for red team operations.

## Features

- Enumerate storage accounts in a subscription
- List containers and blobs
- Detect publicly accessible storage (misconfigurations)
- Request jittering and user-agent rotation
- Rate limit handling with exponential backoff

## Installation

```bash
go install github.com/loosehose/lazy@latest
```

Or build from source:

```bash
git clone https://github.com/loosehose/lazy
cd lazy
go build -o lazy .
```

## Usage

Requires Azure credentials. Use `az login` or set environment variables.

```bash
export AZURE_TENANT_ID=<your-tenant-id>
```

### Commands

```bash
# List all storage accounts in a subscription
lazy storage enumerate -s <subscription-id>

# List containers in a storage account
lazy storage containers -a <account-name>

# List blobs in a container
lazy storage blobs -a <account-name> -c <container-name>

# Find storage accounts with public access enabled
lazy storage check-public -s <subscription-id>
```

### OPSEC Options

```bash
--opsec           Enable OPSEC features (default: true)
--min-delay       Minimum delay between requests in ms (default: 100)
--max-delay       Maximum delay between requests in ms (default: 500)
--quiet           Suppress status messages
```

## OPSEC Integration

**User-Agent Rotation:**

Cycles through legitimate Azure tooling signatures:
- `AZURECLI/2.67.0`
- `azsdk-go-azblob/v1.5.0`
- `azsdk-go-armstorage/v1.5.0`
- `Azure-Storage/1.0 Microsoft-HTTPAPI/2.0`

**Examples:**

```bash
# Default OPSEC (slower, stealthier)
lazy storage enumerate -s <sub-id>

# Disable OPSEC (faster, noisier)
lazy storage enumerate -s <sub-id> --opsec=false

# Custom timing
lazy storage enumerate -s <sub-id> --min-delay 50 --max-delay 200
```

### Output

```bash
-o, --output      Output format: json, yaml, signal (default: json)
-f, --file        Write output to file instead of stdout
```

## Example Output

```json
{
  "content": {
    "subscription_id": "xxx",
    "storage_accounts": [
      {
        "name": "mystorageaccount",
        "location": "eastus",
        "allow_blob_public_access": true,
        "public_network_access": "Enabled"
      }
    ]
  },
  "started_at": "2024-01-15T10:00:00Z",
  "completed_at": "2024-01-15T10:00:05Z",
  "status": 0
}
```

## License

MIT
