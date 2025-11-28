# ContextAgent with Irys Storage

Per-user context data storage on Irys with admin debugging capabilities.

## Features

- **Per-user context storage**: Each user's wallet owns their data
- **Admin visibility**: Tagged metadata allows admins to query and debug
- **Irys Explorer integration**: View all transactions via web UI
- **Query capabilities**: Filter by wallet, metadata tags, timestamps

## Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Set up wallet (choose one):

**Ethereum:**
```python
from web3 import Web3
wallet = Web3().eth.account.from_key("your_private_key")
```

**Solana:**
```python
from solders.keypair import Keypair
wallet = Keypair.from_base58_string("your_base58_private_key")
```

3. Configure environment (optional):
```bash
# .env file
IRYS_NODE_URL=https://node2.irys.xyz
IRYS_CURRENCY=ethereum
```

## Usage

### Basic Usage

```python
from irys_storage import IrysStorage
from context_agent import ContextAgent

# Initialize
storage = IrysStorage()
await storage.connect(wallet)
agent = ContextAgent(storage)

# Update user context
tx_id = await agent.update_user_context(
    user_wallet="0x...",
    context_updates={
        "preferences": {"theme": "dark"},
        "history": ["message1", "message2"]
    },
    metadata={"sessionId": "abc123"}  # Admin-visible tags
)

# Retrieve user context
context = await agent.get_user_context("0x...")
```

### Admin Debugging

```python
from admin_tools import AdminTools

admin = AdminTools(agent)

# View specific user
user_context = await admin.view_user_context("0x...")

# Search by metadata
results = await admin.search_contexts_by_metadata(
    {"sessionId": "abc123"}
)

# List all contexts
all_contexts = await admin.list_all_contexts(limit=100)

# Generate debug report
report = await admin.generate_debug_report()

# Get Explorer URL
url = admin.get_explorer_url(tx_id)
```

## Irys Explorer

View all stored data via: https://storage-explorer.irys.xyz/

You can:
- Search by transaction ID
- Filter by wallet address
- Query by tags (app: ContextAgent, owner: 0x..., etc.)
- View transaction metadata

## Admin Access

All transactions are tagged with:
- `app: ContextAgent` - Identifies your app's data
- `owner: <wallet>` - User's wallet address
- `type: user-context` - Data type
- Custom metadata tags you provide

Admins can query via:
1. **Irys Explorer UI**: Filter by tags
2. **GraphQL API**: Query transactions endpoint
3. **AdminTools**: Python helper functions

## Data Ownership

- Each user's wallet signs and owns their transactions
- Data is stored permanently on Arweave (via Irys)
- Admins can view via public transaction data and tags
- For encrypted data, additional setup required (see Irys docs)

## Notes

- Transactions are public on-chain
- Use metadata tags for admin queries
- Consider encryption for sensitive data
- Transaction IDs are returned for reference

