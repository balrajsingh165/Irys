"""
Irys Context Storage - Single File Module
Stores per-user context data on Irys with encryption and admin visibility.

Usage:
    python main.py --help                          # Show all commands
    python main.py generate-key                    # Generate encryption key
    python main.py store --wallet 0x123 --data '{"key": "value"}'
    python main.py get --wallet 0x123
    python main.py query --limit 10
    python main.py admin-report
    python main.py view --tx <transaction_id>

Environment Variables:
    WALLET_PRIVATE_KEY  - Wallet private key for Irys transactions
    ENCRYPTION_KEY      - Base64 encryption key (from generate-key)
    IRYS_NETWORK        - "mainnet" or "devnet" (default: devnet)
"""

import os
import sys
import json
import base64
import asyncio
import argparse
import hashlib
from typing import Dict, Any, Optional, List, Tuple
from datetime import datetime
from dataclasses import dataclass, field
from enum import Enum

# Optional imports with fallbacks
try:
    import aiohttp
    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


# =============================================================================
# MODELS
# =============================================================================

class EncryptionMethod(Enum):
    NONE = "none"
    AES_GCM = "aes-gcm"


@dataclass
class UserContext:
    user_wallet: str
    data: Dict[str, Any]
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    version: str = "1.0"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "user_wallet": self.user_wallet,
            "data": self.data,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "UserContext":
        return cls(
            user_wallet=d["user_wallet"],
            data=d["data"],
            created_at=datetime.fromisoformat(d["created_at"]),
            updated_at=datetime.fromisoformat(d["updated_at"]),
            version=d.get("version", "1.0"),
        )


@dataclass
class EncryptedPayload:
    ciphertext: bytes
    nonce: Optional[bytes]
    method: EncryptionMethod

    def to_bytes(self) -> bytes:
        payload = {
            "ciphertext": base64.b64encode(self.ciphertext).decode(),
            "nonce": base64.b64encode(self.nonce).decode() if self.nonce else None,
            "method": self.method.value,
        }
        return json.dumps(payload).encode("utf-8")

    @classmethod
    def from_bytes(cls, data: bytes) -> "EncryptedPayload":
        payload = json.loads(data.decode("utf-8"))
        return cls(
            ciphertext=base64.b64decode(payload["ciphertext"]),
            nonce=base64.b64decode(payload["nonce"]) if payload.get("nonce") else None,
            method=EncryptionMethod(payload["method"]),
        )


# =============================================================================
# ENCRYPTION
# =============================================================================

class EncryptionManager:
    """AES-256-GCM encryption for private data storage"""

    def __init__(self, key: Optional[str] = None):
        if not CRYPTO_AVAILABLE:
            raise ImportError("Install cryptography: pip install cryptography")

        self._key: Optional[bytes] = None
        if key:
            self._key = base64.b64decode(key)
            if len(self._key) != 32:
                raise ValueError("Key must be 32 bytes (256 bits)")

    @staticmethod
    def generate_key() -> str:
        """Generate a new random 256-bit key"""
        return base64.b64encode(os.urandom(32)).decode()

    def encrypt(self, data: bytes) -> EncryptedPayload:
        if not self._key:
            raise ValueError("Encryption key not set")
        nonce = os.urandom(12)
        aesgcm = AESGCM(self._key)
        ciphertext = aesgcm.encrypt(nonce, data, None)
        return EncryptedPayload(ciphertext=ciphertext, nonce=nonce, method=EncryptionMethod.AES_GCM)

    def decrypt(self, payload: EncryptedPayload) -> bytes:
        if payload.method == EncryptionMethod.NONE:
            return payload.ciphertext
        if not self._key:
            raise ValueError("Decryption key not set")
        if not payload.nonce:
            raise ValueError("Nonce required for decryption")
        aesgcm = AESGCM(self._key)
        return aesgcm.decrypt(payload.nonce, payload.ciphertext, None)

    def encrypt_json(self, data: Dict[str, Any]) -> EncryptedPayload:
        return self.encrypt(json.dumps(data, default=str).encode())

    def decrypt_json(self, payload: EncryptedPayload) -> Dict[str, Any]:
        return json.loads(self.decrypt(payload).decode())


# =============================================================================
# IRYS CLIENT
# =============================================================================

class IrysClient:
    """
    Irys Network Client

    IMPORTANT: Data on Irys is PUBLIC by default!
    Use encryption for sensitive data.
    """

    MAINNET_NODE = "https://node2.irys.xyz"
    DEVNET_NODE = "https://devnet.irys.xyz"
    GATEWAY = "https://gateway.irys.xyz"
    GRAPHQL = "https://uploader.irys.xyz/graphql"

    def __init__(
        self,
        private_key: Optional[str] = None,
        network: str = "devnet",
        currency: str = "ethereum",
    ):
        self.private_key = private_key
        self.network = network
        self.currency = currency
        self.node_url = self.MAINNET_NODE if network == "mainnet" else self.DEVNET_NODE
        self._sdk_client = None
        self._session: Optional[aiohttp.ClientSession] = None

    async def connect(self):
        if not AIOHTTP_AVAILABLE:
            raise ImportError("Install aiohttp: pip install aiohttp")

        self._session = aiohttp.ClientSession()

        # Try to use SDK if available
        if self.private_key:
            try:
                from irys_sdk import Builder
                self._sdk_client = Builder(self.currency).wallet(self.private_key).build()
            except ImportError:
                print("Note: irys_sdk not installed. Using HTTP API (limited functionality)")

    async def disconnect(self):
        if self._session:
            await self._session.close()

    async def __aenter__(self):
        await self.connect()
        return self

    async def __aexit__(self, *args):
        await self.disconnect()

    async def upload(self, data: bytes, tags: List[Tuple[str, str]] = None) -> Dict[str, Any]:
        """Upload data to Irys. Returns receipt with transaction_id."""
        if self._sdk_client:
            result = self._sdk_client.upload(data, tags=tags or [])
            return {
                "id": result.get("id", str(result)),
                "timestamp": datetime.utcnow().isoformat(),
                "size": len(data),
            }
        raise RuntimeError("SDK not available. Install irys_sdk: pip install irys_sdk")

    async def download(self, tx_id: str) -> bytes:
        """Download data by transaction ID"""
        url = f"{self.GATEWAY}/{tx_id}"
        async with self._session.get(url) as resp:
            if resp.status == 404:
                raise ValueError(f"Transaction {tx_id} not found")
            resp.raise_for_status()
            return await resp.read()

    async def download_json(self, tx_id: str) -> Dict[str, Any]:
        data = await self.download(tx_id)
        return json.loads(data.decode())

    async def query(
        self,
        tags: List[Tuple[str, str]] = None,
        owners: List[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Query transactions via GraphQL"""
        query = """
            query($tags: [TagFilter!], $owners: [String!], $limit: Int) {
                transactions(tags: $tags, owners: $owners, first: $limit, order: DESC) {
                    edges {
                        node {
                            id
                            address
                            tags { name value }
                            timestamp
                            data { size }
                        }
                    }
                }
            }
        """
        variables: Dict[str, Any] = {"limit": limit}
        if tags:
            variables["tags"] = [{"name": n, "values": [v]} for n, v in tags]
        if owners:
            variables["owners"] = owners

        async with self._session.post(
            self.GRAPHQL,
            json={"query": query, "variables": variables},
            headers={"Content-Type": "application/json"},
        ) as resp:
            result = await resp.json()

        if "errors" in result:
            raise RuntimeError(f"GraphQL error: {result['errors']}")

        edges = result.get("data", {}).get("transactions", {}).get("edges", [])
        return [
            {
                "id": e["node"]["id"],
                "owner": e["node"]["address"],
                "tags": {t["name"]: t["value"] for t in e["node"].get("tags", [])},
                "timestamp": e["node"].get("timestamp"),
                "size": e["node"].get("data", {}).get("size", 0),
            }
            for e in edges
        ]

    @staticmethod
    def get_gateway_url(tx_id: str) -> str:
        return f"https://gateway.irys.xyz/{tx_id}"

    @staticmethod
    def get_explorer_url(tx_id: str) -> str:
        return f"https://explorer.irys.xyz/transactions/{tx_id}"


# =============================================================================
# CONTEXT STORAGE (HIGH-LEVEL API)
# =============================================================================

class IrysContextStorage:
    """
    High-level API for storing per-user context data on Irys.

    Features:
    - Per-user context with wallet-based ownership
    - Optional encryption (AES-256-GCM)
    - Admin-visible tags for querying
    - Automatic context merging

    Usage:
        storage = IrysContextStorage(
            private_key="...",
            encryption_key="...",  # Optional, for encryption
        )
        async with storage:
            # Store context
            tx_id = await storage.store("0x123...", {"key": "value"}, encrypt=True)

            # Get context
            data = await storage.get("0x123...")

            # Query all
            results = await storage.query()
    """

    TAG_APP = "app"
    TAG_TYPE = "type"
    TAG_OWNER = "owner"
    TAG_ENCRYPTED = "encrypted"

    def __init__(
        self,
        private_key: Optional[str] = None,
        encryption_key: Optional[str] = None,
        network: str = "devnet",
        app_name: str = "ContextAgent",
    ):
        self.app_name = app_name
        self.irys = IrysClient(private_key=private_key, network=network)
        self.encryption = EncryptionManager(encryption_key) if encryption_key else None
        self._cache: Dict[str, str] = {}  # wallet -> latest tx_id

    async def connect(self):
        await self.irys.connect()

    async def disconnect(self):
        await self.irys.disconnect()

    async def __aenter__(self):
        await self.connect()
        return self

    async def __aexit__(self, *args):
        await self.disconnect()

    def _build_tags(self, wallet: str, encrypted: bool, extra: Dict[str, str] = None) -> List[Tuple[str, str]]:
        tags = [
            (self.TAG_APP, self.app_name),
            (self.TAG_TYPE, "user-context"),
            (self.TAG_OWNER, wallet),
            (self.TAG_ENCRYPTED, str(encrypted).lower()),
            ("timestamp", datetime.utcnow().isoformat()),
        ]
        if extra:
            tags.extend(extra.items())
        return tags

    async def store(
        self,
        user_wallet: str,
        data: Dict[str, Any],
        encrypt: bool = False,
        merge: bool = True,
        extra_tags: Dict[str, str] = None,
    ) -> str:
        """
        Store user context data.

        Args:
            user_wallet: User's wallet address
            data: Context data dict
            encrypt: Encrypt before storing (requires encryption_key)
            merge: Merge with existing context
            extra_tags: Additional queryable tags

        Returns:
            Transaction ID
        """
        # Merge with existing if requested
        if merge and user_wallet in self._cache:
            try:
                existing = await self.get(user_wallet)
                data = {**existing, **data}
            except Exception:
                pass

        context = UserContext(user_wallet=user_wallet, data=data)
        context_dict = context.to_dict()

        # Encrypt if requested
        if encrypt:
            if not self.encryption:
                raise ValueError("encryption_key required for encryption")
            payload = self.encryption.encrypt_json(context_dict)
            upload_data = payload.to_bytes()
        else:
            upload_data = json.dumps(context_dict, indent=2, default=str).encode()

        # Upload
        tags = self._build_tags(user_wallet, encrypt, extra_tags)
        receipt = await self.irys.upload(upload_data, tags)

        # Cache
        tx_id = receipt["id"]
        self._cache[user_wallet] = tx_id
        return tx_id

    async def get(self, user_wallet: str, tx_id: str = None) -> Dict[str, Any]:
        """Get user's context data"""
        # Find transaction
        if not tx_id:
            if user_wallet in self._cache:
                tx_id = self._cache[user_wallet]
            else:
                results = await self.query(owner=user_wallet, limit=1)
                if not results:
                    raise ValueError(f"No context found for {user_wallet}")
                tx_id = results[0]["id"]

        # Download
        raw = await self.irys.download(tx_id)

        # Decrypt if needed
        try:
            payload = EncryptedPayload.from_bytes(raw)
            if payload.method != EncryptionMethod.NONE:
                if not self.encryption:
                    raise ValueError("Data encrypted but no decryption key")
                context_dict = self.encryption.decrypt_json(payload)
            else:
                context_dict = json.loads(payload.ciphertext.decode())
        except (json.JSONDecodeError, KeyError):
            context_dict = json.loads(raw.decode())

        return context_dict.get("data", context_dict)

    async def query(
        self,
        owner: str = None,
        limit: int = 100,
        **tag_filters,
    ) -> List[Dict[str, Any]]:
        """Query context transactions"""
        tags = [(self.TAG_APP, self.app_name), (self.TAG_TYPE, "user-context")]
        if owner:
            tags.append((self.TAG_OWNER, owner))
        for k, v in tag_filters.items():
            tags.append((k, v))
        return await self.irys.query(tags=tags, limit=limit)

    async def get_by_tx(self, tx_id: str) -> Dict[str, Any]:
        """Get context by transaction ID"""
        raw = await self.irys.download(tx_id)
        try:
            payload = EncryptedPayload.from_bytes(raw)
            if payload.method != EncryptionMethod.NONE and self.encryption:
                return self.encryption.decrypt_json(payload)
            return json.loads(payload.ciphertext.decode())
        except Exception:
            return json.loads(raw.decode())

    async def admin_report(self, limit: int = 100) -> Dict[str, Any]:
        """Generate admin debug report"""
        results = await self.query(limit=limit)

        users: Dict[str, int] = {}
        encrypted_count = 0
        total_size = 0

        for tx in results:
            owner = tx.get("tags", {}).get("owner", "unknown")
            users[owner] = users.get(owner, 0) + 1
            if tx.get("tags", {}).get("encrypted") == "true":
                encrypted_count += 1
            total_size += tx.get("size", 0)

        return {
            "generated_at": datetime.utcnow().isoformat(),
            "total_contexts": len(results),
            "unique_users": len(users),
            "encrypted_count": encrypted_count,
            "public_count": len(results) - encrypted_count,
            "total_size_bytes": total_size,
            "users": users,
            "recent": results[:10],
        }


# =============================================================================
# CLI
# =============================================================================

def get_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Irys Context Storage - Store per-user data on Irys",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py generate-key
  python main.py store --wallet 0x123 --data '{"pref": "dark"}'
  python main.py store --wallet 0x123 --data '{"pref": "dark"}' --encrypt
  python main.py get --wallet 0x123
  python main.py get --tx abc123xyz
  python main.py query --limit 20
  python main.py query --owner 0x123
  python main.py admin-report
  python main.py view --tx abc123xyz

Environment Variables:
  WALLET_PRIVATE_KEY   Wallet private key for transactions
  ENCRYPTION_KEY       Base64 encryption key (from generate-key)
  IRYS_NETWORK         "mainnet" or "devnet" (default: devnet)
  IRYS_APP_NAME        App name for tagging (default: ContextAgent)
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # generate-key
    subparsers.add_parser("generate-key", help="Generate a new encryption key")

    # store
    store_p = subparsers.add_parser("store", help="Store user context")
    store_p.add_argument("--wallet", "-w", required=True, help="User wallet address")
    store_p.add_argument("--data", "-d", required=True, help="JSON data to store")
    store_p.add_argument("--encrypt", "-e", action="store_true", help="Encrypt data")
    store_p.add_argument("--no-merge", action="store_true", help="Replace instead of merge")
    store_p.add_argument("--tags", "-t", help="Extra tags as JSON: '{\"key\": \"value\"}'")

    # get
    get_p = subparsers.add_parser("get", help="Get user context")
    get_p.add_argument("--wallet", "-w", help="User wallet address")
    get_p.add_argument("--tx", help="Transaction ID (alternative to wallet)")

    # query
    query_p = subparsers.add_parser("query", help="Query contexts")
    query_p.add_argument("--owner", "-o", help="Filter by owner wallet")
    query_p.add_argument("--limit", "-l", type=int, default=20, help="Max results")
    query_p.add_argument("--encrypted", choices=["true", "false"], help="Filter by encryption")

    # admin-report
    report_p = subparsers.add_parser("admin-report", help="Generate admin debug report")
    report_p.add_argument("--limit", "-l", type=int, default=100, help="Max contexts to analyze")
    report_p.add_argument("--output", "-o", help="Output file (JSON)")

    # view
    view_p = subparsers.add_parser("view", help="View transaction in explorer")
    view_p.add_argument("--tx", required=True, help="Transaction ID")

    # export
    export_p = subparsers.add_parser("export", help="Export all contexts to JSON")
    export_p.add_argument("--output", "-o", default="export.json", help="Output file")
    export_p.add_argument("--limit", "-l", type=int, default=1000, help="Max contexts")
    export_p.add_argument("--include-data", action="store_true", help="Include decrypted data")

    # test
    subparsers.add_parser("test", help="Run a test upload/download cycle")

    return parser


async def cmd_store(args, storage: IrysContextStorage):
    data = json.loads(args.data)
    extra_tags = json.loads(args.tags) if args.tags else None

    tx_id = await storage.store(
        user_wallet=args.wallet,
        data=data,
        encrypt=args.encrypt,
        merge=not args.no_merge,
        extra_tags=extra_tags,
    )

    print(f"Stored context!")
    print(f"  Transaction ID: {tx_id}")
    print(f"  Gateway URL:    {IrysClient.get_gateway_url(tx_id)}")
    print(f"  Explorer URL:   {IrysClient.get_explorer_url(tx_id)}")
    print(f"  Encrypted:      {args.encrypt}")


async def cmd_get(args, storage: IrysContextStorage):
    if args.tx:
        data = await storage.get_by_tx(args.tx)
    elif args.wallet:
        data = await storage.get(args.wallet)
    else:
        print("Error: --wallet or --tx required")
        return

    print(json.dumps(data, indent=2, default=str))


async def cmd_query(args, storage: IrysContextStorage):
    filters = {}
    if args.encrypted:
        filters["encrypted"] = args.encrypted

    results = await storage.query(owner=args.owner, limit=args.limit, **filters)

    print(f"Found {len(results)} contexts:\n")
    for tx in results:
        tags = tx.get("tags", {})
        print(f"  [{tx['id'][:16]}...]")
        print(f"    Owner:     {tags.get('owner', 'unknown')[:20]}...")
        print(f"    Encrypted: {tags.get('encrypted', 'false')}")
        print(f"    Size:      {tx.get('size', 0)} bytes")
        print(f"    Explorer:  {IrysClient.get_explorer_url(tx['id'])}")
        print()


async def cmd_admin_report(args, storage: IrysContextStorage):
    report = await storage.admin_report(limit=args.limit)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"Report saved to {args.output}")
    else:
        print("=" * 60)
        print("ADMIN DEBUG REPORT")
        print("=" * 60)
        print(f"Generated:      {report['generated_at']}")
        print(f"Total Contexts: {report['total_contexts']}")
        print(f"Unique Users:   {report['unique_users']}")
        print(f"Encrypted:      {report['encrypted_count']}")
        print(f"Public:         {report['public_count']}")
        print(f"Total Size:     {report['total_size_bytes']} bytes")
        print()
        print("Users:")
        for wallet, count in report["users"].items():
            print(f"  {wallet[:20]}... : {count} contexts")
        print()
        print("Recent Transactions:")
        for tx in report["recent"][:5]:
            print(f"  {tx['id'][:16]}... | {tx.get('tags', {}).get('owner', '?')[:12]}...")


async def cmd_view(args):
    print(f"Transaction: {args.tx}")
    print(f"Gateway:     {IrysClient.get_gateway_url(args.tx)}")
    print(f"Explorer:    {IrysClient.get_explorer_url(args.tx)}")


async def cmd_export(args, storage: IrysContextStorage):
    results = await storage.query(limit=args.limit)

    export_data = {
        "exported_at": datetime.utcnow().isoformat(),
        "app_name": storage.app_name,
        "total": len(results),
        "contexts": [],
    }

    for tx in results:
        ctx = {
            "id": tx["id"],
            "owner": tx.get("tags", {}).get("owner"),
            "encrypted": tx.get("tags", {}).get("encrypted") == "true",
            "size": tx.get("size", 0),
            "gateway_url": IrysClient.get_gateway_url(tx["id"]),
        }

        if args.include_data:
            try:
                ctx["data"] = await storage.get_by_tx(tx["id"])
            except Exception as e:
                ctx["data_error"] = str(e)

        export_data["contexts"].append(ctx)

    with open(args.output, "w") as f:
        json.dump(export_data, f, indent=2, default=str)

    print(f"Exported {len(results)} contexts to {args.output}")


async def cmd_test(storage: IrysContextStorage):
    print("Running test cycle...")
    print()

    test_wallet = "0xTEST" + os.urandom(16).hex()
    test_data = {"test": True, "timestamp": datetime.utcnow().isoformat()}

    # Store
    print(f"1. Storing test context for {test_wallet[:20]}...")
    tx_id = await storage.store(test_wallet, test_data, encrypt=bool(storage.encryption))
    print(f"   TX: {tx_id}")
    print(f"   Explorer: {IrysClient.get_explorer_url(tx_id)}")

    # Retrieve
    print(f"\n2. Retrieving context...")
    retrieved = await storage.get(test_wallet)
    print(f"   Data: {json.dumps(retrieved, indent=2)}")

    # Query
    print(f"\n3. Querying contexts...")
    results = await storage.query(limit=5)
    print(f"   Found {len(results)} contexts")

    print("\n" + "=" * 40)
    print("Test PASSED!")
    print("=" * 40)


async def main():
    parser = get_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return

    # Generate key doesn't need storage
    if args.command == "generate-key":
        key = EncryptionManager.generate_key()
        print(f"Generated Encryption Key (save this!):\n")
        print(f"  {key}")
        print(f"\nSet as environment variable:")
        print(f"  export ENCRYPTION_KEY={key}")
        return

    # View doesn't need storage
    if args.command == "view":
        await cmd_view(args)
        return

    # Get config from env
    private_key = os.getenv("WALLET_PRIVATE_KEY")
    encryption_key = os.getenv("ENCRYPTION_KEY")
    network = os.getenv("IRYS_NETWORK", "devnet")
    app_name = os.getenv("IRYS_APP_NAME", "ContextAgent")

    if not private_key and args.command in ["store", "test"]:
        print("Error: WALLET_PRIVATE_KEY environment variable required")
        print("Set it with: export WALLET_PRIVATE_KEY=your-private-key")
        sys.exit(1)

    storage = IrysContextStorage(
        private_key=private_key,
        encryption_key=encryption_key,
        network=network,
        app_name=app_name,
    )

    async with storage:
        if args.command == "store":
            await cmd_store(args, storage)
        elif args.command == "get":
            await cmd_get(args, storage)
        elif args.command == "query":
            await cmd_query(args, storage)
        elif args.command == "admin-report":
            await cmd_admin_report(args, storage)
        elif args.command == "export":
            await cmd_export(args, storage)
        elif args.command == "test":
            await cmd_test(storage)


# =============================================================================
# PROGRAMMATIC API (for importing into other projects)
# =============================================================================

def create_storage(
    private_key: str = None,
    encryption_key: str = None,
    network: str = "devnet",
    app_name: str = "ContextAgent",
) -> IrysContextStorage:
    """
    Create a storage instance for programmatic use.

    Example:
        from main import create_storage

        storage = create_storage(
            private_key="...",
            encryption_key="...",
        )

        async def example():
            async with storage:
                await storage.store("0x123", {"key": "value"}, encrypt=True)
                data = await storage.get("0x123")
    """
    return IrysContextStorage(
        private_key=private_key or os.getenv("WALLET_PRIVATE_KEY"),
        encryption_key=encryption_key or os.getenv("ENCRYPTION_KEY"),
        network=network,
        app_name=app_name,
    )


if __name__ == "__main__":
    asyncio.run(main())
