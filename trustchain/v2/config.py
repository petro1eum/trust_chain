"""Configuration for TrustChain v2."""

import os
import warnings
from dataclasses import dataclass, field
from typing import Any, List, Optional


@dataclass
class TrustChainConfig:
    """Main configuration for TrustChain."""

    # Crypto settings
    algorithm: str = "ed25519"

    # Cache settings
    cache_ttl: int = 3600  # 1 hour
    max_cached_responses: int = 100

    # Security settings
    enable_nonce: bool = True
    nonce_ttl: int = 300  # 5 minutes

    # Performance settings
    enable_cache: bool = True

    # Enterprise: Observability
    enable_metrics: bool = False  # Prometheus metrics (requires prometheus_client)

    # Hallucination detection patterns
    tool_claim_patterns: List[str] = field(
        default_factory=lambda: [
            r"I\s+(?:called|used|executed|ran|invoked)",
            r"I\s+(?:got|obtained|received|fetched)",
            r"API\s+(?:returned|responded|gave)",
            r"tool\s+(?:returned|gave|showed)",
            r"transaction\s+(?:id|number)",
            r"result\s+(?:is|was|shows)",
        ]
    )

    # Storage backend (for response cache)
    storage_backend: str = "memory"  # Options: memory, file, redis
    redis_url: Optional[str] = None

    # Chain persistence (Git-like .trustchain/ directory)
    enable_chain: bool = True  # Auto-record every sign() to ChainStore
    # chain_storage:
    #   "postgres"   — PostgreSQL-backed VerifiableChainStore (v3 default, ADR-SEC-002)
    #   "verifiable" — legacy file-backed CT log (chain.log + SQLite index),
    #                  deprecated and will be removed in a future release
    #   "file"       — legacy one-file-per-op JSON storage
    #   "memory"     — ephemeral, tests only
    chain_storage: str = "postgres"
    chain_dir: str = "~/.trustchain"  # Root dir for legacy file-backed chain
    # PostgreSQL DSN for the verifiable log; if empty the env var
    # $TC_VERIFIABLE_LOG_DSN is used (fail-closed if neither is set).
    chain_dsn: Optional[str] = None
    # PostgreSQL schema for the verifiable log (ADR-SEC-002 isolation contract).
    chain_schema: str = "tc_verifiable_log"

    # Key persistence
    key_file: Optional[str] = None  # Path to key file for persistence
    key_env_var: Optional[str] = None  # Env var name for key (base64 JSON)
    # Enterprise KMS/HSM adapter. When set, takes precedence over key_file /
    # key_env_var. See `trustchain.kms.KeyProvider` (file, env, AWS KMS, Vault).
    # Must implement KeyProvider protocol (sign/verify/get_public_key + metadata).
    key_provider: Optional[Any] = None

    # Enterprise: Nonce storage backend
    nonce_backend: str = "memory"  # Options: memory, redis
    nonce_storage: Optional[Any] = None  # Explicit nonce storage adapter/backend

    # Enterprise: Multi-tenancy
    tenant_id: Optional[str] = None  # Namespace for tenant isolation

    # Timestamp Authority (TSA) - RFC 3161
    tsa_url: Optional[str] = None  # e.g., "https://freetsa.org/tsr"
    tsa_enabled: bool = False  # Enable TSA timestamps for all signatures
    tsa_timeout: int = 10  # TSA request timeout in seconds

    # Certificate (identity metadata for signed responses)
    certificate: Optional[dict] = (
        None  # {"owner": "...", "organization": "...", "tier": "community|pro|enterprise"}
    )

    # X.509 PKI for AI Agents.
    # OSS default: disabled — the core operates with bare signing public keys.
    # The internal CA hierarchy (Root/Intermediate + leaf issuance) is a
    # TrustChain Platform (Enterprise) capability; OSS users who run their own
    # CA can still opt in by setting enable_pki=True.
    enable_pki: bool = False  # Bare-key by default; CA issuance is Enterprise
    pki_agent_id: str = ""  # Agent CN (auto-generated if empty)
    pki_validity_hours: int = 1  # Short-lived agent cert validity
    pki_organization: str = "TrustChain"  # X.509 Organization name

    pki_ca_algorithm: str = "ed25519"

    def __post_init__(self) -> None:
        """Validate configuration."""
        from trustchain.signatures import algorithm

        self.algorithm = algorithm(self.algorithm)
        self.pki_ca_algorithm = algorithm(self.pki_ca_algorithm)
        if self.pki_ca_algorithm not in ("ed25519", "ml-dsa-65"):
            raise ValueError("CA keys must be Ed25519 or ML-DSA-65")

        if self.cache_ttl <= 0:
            raise ValueError("cache_ttl must be positive")

        if self.max_cached_responses <= 0:
            raise ValueError("max_cached_responses must be positive")

        if self.nonce_ttl <= 0:
            raise ValueError("nonce_ttl must be positive")

        # ADR-SEC-002 / ADR-SEC-005:
        # v3 default — chain_storage='postgres'.  Однако в dev/tests
        # поднимать PG ради каждого `TrustChain()` неоправданно, поэтому если
        # ни `chain_dsn`, ни `TC_VERIFIABLE_LOG_DSN` не выставлены —
        # автоматически переключаемся на in-memory backend с предупреждением.
        # В production/staging отсутствие DSN всегда является ошибкой: среда
        # не должна молча терять долговечность. В dev/tests fallback остаётся
        # доступен, а `TC_STRICT_CHAIN=1` включает тот же режим явно.
        if self.enable_chain and self.chain_storage == "postgres":
            has_dsn = bool(self.chain_dsn or os.environ.get("TC_VERIFIABLE_LOG_DSN"))
            if not has_dsn:
                runtime_env = os.environ.get("TC_ENVIRONMENT", "").strip().lower()
                strict_chain = os.environ.get("TC_STRICT_CHAIN", "").lower() in (
                    "1",
                    "true",
                    "yes",
                ) or runtime_env in ("production", "staging")
                if strict_chain:
                    raise RuntimeError(
                        "chain_storage='postgres' requires TC_VERIFIABLE_LOG_DSN. "
                        "Production/staging and TC_STRICT_CHAIN=1 do not allow "
                        "an in-memory fallback; set the DSN or pass "
                        "chain_storage='memory' explicitly."
                    )
                warnings.warn(
                    "chain_storage='postgres' запрошен, но TC_VERIFIABLE_LOG_DSN "
                    "не задан — автоматически используется in-memory backend. "
                    "В production выставьте DSN (ADR-SEC-005) или TC_STRICT_CHAIN=1 "
                    "для fail-closed поведения.",
                    RuntimeWarning,
                    stacklevel=3,
                )
                self.chain_storage = "memory"

        # ADR-SEC-005: in-memory nonce store is not safe for multi-instance production.
        if self.enable_nonce and self.nonce_backend == "memory":
            if os.environ.get("TC_STRICT_NONCE", "").lower() in ("1", "true", "yes"):
                raise RuntimeError(
                    "nonce_backend='memory' is forbidden when TC_STRICT_NONCE=1. "
                    "Use nonce_backend='redis' with redis_url or disable enable_nonce."
                )
            if os.environ.get("TC_ENVIRONMENT", "").strip().lower() == "production":
                warnings.warn(
                    "nonce_backend='memory' in production allows replay across restarts "
                    "and does not work across instances. Use redis + TRUSTCHAIN_REDIS_URL "
                    "or set TC_STRICT_NONCE=1 to fail-closed.",
                    RuntimeWarning,
                    stacklevel=3,
                )
