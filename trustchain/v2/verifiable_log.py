"""Verifiable Append-Only Log — Certificate Transparency for AI Agents.

Architecture (CQRS):
  - chain.log:  append-only binary file (source of truth, immutable)
  - index.db:   SQLite read projection (rebuildable from chain.log)
  - HEAD:       Merkle root hash (one hash = proof of entire chain)

Properties:
  - O(1) chain verification (compare Merkle roots)
  - O(log n) inclusion proofs (prove any op exists)
  - O(log n) consistency proofs (prove history wasn't rewritten)
  - Content-addressable IDs: id = sha256(payload)[:12]
  - CQRS: write path (chain.log) separated from read path (index.db)

Usage::

    from trustchain.v2.verifiable_log import VerifiableChainStore

    vlog = VerifiableChainStore(".trustchain")
    vlog.append("bash_tool", {"cmd": "ls"}, signature="abc123", ...)

    # O(1) verification
    result = vlog.verify()  # {"valid": True, "root": "a7f3b2...", ...}

    # O(log n) inclusion proof
    proof = vlog.inclusion_proof("a7f3b2c4e5d1")
    assert proof.verify()

    # Rebuild index from source of truth
    vlog.rebuild_index()
"""

import hashlib
import json
import os
import sqlite3
import struct
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import rfc6962
from .merkle import MerkleProof, MerkleTree, hash_data, verify_proof

# ── Merkle scheme (version-gated; see SPEC-CHAIN-INTEGRITY-1 R1/R4) ──
# "legacy": the original tree (root does NOT commit to leaf count); kept as the
# default so every existing store's HEAD stays byte-identical. "rfc6962": the
# standards-conformant tree whose root commits to the leaf count and whose
# consistency proofs a witness can verify independently. Opt in per store via
# the ``merkle_scheme`` constructor arg or the ``TC_MERKLE_SCHEME`` env var.
MERKLE_SCHEME_LEGACY = "legacy"
MERKLE_SCHEME_RFC6962 = "rfc6962"
_VALID_MERKLE_SCHEMES = frozenset({MERKLE_SCHEME_LEGACY, MERKLE_SCHEME_RFC6962})

# ── Binary Log Format ──
# Each record: [4-byte big-endian length][JSON payload bytes][newline]
RECORD_HEADER_SIZE = 4
RECORD_SEPARATOR = b"\n"


@dataclass
class InclusionProof:
    """Proof that an operation exists in the verifiable log.

    Contains the Merkle proof path and enough context to verify
    independently without access to the full chain.
    """

    op_id: str
    leaf_index: int
    merkle_proof: MerkleProof
    chain_length: int
    root_at_proof_time: str

    def verify(self, record_json: str) -> bool:
        """Verify this proof against a record's JSON content."""
        return verify_proof(record_json, self.merkle_proof, self.root_at_proof_time)

    def to_dict(self) -> dict:
        """Serialize for transmission to auditors."""
        return {
            "op_id": self.op_id,
            "leaf_index": self.leaf_index,
            "proof": self.merkle_proof.to_dict(),
            "chain_length": self.chain_length,
            "root": self.root_at_proof_time,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "InclusionProof":
        """Deserialize from dict."""
        return cls(
            op_id=data["op_id"],
            leaf_index=data["leaf_index"],
            merkle_proof=MerkleProof.from_dict(data["proof"]),
            chain_length=data["chain_length"],
            root_at_proof_time=data["root"],
        )


@dataclass
class Rfc6962InclusionProof:
    """RFC 6962 inclusion proof (audit path) for an ``rfc6962``-scheme store.

    Mirrors :class:`InclusionProof` (same ``verify(record_json)`` / ``to_dict``
    surface) but the proof is an RFC 6962 audit path of hex node hashes over the
    record bytes, so it verifies against a root that commits to the leaf count.
    """

    op_id: str
    leaf_index: int
    tree_size: int
    audit_path: List[str]  # hex node hashes, leaf→root
    root_at_proof_time: str

    def verify(self, record_json: str) -> bool:
        """Verify this proof against a record's JSON content."""
        return rfc6962.store_verify_inclusion(
            self.leaf_index,
            self.tree_size,
            record_json,
            self.audit_path,
            self.root_at_proof_time,
        )

    def to_dict(self) -> dict:
        """Serialize for transmission to auditors."""
        return {
            "scheme": MERKLE_SCHEME_RFC6962,
            "op_id": self.op_id,
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "audit_path": list(self.audit_path),
            "root": self.root_at_proof_time,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Rfc6962InclusionProof":
        """Deserialize from dict."""
        return cls(
            op_id=data["op_id"],
            leaf_index=data["leaf_index"],
            tree_size=data["tree_size"],
            audit_path=list(data["audit_path"]),
            root_at_proof_time=data["root"],
        )


def content_op_id(
    tool: str, data: Any, signature: str, timestamp: str | None = None
) -> str:
    """Content-addressable op_id (full sha256 hex).

    When a ``signature`` is present the id is derived from the *signed payload*
    (``tool|data|signature``) so any party holding the signed envelope can
    reproduce it — independent of server wall-clock. This lets a client learn
    its op_id at submit time (for later inclusion proofs) even though the log
    is persisted asynchronously. Unsigned/dev records fall back to including
    ``timestamp`` to preserve uniqueness.
    """
    body = f"{tool}|{json.dumps(data, sort_keys=True, default=str)}"
    if signature:
        payload = f"{body}|{signature}"
    else:
        payload = f"{body}|{timestamp}|{signature}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _content_id(tool: str, data: Any, timestamp: str, signature: str) -> str:
    """Compute content-addressable ID: полный sha256 hex (без усечения)."""
    return content_op_id(tool, data, signature, timestamp)


class VerifiableChainStore:
    """Certificate Transparency-style verifiable append-only log.

    Implements a cryptographically verifiable chain of AI agent operations
    using the same principles as Google Certificate Transparency:

    1. **Append-only log** (chain.log) — immutable source of truth
    2. **Merkle tree** — enables O(1) verification and O(log n) proofs
    3. **SQLite index** (index.db) — fast read projection, rebuildable

    Directory layout::

        {root_dir}/
        ├── chain.log     # append-only binary log
        ├── index.db      # SQLite read index
        └── HEAD          # current Merkle root hash
    """

    def __init__(
        self, root_dir: str = ".trustchain", merkle_scheme: Optional[str] = None
    ) -> None:
        self._root = Path(root_dir).expanduser().resolve()
        self._root.mkdir(parents=True, exist_ok=True)

        self._log_path = self._root / "chain.log"
        self._db_path = self._root / "index.db"
        self._head_path = self._root / "HEAD"
        self._scheme_path = self._root / "MERKLE_SCHEME"

        self._lock = threading.Lock()

        # ── Load or initialize ──
        self._leaf_hashes: List[str] = []
        self._merkle_tree: Optional[MerkleTree] = None
        self._rfc_leaves: List[bytes] = []
        self._rfc_root: Optional[str] = None
        self._length = 0

        # Resolve the (immutable) Merkle scheme before loading, since the load
        # path dispatches on it. See SPEC-CHAIN-INTEGRITY-1 R1/R4.
        self._scheme = self._resolve_scheme(merkle_scheme)

        self._init_sqlite()
        self._load_log()

    # ══════════════════════════════════════════════════════════════
    # Write Path
    # ══════════════════════════════════════════════════════════════

    def append(
        self,
        tool: str,
        data: Any,
        signature: str,
        signature_id: str = "",
        parent_hash: Optional[str] = None,
        key_id: str = "",
        algorithm: str = "Ed25519",
        latency_ms: float = 0,
        session_id: Optional[str] = None,
        nonce: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        response_timestamp: Optional[float] = None,
        certificate: Optional[Dict[str, Any]] = None,
        parent_signatures: Optional[list] = None,
        signed_fields: Optional[dict] = None,
    ) -> dict:
        """Append an operation to the verifiable log.

        Write path: chain.log → Merkle tree → index.db → HEAD.
        Returns the full commit record with content-addressable ID.

        ``response_timestamp`` — exact float timestamp covered by the
        Ed25519 signature (see ``SignedResponse.timestamp``).

        ``certificate`` — identity material covered by the signature.
        """
        with self._lock:
            timestamp = datetime.now(timezone.utc).isoformat()
            seq = self._length + 1

            # Content-addressable ID
            op_id = _content_id(tool, data, timestamp, signature)

            # Capture the signer's actual parent_signature (may be None)
            # before substituting the Merkle root, so signatures can be
            # re-verified from the stored record.
            signed_parent = parent_hash

            # Parent = previous Merkle root (or None for genesis)
            if parent_hash is None:
                prev_root = self._current_root()
                if prev_root is not None:
                    parent_hash = prev_root

            record: Dict[str, Any] = {
                "id": op_id,
                "seq": seq,
                "tool": tool,
                "timestamp": timestamp,
                "data": data,
                "signature": signature,
                "signature_id": signature_id,
                "parent_hash": parent_hash,
                "key_id": key_id,
                "algorithm": algorithm,
                "latency_ms": latency_ms,
                "session_id": session_id,
                "nonce": nonce,
                "metadata": metadata,
            }
            record["parent_signature"] = signed_parent
            if parent_signatures is not None:
                record["parent_signatures"] = parent_signatures
            if response_timestamp is not None:
                record["response_timestamp"] = float(response_timestamp)
            if certificate is not None:
                record["certificate"] = certificate
            from .signer import signed_extensions

            record.update(signed_extensions(signed_fields))

            # 1. Append to chain.log (source of truth)
            record_json = json.dumps(record, sort_keys=True, default=str)
            self._append_to_log(record_json)

            # 2. Update Merkle tree (scheme-aware)
            if self._scheme == MERKLE_SCHEME_RFC6962:
                # RFC 6962 leaf = the record bytes; the root commits to the leaf
                # count (SPEC-CHAIN-INTEGRITY-1 R1).
                self._rfc_leaves.append(record_json.encode("utf-8"))
                self._rfc_root = rfc6962.merkle_tree_hash(self._rfc_leaves).hex()
                new_root = self._rfc_root
            else:
                # ``_leaf_hashes`` already stores ``sha256(record_json)``; use
                # ``from_leaves`` so ``InclusionProof.verify(record_json)`` works
                # without the client re-hashing twice (см. ADR-SEC-005 §Merkle).
                leaf_hash = hash_data(record_json)
                self._leaf_hashes.append(leaf_hash)
                if (
                    self._merkle_tree is not None
                    and len(self._merkle_tree.leaves) == len(self._leaf_hashes) - 1
                ):
                    self._merkle_tree.append_leaf(leaf_hash)
                else:
                    self._merkle_tree = MerkleTree.from_leaves(list(self._leaf_hashes))
                new_root = self._merkle_tree.root

            # 3. Write HEAD (Merkle root)
            self._save_head(new_root)

            # 4. Index in SQLite
            self._index_record(record)

            self._length = seq
            return record

    # ══════════════════════════════════════════════════════════════
    # Read Path (via SQLite index)
    # ══════════════════════════════════════════════════════════════

    def log(
        self,
        limit: int = 20,
        offset: int = 0,
        tool: Optional[str] = None,
        session_id: Optional[str] = None,
        reverse: bool = True,
    ) -> List[dict]:
        """Query chain history via SQLite index."""
        query = "SELECT record_json FROM chain_log WHERE 1=1"
        params: list = []

        if tool:
            query += " AND tool = ?"
            params.append(tool)

        if session_id:
            query += " AND session_id = ?"
            params.append(session_id)

        order = "DESC" if reverse else "ASC"
        query += f" ORDER BY seq {order} LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        rows = self._db.execute(query, params).fetchall()
        return [json.loads(row[0]) for row in rows]

    def show(self, op_id: str) -> Optional[dict]:
        """Get a single operation by ID."""
        row = self._db.execute(
            "SELECT record_json FROM chain_log WHERE op_id = ?", (op_id,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def blame(self, tool: str, limit: int = 50) -> List[dict]:
        """Find all operations by tool (indexed query)."""
        rows = self._db.execute(
            "SELECT record_json FROM chain_log WHERE tool = ? ORDER BY seq DESC LIMIT ?",
            (tool, limit),
        ).fetchall()
        return [json.loads(row[0]) for row in rows]

    def status(self) -> dict:
        """Chain health summary."""
        stats = self._db.execute("""SELECT
                COUNT(*) as total,
                COUNT(DISTINCT tool) as tools,
                MIN(timestamp) as first_op,
                MAX(timestamp) as last_op,
                AVG(latency_ms) as avg_latency
            FROM chain_log""").fetchone()

        tool_counts = self._db.execute(
            "SELECT tool, COUNT(*) as cnt FROM chain_log GROUP BY tool ORDER BY cnt DESC"
        ).fetchall()

        return {
            "length": stats[0],
            "tools_count": stats[1],
            "first_operation": stats[2],
            "last_operation": stats[3],
            "avg_latency_ms": round(stats[4], 2) if stats[4] else 0,
            "merkle_root": self.merkle_root,
            "tools": {row[0]: row[1] for row in tool_counts},
            "log_size_bytes": (
                self._log_path.stat().st_size if self._log_path.exists() else 0
            ),
            "index_size_bytes": (
                self._db_path.stat().st_size if self._db_path.exists() else 0
            ),
        }

    def diff(self, op_id_a: str, op_id_b: str) -> dict:
        """Compare two operations."""
        a = self.show(op_id_a)
        b = self.show(op_id_b)
        if not a or not b:
            return {"error": "Operation not found", "a": op_id_a, "b": op_id_b}

        changes = {}
        all_keys = set(list(a.keys()) + list(b.keys()))
        for key in sorted(all_keys):
            va = a.get(key)
            vb = b.get(key)
            if va != vb:
                changes[key] = {"a": va, "b": vb}

        return {"op_a": op_id_a, "op_b": op_id_b, "changes": changes}

    # ══════════════════════════════════════════════════════════════
    # Cryptographic Verification
    # ══════════════════════════════════════════════════════════════

    def verify(self, public_key: str | dict[str, str] | None = None) -> dict:
        """Recompute the Merkle root and check signatures in the same pass."""
        from .chain_store import record_verifier, verify_record_signature

        verifier = record_verifier(public_key) if public_key is not None else None
        stored = self._load_head()
        verified = unavailable = 0
        invalid = []
        leaves = []
        rfc = self._scheme == MERKLE_SCHEME_RFC6962
        for line in self._iter_log_records():
            leaves.append(line.encode("utf-8") if rfc else hash_data(line))
            if verifier is None:
                continue
            record = json.loads(line)
            ok = verify_record_signature(record, verifier)
            if ok is None:
                unavailable += 1
            elif ok:
                verified += 1
            else:
                invalid.append({"id": record.get("id"), "error": "invalid_signature"})
        if not leaves and not self._length and not stored:
            computed, method = stored, "empty_chain"
        elif rfc:
            computed, method = (
                rfc6962.merkle_tree_hash(leaves).hex(),
                "rfc6962_merkle_root",
            )
        else:
            computed, method = (
                MerkleTree.from_leaves(leaves).root,
                "merkle_root_comparison",
            )
        return {
            "valid": computed == stored and len(leaves) == self._length and not invalid,
            "length": len(leaves),
            "stored_root": stored,
            "computed_root": computed,
            "method": method,
            "signatures_checked": verifier is not None,
            "signatures_verified": verified,
            "signatures_unverifiable": unavailable,
            "invalid_signatures": invalid,
            "verified_at": datetime.now(timezone.utc).isoformat(),
        }

    def inclusion_proof(
        self, op_id: str
    ) -> Optional[InclusionProof | Rfc6962InclusionProof]:
        """Generate O(log n) proof that an operation exists in the chain.

        Returns an InclusionProof (legacy) or Rfc6962InclusionProof (rfc6962)
        that can be verified independently by any auditor who knows the root.
        """
        # Find the leaf index for this op_id
        row = self._db.execute(
            "SELECT seq FROM chain_log WHERE op_id = ?", (op_id,)
        ).fetchone()
        if not row:
            return None

        leaf_index = row[0] - 1  # seq is 1-based, leaves are 0-based

        if self._scheme == MERKLE_SCHEME_RFC6962:
            if leaf_index >= len(self._rfc_leaves) or self._rfc_root is None:
                return None
            audit_path = [
                h.hex() for h in rfc6962.inclusion_proof(leaf_index, self._rfc_leaves)
            ]
            return Rfc6962InclusionProof(
                op_id=op_id,
                leaf_index=leaf_index,
                tree_size=self._length,
                audit_path=audit_path,
                root_at_proof_time=self._rfc_root,
            )

        if self._merkle_tree is None:
            return None
        if leaf_index >= len(self._leaf_hashes):
            return None

        merkle_proof = self._merkle_tree.get_proof(leaf_index)

        return InclusionProof(
            op_id=op_id,
            leaf_index=leaf_index,
            merkle_proof=merkle_proof,
            chain_length=self._length,
            root_at_proof_time=self._merkle_tree.root,
        )

    def consistency_proof(self, old_length: int, old_root: str) -> dict:
        """Prove that the chain at old_length is a prefix of the current chain.

        This proves the log hasn't been rewritten — only appended to.
        The old root should be derivable from the first old_length leaves.
        """
        if old_length > self._length:
            return {
                "consistent": False,
                "reason": f"old_length {old_length} > current {self._length}",
            }

        if self._scheme == MERKLE_SCHEME_RFC6962:
            return self._rfc6962_consistency_proof(old_length, old_root)

        if old_length == 0:
            return {"consistent": True, "reason": "empty_prefix"}

        # Rebuild tree from first old_length leaves
        old_tree = MerkleTree.from_leaves(list(self._leaf_hashes[:old_length]))

        consistent = old_tree.root == old_root

        return {
            "consistent": consistent,
            "old_length": old_length,
            "old_root": old_root,
            "recomputed_old_root": old_tree.root,
            "current_length": self._length,
            "current_root": self._merkle_tree.root if self._merkle_tree else None,
        }

    def _rfc6962_consistency_proof(self, old_length: int, old_root: str) -> dict:
        """RFC 6962 consistency proof (SPEC-CHAIN-INTEGRITY-1 R4).

        Returns the compact consistency ``proof`` so a witness can verify the
        append-only invariant INDEPENDENTLY (against its OWN remembered old
        root) instead of trusting a self-reported boolean. ``consistent`` is a
        convenience self-check computed with the same primitive.
        """
        current_root = self._current_root()
        if old_length == 0:
            return {
                "scheme": MERKLE_SCHEME_RFC6962,
                "consistent": True,
                "reason": "empty_prefix",
                "old_length": 0,
                "old_root": old_root,
                "current_length": self._length,
                "current_root": current_root,
                "proof": [],
            }
        proof_hex = [
            h.hex() for h in rfc6962.consistency_proof(old_length, self._rfc_leaves)
        ]
        recomputed_old_root = rfc6962.merkle_tree_hash(
            self._rfc_leaves[:old_length]
        ).hex()
        consistent = rfc6962.store_verify_consistency(
            old_length,
            self._length,
            old_root,
            current_root or "",
            proof_hex,
        )
        return {
            "scheme": MERKLE_SCHEME_RFC6962,
            "consistent": consistent,
            "old_length": old_length,
            "old_root": old_root,
            "recomputed_old_root": recomputed_old_root,
            "current_length": self._length,
            "current_root": current_root,
            "proof": proof_hex,
        }

    # ══════════════════════════════════════════════════════════════
    # Maintenance
    # ══════════════════════════════════════════════════════════════

    def rebuild_index(self) -> dict:
        """Rebuild index.db from chain.log (disaster recovery).

        The chain.log is the source of truth. If index.db becomes
        corrupted, delete it and call this method.
        """
        # Drop and recreate
        self._db.execute("DELETE FROM chain_log")
        self._db.commit()

        count = 0
        for record_json in self._iter_log_records():
            record = json.loads(record_json)
            self._index_record(record)
            count += 1

        return {"rebuilt": True, "records": count}

    def export_json(self, filepath: Optional[str] = None) -> str:
        """Export entire chain as JSON."""
        records = self.log(limit=999999, reverse=False)
        output = json.dumps(
            {
                "chain": records,
                "merkle_root": self.merkle_root,
                "length": self._length,
                "exported_at": datetime.now(timezone.utc).isoformat(),
            },
            indent=2,
            default=str,
        )
        if filepath:
            Path(filepath).write_text(output, encoding="utf-8")
        return output

    @property
    def head(self) -> Optional[str]:
        """Current HEAD — latest Merkle root hash."""
        return self._current_root()

    @property
    def merkle_root(self) -> Optional[str]:
        """Alias for head — the Merkle root of the entire chain."""
        return self.head

    @property
    def length(self) -> int:
        """Number of operations in the chain."""
        return self._length

    def close(self) -> None:
        """Close SQLite connection."""
        if hasattr(self, "_db") and self._db:
            self._db.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    # ══════════════════════════════════════════════════════════════
    # Internal: Binary Log
    # ══════════════════════════════════════════════════════════════

    def _append_to_log(self, record_json: str) -> None:
        """Append a record to chain.log in binary format."""
        data = record_json.encode("utf-8")
        header = struct.pack(">I", len(data))

        with open(self._log_path, "ab") as f:
            f.write(header)
            f.write(data)
            f.write(RECORD_SEPARATOR)
            f.flush()

    def _iter_log_records(self) -> Any:
        """Iterate over all records in chain.log."""
        if not self._log_path.exists():
            return

        with open(self._log_path, "rb") as f:
            while True:
                header = f.read(RECORD_HEADER_SIZE)
                if not header or len(header) < RECORD_HEADER_SIZE:
                    break

                length = struct.unpack(">I", header)[0]
                data = f.read(length)
                if len(data) < length:
                    break

                # Read separator
                f.read(len(RECORD_SEPARATOR))

                yield data.decode("utf-8")

    def _load_log(self) -> None:
        """Load chain.log into memory: rebuild leaf hashes and Merkle tree."""
        self._leaf_hashes = []
        self._rfc_leaves = []
        self._length = 0

        if self._scheme == MERKLE_SCHEME_RFC6962:
            for record_json in self._iter_log_records():
                self._rfc_leaves.append(record_json.encode("utf-8"))
                self._length += 1
            self._rfc_root = (
                rfc6962.merkle_tree_hash(self._rfc_leaves).hex()
                if self._rfc_leaves
                else None
            )
            self._merkle_tree = None
            return

        for record_json in self._iter_log_records():
            leaf_hash = hash_data(record_json)
            self._leaf_hashes.append(leaf_hash)
            self._length += 1

        if self._leaf_hashes:
            self._merkle_tree = MerkleTree.from_leaves(list(self._leaf_hashes))
        else:
            self._merkle_tree = None

    # ══════════════════════════════════════════════════════════════
    # Internal: SQLite Index
    # ══════════════════════════════════════════════════════════════

    def _init_sqlite(self) -> None:
        """Initialize SQLite index database."""
        self._db = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")

        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS chain_log (
                seq          INTEGER PRIMARY KEY,
                op_id        TEXT NOT NULL UNIQUE,
                tool         TEXT NOT NULL,
                timestamp    TEXT NOT NULL,
                signature    TEXT NOT NULL,
                session_id   TEXT,
                latency_ms   REAL DEFAULT 0,
                record_json  TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_chain_tool ON chain_log(tool);
            CREATE INDEX IF NOT EXISTS idx_chain_timestamp ON chain_log(timestamp);
            CREATE INDEX IF NOT EXISTS idx_chain_session ON chain_log(session_id);
            CREATE INDEX IF NOT EXISTS idx_chain_op_id ON chain_log(op_id);
        """)
        self._db.commit()

    def _index_record(self, record: dict) -> None:
        """Index a record in SQLite."""
        record_json = json.dumps(record, sort_keys=True, default=str)
        self._db.execute(
            """INSERT OR REPLACE INTO chain_log
               (seq, op_id, tool, timestamp, signature, session_id, latency_ms, record_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                record["seq"],
                record["id"],
                record["tool"],
                record["timestamp"],
                record["signature"],
                record.get("session_id"),
                record.get("latency_ms", 0),
                record_json,
            ),
        )
        self._db.commit()

    # ══════════════════════════════════════════════════════════════
    # Internal: HEAD
    # ══════════════════════════════════════════════════════════════

    def _resolve_scheme(self, requested: Optional[str]) -> str:
        """Determine this store's immutable Merkle scheme.

        Precedence: a persisted ``MERKLE_SCHEME`` file (authoritative — a store's
        scheme never changes once records exist) → else, for a pre-existing log
        with records, ``legacy`` (so its HEAD stays byte-identical) → else the
        requested scheme / ``TC_MERKLE_SCHEME`` env / ``legacy`` default. The
        resolved scheme is persisted so it is stable across reopens.
        """
        if self._scheme_path.exists():
            persisted = self._scheme_path.read_text(encoding="utf-8").strip()
            if persisted in _VALID_MERKLE_SCHEMES:
                return persisted
        # No persisted scheme: a pre-existing non-empty log predates schemes and
        # must remain legacy; a fresh store honors the requested/env/default.
        if self._log_path.exists() and self._log_path.stat().st_size > 0:
            scheme = MERKLE_SCHEME_LEGACY
        else:
            scheme = requested or os.environ.get(
                "TC_MERKLE_SCHEME", MERKLE_SCHEME_LEGACY
            )
            if scheme not in _VALID_MERKLE_SCHEMES:
                raise ValueError(f"unknown merkle_scheme: {scheme!r}")
        self._scheme_path.write_text(scheme, encoding="utf-8")
        return scheme

    def _current_root(self) -> Optional[str]:
        """Current Merkle root (hex) for the active scheme, or None if empty."""
        if self._scheme == MERKLE_SCHEME_RFC6962:
            return self._rfc_root
        return self._merkle_tree.root if self._merkle_tree else None

    def _save_head(self, root: str) -> None:
        """Write Merkle root to HEAD file."""
        self._head_path.write_text(root, encoding="utf-8")

    def _load_head(self) -> Optional[str]:
        """Read Merkle root from HEAD file."""
        if self._head_path.exists():
            return self._head_path.read_text(encoding="utf-8").strip()
        return None
