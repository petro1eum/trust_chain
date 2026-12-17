# API reference

This guide covers the public signing and verification paths in [TrustChain 3.3.0](https://pypi.org/project/trustchain/3.3.0/). See [Getting started](Getting-Started.md) for a complete two-process example. Links to the repository track `main`.

## Core classes

```python
from trustchain import TrustChain, TrustChainConfig

tc = TrustChain(TrustChainConfig(chain_storage="memory"))
```

| Operation | Return or effect |
| --- | --- |
| `@tc.tool("name")` | Decorate a function. Its call returns a `SignedResponse` with the function output in `.data`. |
| `tc.sign(tool_id, data, ...)` | Sign data supplied by the caller. The caller chooses the label. |
| `tc.verify(response)` | Check a live `SignedResponse` or compatible dictionary. Returns a boolean and can raise `NonceReplayError`. |
| `tc.verify_chain(responses)` | Verify a linear list of responses, including the preceding signature links. This uses live verification. |
| `tc.export_public_key()` | Return the Base64 public key used for verification. |
| `tc.get_key_id()` | Return the key identifier. A verifier still needs a trusted key. |
| `tc.get_tool_schema(tool_id, format="openai")` | Return a registered tool's schema. `tc.get_tools_schema(format="anthropic")` returns all schemas in the requested format. |
| `tc.get_stats()` | Return instance statistics. |

[Python exports](../../trustchain/__init__.py) · [Core implementation](../../trustchain/v2/core.py) · [Async API](../../trustchain/v2/async_core.py)

## SignedResponse

A response includes `tool_id`, `data`, `signature`, `timestamp` and, when enabled, `nonce`. Inspect `parent_signature` for a previous step. Preserve the complete envelope when exchanging evidence. Reconstructing it from a few display fields can discard signed information.

The signing API also accepts optional attribution fields including `signer_role` and `input_hash`. A signed label identifies what the signer asserted. Evaluate the key's custody and the mapping from a tool to its authorized key separately. [Attribution details](../../docs/ATTRIBUTION_AND_VALIDITY.md)

## Receipt API

| Operation | Result |
| --- | --- |
| `build_receipt(response, public_key_b64, key_id=...)` | Build a portable `Receipt`. The key ID is optional. |
| `receipt.save(path)`, `receipt.to_json()`, `receipt.to_dict()` | Write or serialize the receipt. |
| `Receipt.load(source)` | Read a file, JSON string or dictionary. Loading alone performs no authorization. |
| `receipt.verify(expected_public_key_b64=pin)` | Check the receipt against a trusted public key. |
| `verify_receipt(source, expected_public_key_b64=pin, max_age_seconds=300)` | Load and check in one call with an optional age limit in seconds. |

Supply a nonempty pin from an independent source. Fail closed on missing expected keys, load errors or a failed check.

| `ReceiptVerification` field | How to read it |
| --- | --- |
| `valid` | Overall result for the checks requested. A key mismatch can make it false even if `signature_ok` is true. |
| `signature_ok` | Verification of the envelope against the embedded key. |
| `identity_ok` | Optional identity material check. The receipt API checks the certificate representation. Full PKIX, identity and revocation policy require a separate validation path. |
| `witnesses_ok` | Result of the optional witness checks. |
| `errors`, `warnings` | Review details before accepting the result. |

An absent optional check can return `None`. If a policy requires a witness, check for explicit success with the expected witness. Apply any required authorization separately.

[Receipt implementation](../../trustchain/receipt.py) · [Format and CLI](../../docs/RECEIPTS.md) · [Mismatch examples](Examples.md)

## Storage and replay

| Setting | Scope |
| --- | --- |
| `chain_storage="memory"` | Temporary operation history for an example or test. |
| `chain_storage="postgres"` | Default log backend. Provide `chain_dsn` or `TC_VERIFIABLE_LOG_DSN`. |
| `TC_STRICT_CHAIN=1` | Reject missing PostgreSQL configuration instead of falling back to memory. |
| `nonce_backend`, `nonce_ttl` | Where replay state lives and how long it is retained. The defaults are memory and 300 seconds. |
| `storage_backend` | Response cache, separate from the operation log and nonce store. |

[Configuration](../../trustchain/v2/config.py) · [Nonce storage](../../trustchain/v2/nonce_storage.py) · [Chain of trust](Architecture.md#chain-of-trust)

## Additional APIs

| Task | Entry point | What to keep |
| --- | --- | --- |
| Register a local tool identity | [`ToolRegistry`](../../trustchain/v2/certificate.py) from `trustchain.v2.certificate` | Review the function, owner and requested permissions before certification. Verify the registered code and revocation state. |
| Produce and verify inclusion proofs | [`MerkleTree.from_chunks` and `verify_proof`](../../trustchain/v2/merkle.py) | Keep the trusted root separate from an untrusted proof. |
| Convert to a transport event | [`TrustEvent.from_signed_response`](../../trustchain/v2/events.py) | Retain the original envelope if the consumer must reverify it. |
| Work with multiple tenants | [`TenantManager.get_or_create`](../../trustchain/v2/tenants.py) | Resolve the tenant from an authorized application context. Review storage and key isolation for each tenant. |
| Connect external tools | [MCP](../../trustchain/integrations/mcp.py) and [LangChain](../../trustchain/integrations/langchain.py) | Install the corresponding extras. Check the tool allowlist and the caller's authority before execution. |

## CLI

- `tc receipt show FILE` displays a receipt. `tc receipt verify FILE --pin KEY --json` verifies it.
- `tc receipt verify --help` documents `--max-age`, `--strict` and the exit codes. A script should inspect both the exit status and the requested checks.
- `tc standards export FILE --format scitt -o result.json` creates an interoperability wrapper. Preserve the original receipt.
- `tc-verify` is a separate command for exported chain logs. Use `tc receipt verify` for a single `.tcreceipt`.

[Examples](Examples.md) · [Troubleshooting](FAQ.md) · [Home](Home.md)
