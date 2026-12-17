# TrustChain `.tcreceipt` Specification

`.tcreceipt` is the portable evidence object owned by TrustChain.

It is a self-contained JSON document that lets a third party verify that a tool
output or agent response was signed by a known key. The verifier does not need
access to the original agent, production database, or TrustChain SaaS endpoint.

## Contract

Current stable contract:

| Field | Value |
|-------|-------|
| `format` | `tcreceipt` |
| `version` | `1` |
| Canonicalization | JSON with sorted keys and minified separators |
| Signature algorithm | Ed25519 |
| Base verification | Offline, no network required |

## Minimal Shape

```json
{
  "format": "tcreceipt",
  "version": 1,
  "issued_at": "2026-04-23T14:30:00Z",
  "envelope": {
    "tool_id": "sec_filing_lookup",
    "data": {"company": "Acme", "revenue_usd": 4812300000},
    "signature": "base64-ed25519-signature",
    "signature_id": "uuid",
    "timestamp": 1776954600.12,
    "nonce": "uuid",
    "parent_signature": null
  },
  "key": {
    "algorithm": "ed25519",
    "key_id": "producer-key-id",
    "public_key_b64": "base64-raw-ed25519-public-key"
  },
  "identity": null,
  "witnesses": null,
  "summary": {
    "tool_id": "sec_filing_lookup",
    "timestamp_iso": "2026-04-23T14:30:00Z",
    "signature_short": "abc12345..."
  }
}
```

## Fields

| Field | Required | Meaning |
|-------|----------|---------|
| `format` | yes | Must be `tcreceipt`. |
| `version` | yes | Receipt schema version. Current stable value: `1`. |
| `issued_at` | yes | UTC time when the receipt wrapper was built. |
| `envelope` | yes | The exact TrustChain signed response. This is what the signature covers. |
| `key` | yes | Algorithm, key id, and public key for offline verification. |
| `identity` | no | Optional certificate chain or registry-backed identity metadata. |
| `witnesses` | no | Optional witness co-signatures or custody proofs. |
| `summary` | no | Human-readable helper fields. Not trusted for cryptographic checks. |

## Verification model

Start with the [two-process example](wiki/Getting-Started.md). The reviewer reads `packing.tcreceipt` and obtains the producer's public key independently. The following code uses the example's separate `producer.pub` file.

```python
from pathlib import Path
from trustchain import Receipt

pin = Path("producer.pub").read_text().strip()
if not pin:
    raise SystemExit("Missing trusted public key")
receipt = Receipt.load("packing.tcreceipt")
report = receipt.verify(expected_public_key_b64=pin)
if not report.valid:
    raise SystemExit(report.errors)
print(report.signature_ok)
```

1. Check the signature against the embedded key. This establishes internal consistency for the signed fields.
2. Require the expected key when attributing the result to a known producer. A different key can yield `signature_ok=True` and `valid=False`.
3. Apply any required age, identity and witness policies. The receipt identity check inspects the certificate representation. Certificate path validation, authorized identity and revocation checks require separate trust decisions.
4. Use the signed envelope to inspect the result. Treat `summary` and other display fields as untrusted. [Details and negative examples](wiki/Examples.md).

The receipt check can be repeated. The live `TrustChain.verify` API applies nonce and freshness checks by default.

## CLI

After running the example, use the same trusted key and receipt. Require a nonempty pin before running the verifier.

```bash
tc receipt show packing.tcreceipt
pin="$(cat producer.pub)"
test -n "$pin" && tc receipt verify packing.tcreceipt --pin "$pin" --json
```

To wrap a previously exported complete signed response, use `tc receipt build signed_response.json --key pubkey.json -o packing.tcreceipt` in a separate directory. The key must correspond to the signer of the original response.

## Standards export

Retain the original receipt alongside the exported wrappers.

```bash
tc standards export packing.tcreceipt --format scitt -o result.air.json
tc standards export packing.tcreceipt --format w3c-vc -o result.vc.json
tc standards export packing.tcreceipt --format intoto -o result.intoto.json
```

## Anchoring

For an existing file-backed chain, store a chain-head checkpoint somewhere the agent cannot modify. The in-memory quick start does not create this directory.

```bash
tc anchor export -d .trustchain -o chain.anchor.json
tc anchor verify chain.anchor.json -d .trustchain
```

The anchor contains:

- `head`
- `length`
- `chain_sha256`
- `chain_valid`
- optional `merkle_root`

## Limits

TrustChain receipts prove origin and integrity of signed bytes. They do not
prove the real-world truth of the data, the absence of tool compromise, or legal
compliance by themselves.

For high-assurance deployments, combine receipts with pinned identities,
revocation checks, external anchoring, KMS/HSM, and operational controls.

[Tool PKI](TOOL_PKI.md) · [Compliance evidence](COMPLIANCE.md) · [Standards](STANDARDS.md)
