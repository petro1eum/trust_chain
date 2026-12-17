# Architecture

TrustChain has two common consumers. A running application wants to use a result once. A reviewer wants to reopen evidence later. They can start with the same signed response and apply different verification policies.

```mermaid
flowchart TD
    A["Application calls a registered tool"] --> B["Tool returns data"]
    B --> C["Signer creates a SignedResponse"]
    C --> D["Live verifier checks signature, time and nonce"]
    C --> E["Receipt contains envelope and public key"]
    C --> F["Configured operation log"]
    G["Expected public key from a trusted source"] --> H["Reviewer verifies receipt"]
    E --> H
    H --> I["Reviewer checks inputs and acceptance criteria"]
```

## Signing boundary

A function decorated with `@tc.tool("pack")` returns a signed response. With `tc.sign("pack", data)` the caller directly supplies the value and label. In both paths, the key holder controls what gets signed. If the caller can sign arbitrary values under the same key, a recipient cannot infer independent execution from the label alone.

To make attribution stronger, decide who holds the key, which key is authorized for each tool, how the request is bound to the response and how the verifier learns the expected identity. See [attribution and validity](../../docs/ATTRIBUTION_AND_VALIDITY.md) and [tool PKI](../../docs/TOOL_PKI.md).

## Live response or saved receipt

| Decision | Live application | Later reviewer |
| --- | --- | --- |
| Input | `SignedResponse` | `.tcreceipt` plus an independently obtained key |
| API | `tc.verify(response)` | `verify_receipt(path, expected_public_key_b64=pin)` |
| Repetition | The default nonce check rejects reuse within its scope and time window. | A saved receipt can be checked repeatedly. |
| Additional policy | Authorize the requested action, bind its inputs and handle duplicate operations. | Check signer identity, any required witnesses, freshness and the business result. |

[Try both paths](Examples.md). Do not use a historical receipt as a fresh authorization to execute a task.

## Chain of trust

A child can refer to a preceding signed response through `parent_signature`. A merge can carry multiple parent signatures. These links let a verifier check relationships among recorded steps. They cannot reveal an omitted action that was never recorded.

- Use `tc.verify_chain(steps)` for a fresh linear list. It runs live checks on the responses.
- For an in-memory chain signed by one key, `tc.chain.verify(public_key=trusted_key)` also checks the stored signatures. Inspect `signatures_checked`, `signatures_verified` and `signatures_unverifiable` alongside `valid`. A structural check without a public key has a different scope.
- For branches, checkpoints and compensating actions, see the [context layer](../../docs/TRUSTCHAIN_CONTEXT_LAYER.md) and [DAG guide](../../docs/V3_DAG_MERGE.md). A recorded reversal leaves the original action in history. External systems require their own authorized compensation.

## What survives a restart?

| State | Local example | Deployment decision |
| --- | --- | --- |
| Signing key | Temporary instance key | Protect the signing key and retain historical public keys for old receipts. |
| Nonces | In-process store | Use shared replay state if multiple workers can accept the same response. |
| Operation log | `chain_storage="memory"` | For PostgreSQL configure `TC_VERIFIABLE_LOG_DSN` or `chain_dsn` and require the intended backend. |
| Portable evidence | Explicit `receipt.save(...)` | Retain receipts according to the sensitivity of the signed data. |

The operation log, response cache and nonce store have separate settings. Saving a receipt does not persist the signing key. [PostgreSQL log internals](../../docs/POSTGRES_LOG_MEMORY.md) · [Configuration](../../trustchain/v2/config.py)

## Merkle trees

A Merkle proof can establish that a specific fragment belongs to a tree with a known root. The reviewer must have a reason to trust the root, for example a signed checkpoint obtained independently. A proof for one page says nothing about the factual accuracy of that page. [Run the fragment example](Examples.md#4-check-a-single-document-fragment).

## From technical evidence to acceptance

APatch Core records evidence about scoped agent work. Studio presents it to the person responsible for delivery. If a CoWork task requires files, the performer reviews and submits the agreed versions. The customer needs the files to inspect their content and the authority to accept the result. A signature, an upload acknowledgement and customer acceptance are distinct records.

[Studio delivery](https://github.com/petro1eum/apatch-studio-oss/blob/main/docs/GETTING-STARTED.md#delivering-files-to-a-customer) · [API](API-Reference.md) · [FAQ](FAQ.md) · [Home](Home.md)
