# Frequently asked questions

## General

### Which package should I install?

Install `trustchain` to sign and verify tool responses in Python. Use [APatch Core](https://github.com/petro1eum/apatch-oss) for coding tasks with a controlled scope and verification plan. Install [APatch Studio OSS](https://github.com/petro1eum/apatch-studio-oss) to operate Core from a local browser. Studio resolves Core, which depends on TrustChain.

### Do I need an account, a hosted service or a blockchain?

No. The [first example](Getting-Started.md) uses a local Ed25519 key, a temporary chain and a JSON receipt. The optional [public registry](../../docs/public-registry.md) distributes certificates and revocation material.

### Is a signed result correct?

The signature covers signed content. A tool can receive bad input or produce a wrong result. The party controlling the signing key can also sign arbitrary data. Verify who controls the key and independently check the outcome. [Attribution and validity](../../docs/ATTRIBUTION_AND_VALIDITY.md)

## Troubleshooting

| Symptom | Likely explanation | Next step |
| --- | --- | --- |
| `NonceReplayError` on a second check | Live verification already used this nonce. | Use the original verified result for the live operation. For historical review, open the saved receipt with `verify_receipt`. |
| `signature_ok=True` and `valid=False` | The embedded key verifies the signature, but the expected key or another policy check failed. | Inspect `errors`. Verify the expected key independently before trusting the sender. [Reproduce a mismatch](Examples.md). |
| `signature_ok=False` after reformatting data | A signed field changed or the envelope was reconstructed incorrectly. | Recover the original envelope. Keep display transformations separate. |
| `identity_ok` or `witnesses_ok` is `None` | The corresponding evidence may be absent. | If your policy requires it, obtain and validate that evidence before accepting. |
| The default PostgreSQL configuration warns or fails at startup | A DSN is missing. Strict environments can refuse to start. | For a disposable demo select `chain_storage="memory"` explicitly. For a persistent log configure your DSN and verify the backend. |
| A new run no longer verifies past results | A fresh instance may have a different key. | Use the public key associated with the original signer at issuance and retain the original receipt. |
| `tc` cannot be found | The shell may use a different Python environment. | Activate the installation environment, then check `python -m pip show trustchain` and `tc --help`. |
| My customer got a hash but no file | A digest identifies bytes. The task may have requested evidence only. | Check the agreed delivery list and [Studio file handoff](https://github.com/petro1eum/apatch-studio-oss/blob/main/docs/GETTING-STARTED.md#delivering-files-to-a-customer). |

## Integration

### How do I add an adapter?

Use quoted extras in the same environment as your program. For MCP, install `"trustchain[mcp]==3.3.0"`. For LangChain and MCP, use `"trustchain[integrations]==3.3.0"`. See the [package metadata](../../pyproject.toml) and the [MCP example](../../examples/mcp_claude_desktop.py).

### Can I check a receipt offline?

Yes, with the receipt and a trusted public key. If you also require certificate status, witnesses or an external timestamp, plan how to acquire and validate that evidence. The basic receipt identity check alone does not establish a trusted certificate chain.

### Can I publish a receipt?

Read the envelope first. Anyone with the file may be able to read its data. Use a deliberately shareable payload at signing time. Removing a sensitive signed field later changes the evidence.

### How should I estimate performance?

Measure the actual payloads, key provider, log backend and concurrency used in your deployment. [Benchmark source](../../benchmarks/run_benchmarks.py) and [PostgreSQL log measurements](../../docs/POSTGRES_LOG_MEMORY.md) describe separate workloads.

[Getting started](Getting-Started.md) · [API](API-Reference.md) · [Architecture](Architecture.md) · [Home](Home.md)
