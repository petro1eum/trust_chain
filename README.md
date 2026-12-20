# TrustChain v3.4.0rc1

This release candidate adds [optional ML-DSA-65 and hybrid signatures](docs/SIGNATURE-PROFILES.md). Ed25519 remains the default. The installation examples below use the stable 3.3.0 release.

**Sign a tool result in Python. Verify it later, even on a different machine.** TrustChain packages the signed response and its public key in a portable `.tcreceipt` file. The recipient can check the signature against a key they trust without calling the original tool.

[PyPI](https://pypi.org/project/trustchain/3.3.0/) · [Quick start](https://github.com/petro1eum/trust_chain/wiki/Getting-Started) · [Быстрый старт](QUICK_START.md) · [API](docs/wiki/API-Reference.md) · [Notebooks](examples/README.md) · [MIT license](LICENSE)

## Installation

Use **Python 3.10+** in a new directory. On macOS or Linux run

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "trustchain==3.3.0"
```

## Quick start

Save the following as `packing.py` and run `python packing.py`. This example uses a temporary in-memory chain. No database, hosted registry or model key is required.

```python
from trustchain import TrustChain, TrustChainConfig, build_receipt, verify_receipt

tc = TrustChain(TrustChainConfig(chain_storage="memory"))

@tc.tool("pack")
def pack(boxes: int, size: int) -> dict:
    return {"units": boxes * size}

answer = pack(3, 8)
public_key = tc.export_public_key()
receipt = build_receipt(answer, public_key)
receipt.save("packing.tcreceipt")

check = verify_receipt("packing.tcreceipt", expected_public_key_b64=public_key)
print(answer.data, check.valid)

changed = receipt.to_dict()
changed["envelope"]["data"]["units"] = 25
print(verify_receipt(changed, expected_public_key_b64=public_key).valid)
```

```text
{'units': 24} True
False
```

The first check verifies the signed quantity. Changing 24 to 25 breaks verification. The file on disk still holds the original response.

**Where does trust come from?** The demo uses the producer's public key in the same process. For a real handoff, the recipient must obtain the expected public key independently. Someone could replace both the data and the key in an untrusted file. A signature binds the content to a key. The quality of the input, key custody and correctness of the calculation need their own checks.

[Verify in a second process](https://github.com/petro1eum/trust_chain/wiki/Getting-Started) · [Receipt format](docs/RECEIPTS.md) · [What the signer actually attests](docs/ATTRIBUTION_AND_VALIDITY.md)

## Choose the right check

| Question | Use | What to look for |
| --- | --- | --- |
| Can I use this live response once? | `tc.verify(response)` | A valid signature and the configured freshness and nonce checks. Reusing the nonce can raise `NonceReplayError`. |
| Can a reviewer reopen the same evidence? | `verify_receipt(path, expected_public_key_b64=pin)` | Check `valid`, inspect errors and apply any required identity, witness or age policy. |
| Did the signed steps link in order? | `tc.verify_chain(steps)` | Each step must reference the preceding signature. Pass fresh responses to this check. |
| Is the signed value the correct business result? | Independent acceptance tests | Compare the data, inputs and agreed criteria. A valid signature alone cannot answer this. |

## CLI

The package installs two commands for different inputs. Check the command help before using an existing export.

| Input | Command | Purpose |
| --- | --- | --- |
| A receipt from the example | `tc receipt show packing.tcreceipt` | Inspect the contents locally. |
| A receipt and a trusted public key | `tc receipt verify packing.tcreceipt --pin "${PUBLIC_KEY:?}" --json` | Verify against the expected signer. Set `PUBLIC_KEY` to a nonempty Base64 public key obtained independently. |
| A verified receipt | `tc standards export packing.tcreceipt --format scitt -o packing.air.json` | Create an exchange document. Retain the original receipt. |
| A chain export | `tc-verify --help` | Select the log verification options for an existing export. |

For a copyable workflow that passes the public key between two processes, follow [Getting started](docs/wiki/Getting-Started.md). Read [the CLI and format reference](docs/RECEIPTS.md) for additional export formats.

## Storage and keys

The quick start keeps chain state in memory and saves one receipt. Restarting it creates a fresh signer. Keep the public key for each historical receipt. Keep signing keys private.

For a persistent log, install `"trustchain[postgres]==3.3.0"` and configure `TC_VERIFIABLE_LOG_DSN` through your deployment's secret management. PostgreSQL is the default chain backend. Without a configured DSN the default can warn and fall back to memory. Set `TC_STRICT_CHAIN=1` to require the configured PostgreSQL backend. [Log implementation](docs/POSTGRES_LOG_MEMORY.md) · [Storage configuration](trustchain/v2/config.py)

### Public certificate registry

Teams can distribute public keys directly or use a certificate registry. A certificate-based verifier needs a trusted root, the expected identity, certificate validity and revocation checks. The [registry guide](docs/public-registry.md) covers certificate discovery. Local signing and pinned-key verification work offline.

## TrustChain, APatch and CoWork

| Goal | Component |
| --- | --- |
| Sign a tool response and verify a receipt | **TrustChain** — this Python library and the `tc` CLI |
| Bind a coding agent to requirements, allowed files and checks | [APatch Core](https://github.com/petro1eum/apatch-oss) — CLI and MCP runtime |
| Approve a plan, review the run and submit agreed files | [APatch Studio OSS](https://github.com/petro1eum/apatch-studio-oss) — local browser workspace |
| Review submitted work as the customer | [CoWork](https://trust-chain.ai/) — connected project, permissions and acceptance |

A digest supports comparison with a particular file. To inspect its contents the recipient needs the file itself. [Studio's delivery guide](https://github.com/petro1eum/apatch-studio-oss/blob/main/docs/GETTING-STARTED.md#delivering-files-to-a-customer) explains how the parties agree on those files.

## Features

| Area | References |
| --- | --- |
| Signed tools, async calls, chains and Merkle proofs | [Runnable examples](docs/wiki/Examples.md) · [Architecture](docs/wiki/Architecture.md) · [API](docs/wiki/API-Reference.md) |
| Agent tools and frameworks | [MCP](examples/mcp_claude_desktop.py) · [LangChain](examples/langchain_agent.py) · [FastAPI, Pydantic and telemetry](trustchain/integrations/) |
| Checkpoints, branches and compensating actions | [Context layer](docs/TRUSTCHAIN_CONTEXT_LAYER.md) · [DAG merges](docs/V3_DAG_MERGE.md) · [Comparison with Git](docs/TRUSTCHAIN_VS_GIT.md) |
| Tool identity and attribution | [Tool PKI](docs/TOOL_PKI.md) · [Signed fields and key custody](docs/ATTRIBUTION_AND_VALIDITY.md) |
| Interoperability and audit | [Receipts](docs/RECEIPTS.md) · [Standards](docs/STANDARDS.md) · [Compliance evidence](docs/COMPLIANCE.md) |

Adapters use optional dependencies. For example, install `"trustchain[mcp]==3.3.0"` for MCP or `"trustchain[integrations]==3.3.0"` for the combined adapters. See the [package extras](pyproject.toml) for the full list.

## Interactive examples

Start with the [tutorial](examples/trustchain_tutorial.ipynb) or [portable receipts](examples/trustchain_receipts.ipynb). Continue with the [LLM tool boundary](examples/trustchain_llm.ipynb), [advanced features](examples/trustchain_advanced.ipynb) and [full workflow](examples/trustchain_full_demo.ipynb). The [notebook guide](examples/README.md) lists external service requirements and execution instructions.

## Security model

- Keep private keys outside shared documents. A process holding a signing key can sign arbitrary values.
- Treat receipt data as readable. Check for sensitive content before sharing.
- Choose nonce storage appropriate to the number of workers. An in-memory nonce store is local to its process.
- Bind any compensating action to the original operation and review external effects. Recording a reversal cannot undo an external service operation by itself.

[Security notes in Russian](docs/wiki/Security.md) · [Attribution and historical validity](docs/ATTRIBUTION_AND_VALIDITY.md) · [Troubleshooting](docs/wiki/FAQ.md)

## Documentation

[Documentation map](docs/README.md) · [GitHub Wiki](https://github.com/petro1eum/trust_chain/wiki) · [Documentation site](https://petro1eum.github.io/trust_chain/documentation.html) · [Open source and commercial features](docs/PRODUCT_MATRIX.md)

The wiki introduces the public Python package. Protocol references, tests and examples live alongside the code. Consult the product matrix before relying on a feature from a commercial edition.

The language guides open with a 3.3.0 example. Older walkthroughs are labeled by version.

| Language | Guide |
|----------|-------|
| Russian | [GUIDE_RU.md](GUIDE_RU.md) |
| English | [GUIDE_EN.md](GUIDE_EN.md) |
| Chinese | [GUIDE_ZH.md](GUIDE_ZH.md) |
| Spanish | [GUIDE_ES.md](GUIDE_ES.md) |
| French | [GUIDE_FR.md](GUIDE_FR.md) |
| German | [GUIDE_DE.md](GUIDE_DE.md) |
| Japanese | [GUIDE_JA.md](GUIDE_JA.md) |
| Korean | [GUIDE_KO.md](GUIDE_KO.md) |
| Portuguese | [GUIDE_PT.md](GUIDE_PT.md) |

## License

[MIT](LICENSE) · Ed Cherednik
