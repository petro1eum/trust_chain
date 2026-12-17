# Examples

Each Python block runs as a standalone script with [TrustChain 3.3.0](Getting-Started.md). These examples use synthetic data, temporary keys and an in-memory log. No external service is involved.

## 1. Check both the signature and the expected signer

An authentic signature can belong to a different producer. Compare the three cases below. A reviewer should check `valid` and enforce any additional application policy.

```python
from copy import deepcopy
from trustchain import TrustChain, TrustChainConfig, build_receipt, verify_receipt

producer = TrustChain(TrustChainConfig(chain_storage="memory"))
other = TrustChain(TrustChainConfig(chain_storage="memory"))
key = producer.export_public_key()
signed = producer.sign("pack", {"units": 24})
original = build_receipt(signed, key).to_dict()
changed = deepcopy(original)
changed["envelope"]["data"]["units"] = 25

for label, payload, expected in [
    ("original", original, key),
    ("changed", changed, key),
    ("wrong key", original, other.export_public_key()),
]:
    report = verify_receipt(payload, expected_public_key_b64=expected)
    print(label, report.signature_ok, report.valid)
```

| Case | `signature_ok` | `valid` | Explanation |
| --- | --- | --- | --- |
| original | True | True | Signature and expected key match. |
| changed | False | False | The signed quantity changed. |
| wrong key | True | False | The embedded key verifies the signature, but the reviewer expected a different key. |

## 2. Handle a replay

```python
from trustchain import NonceReplayError, TrustChain, TrustChainConfig

tc = TrustChain(TrustChainConfig(chain_storage="memory"))
response = tc.sign("pack", {"units": 24})
print(tc.verify(response))  # True
try:
    tc.verify(response)
except NonceReplayError:
    print("Duplicate response")
```

Keep the nonce check for live decisions. Use [the saved receipt workflow](Getting-Started.md) when reviewing the same evidence later.

## 3. Link two operations

```python
from trustchain import TrustChain, TrustChainConfig

tc = TrustChain(TrustChainConfig(chain_storage="memory"))
count = tc.sign("count", {"boxes": 3}, parent_signature=None)
pack = tc.sign("pack", {"units": 24}, parent_signature=count.signature)
print(tc.verify_chain([count, pack]))  # True

history = tc.chain.verify(public_key=tc.export_public_key())
print(history["signatures_checked"], history["signatures_verified"])  # True 2
```

The first call checks the supplied responses in order. The second inspects stored history with an explicit verification key. Calling `tc.verify` on each response beforehand would consume the same nonces.

## 4. Check a single document fragment

```python
from trustchain.v2.merkle import MerkleTree, verify_proof

tree = MerkleTree.from_chunks(["order", "24 units", "packed"])
proof = tree.get_proof(1)
root = tree.root
print(verify_proof("24 units", proof, root))  # True
print(verify_proof("25 units", proof, root))  # False
```

In a real exchange, verify the expected root through a trusted record first. The proof checks inclusion relative to that root.

## 5. Sign an asynchronous result

```python
import asyncio
from trustchain import AsyncTrustChain, TrustChainConfig

async def main():
    async with AsyncTrustChain(TrustChainConfig(chain_storage="memory")) as tc:
        signed = await tc.sign("pack", {"units": 24})
        print(await tc.verify(signed))  # True

asyncio.run(main())
```

In a notebook with an event loop, replace the last line with `await main()`.

## 6. Send a tool event

```python
from trustchain import TrustChain, TrustChainConfig
from trustchain.v2.events import TrustEvent

tc = TrustChain(TrustChainConfig(chain_storage="memory"))
response = tc.sign("pack", {"units": 24})
event = TrustEvent.from_signed_response(response, source="/warehouse/demo")
received = TrustEvent.from_json(event.to_json())
print(received.subject, received.data["result"]["units"])  # pack 24
```

Parsing a transport event only decodes its fields. Preserve the signed envelope or receipt when recipients need independent verification.

## 7. Export a tool schema for an agent

```python
from trustchain import TrustChain, TrustChainConfig

tc = TrustChain(TrustChainConfig(chain_storage="memory"))

@tc.tool("pack")
def pack(boxes: int, size: int) -> dict:
    """Count packed units."""
    return {"units": boxes * size}

openai = tc.get_tool_schema("pack", format="openai")
anthropic = tc.get_tool_schema("pack", format="anthropic")
print(openai["function"]["name"], anthropic["name"])  # pack pack
```

A schema describes the arguments an agent can propose. Apply application policy before running the tool.

## More workflows

| Task | Example |
| --- | --- |
| Validate a model's proposed tool call before executing it | [LLM tool boundary](../../examples/trustchain_llm.ipynb) |
| Explore keys, tenants and optional services | [Advanced notebook](../../examples/trustchain_advanced.ipynb) |
| Check a fragment of a larger source | [RAG and Merkle proofs](../../examples/secure_rag.py) |
| Connect an application | [Database agent](../../examples/database_agent.py) · [HTTP agent](../../examples/api_agent.py) |
| Connect a tool to a client | [MCP](../../examples/mcp_claude_desktop.py) · [LangChain](../../examples/langchain_agent.py) |
| Work through the entire process | [Full demo](../../examples/trustchain_full_demo.ipynb) · [Prerequisites](../../examples/README.md) |

[API reference](API-Reference.md) · [Architecture](Architecture.md) · [FAQ](FAQ.md) · [Home](Home.md)
