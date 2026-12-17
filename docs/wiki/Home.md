# TrustChain

Use [TrustChain 3.3.0](https://pypi.org/project/trustchain/3.3.0/) to sign a tool response and give someone else a portable record to verify. Python 3.10+ and the open-source package are enough for the first example.

**[Make your first receipt →](Getting-Started.md)** · [Быстрый старт на русском](../../QUICK_START.md) · [Code and reference documents](../../docs/README.md)

## Choose a task

| What you want to do | Where to start |
| --- | --- |
| Sign a result and verify it in a second process | [Getting started](Getting-Started.md) |
| See what happens with an altered value or the wrong key | [Examples](Examples.md) |
| Check parameters, return fields or CLI behavior | [API reference](API-Reference.md) |
| Decide where to keep keys, responses and log records | [Architecture](Architecture.md) |
| Resolve a replay error, a storage warning or a failed verification | [FAQ](FAQ.md) |
| Run a notebook with synthetic data | [Five notebooks and their requirements](../../examples/README.md) |

## What a receipt tells you

Suppose an agent reports 24 units. The signed envelope lets a recipient detect a change from 24 to 25. An independently trusted public key lets the recipient check who controlled the signing key. To decide whether 24 is correct, the recipient still needs reliable inputs and a check of the calculation.

A receipt contains readable data. Review its contents before sharing. For higher assurance, examine the [attribution fields and key custody](../../docs/ATTRIBUTION_AND_VALIDITY.md), [tool certificates](../../docs/TOOL_PKI.md) and [receipt format](../../docs/RECEIPTS.md).

## Where APatch fits

[APatch Core](https://github.com/petro1eum/apatch-oss) associates coding work with requirements and verification. [APatch Studio](https://github.com/petro1eum/apatch-studio-oss) lets a person review a plan, run a local agent and deliver agreed files. A customer in CoWork reviews the actual submission and makes a separate acceptance decision.

[Open-source and commercial features](../../docs/PRODUCT_MATRIX.md) · [Interoperability](../../docs/STANDARDS.md) · [Compliance evidence](../../docs/COMPLIANCE.md) · [MIT license](../../LICENSE)
