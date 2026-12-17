# Getting started

Here one Python process issues a receipt. A second process checks it without the original signing key, database or agent. The example uses synthetic data in a new directory.

## 1. Install

Use Python 3.10+ on macOS or Linux.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "trustchain==3.3.0"
python -m pip check
```

## 2. Sign the result

Save this as `issue.py`. It writes one receipt and prints only the **public** key.

```python
from trustchain import TrustChain, TrustChainConfig, build_receipt

tc = TrustChain(TrustChainConfig(chain_storage="memory"))

@tc.tool("pack")
def pack(boxes: int, size: int) -> dict:
    return {"units": boxes * size}

answer = pack(3, 8)
key = tc.export_public_key()
build_receipt(answer, key).save("packing.tcreceipt")
print(key)
```

## 3. Verify in another process

Save this as `review.py`. Treat the expected key as a separate input. For this local exercise you control both files. Across a real trust boundary, the reviewer must obtain the pin through a trusted channel independent of the submitted receipt.

```python
from pathlib import Path
from trustchain import verify_receipt

pin = Path("producer.pub").read_text().strip()
if not pin:
    raise SystemExit("Missing trusted public key")

report = verify_receipt("packing.tcreceipt", expected_public_key_b64=pin)
if not report.valid:
    raise SystemExit(report.errors)
print(report.valid, report.signature_ok)
```

## 4. Run both programs

```bash
python issue.py > producer.pub
python review.py
pin="$(cat producer.pub)"
test -n "$pin" && tc receipt verify packing.tcreceipt --pin "$pin" --json
```

Expect `True True`. The CLI should report `"valid": true` and `"signature_ok": true`. The identity and witness fields are `null` because this receipt contains neither. Verify it again with `python review.py`. The check is repeatable.

Run `issue.py` again only if you intend to create a new key and replace the sample receipt. To keep historical receipts, retain the corresponding **public** keys separately.

## 5. Try a negative check

Run this in the same directory. It changes a copy in memory, leaving the saved receipt intact.

```python
import json
from pathlib import Path
from trustchain import verify_receipt

pin = Path("producer.pub").read_text().strip()
if not pin:
    raise SystemExit("Missing trusted public key")
copy = json.loads(Path("packing.tcreceipt").read_text())
copy["envelope"]["data"]["units"] = 25
result = verify_receipt(copy, expected_public_key_b64=pin)
print(result.valid, result.signature_ok)  # False False
```

For a live response, `tc.verify(answer)` also checks freshness and consumes the nonce by default. A second attempt can raise `NonceReplayError`. Use the receipt workflow above for repeatable review.

[Try a different signer](Examples.md) · [API reference](API-Reference.md) · [Storage and keys](Architecture.md) · [Troubleshooting](FAQ.md)
