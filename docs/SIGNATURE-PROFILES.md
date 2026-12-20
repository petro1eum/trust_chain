# TrustChain signing profiles

The SDK defaults to Ed25519. Install the `pq` extra for ML-DSA-65 and hybrid keys. The underlying cryptography build must support ML-DSA-65. An unsupported profile stops signing. There is no automatic transition to a weaker key.

| Signed identifier | Public bytes | Signature bytes | Verification |
| --- | ---: | ---: | --- |
| `ed25519` | 32 | 64 | Ed25519, including older unmarked envelopes |
| `ml-dsa-65` | 1952 | 3309 | Pure ML-DSA-65, empty context |
| `ed25519+ml-dsa-65` | 1984 | 3373 | Both components must verify |

## Using the SDK

```python
from trustchain import TrustChain, TrustChainConfig, build_receipt
from trustchain import signatures

tc = TrustChain(TrustChainConfig(algorithm=signatures.ML, enable_chain=False))
public = tc.export_public_key()
signed = tc.sign("example", {"value": 2.0})
receipt = build_receipt(signed, public, key_id=tc.get_key_id())
assert receipt.verify(expected_public_key_b64=public).valid
```

For persistent software signing, supply a protected key file and call `tc.save_keys()` after initial provisioning. Export the previous public key and key ID before `tc.rotate_keys(algorithm=signatures.HYBRID)`. Reopen the key file with the updated algorithm. A key file, provider or environment value inconsistent with the configuration raises an error. Rotate provider keys at their provider. A Vault Transit Ed25519 adapter still needs an Ed25519 key.

To verify a mixed history, provide a trusted dictionary of key IDs and base64 public keys to `tc.chain.verify(public_key=history)`. Unknown key IDs fail verification. Check the count of unverifiable legacy records. A receipt's embedded key alone demonstrates internal consistency. Authenticate that key independently for identity.

## Encoding and verification

The canonical envelope signs `alg`, `signature_id`, and all supplied signed fields. Only historical unmarked Ed25519 permits verification without a signature ID. Binary keys and signatures use standard base64. New PQ receipts include `signed_payload_base64` to preserve Python numeric serialization. Verifiers must bind those bytes to the displayed envelope.

ML-DSA-65 uses the pure mode specified by [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The hybrid is a versioned TrustChain application profile. Concatenate the Ed25519 and ML-DSA-65 keys in that order. Each independent key signs the same message formed by concatenating ASCII `TrustChain-Hybrid-Ed25519-ML-DSA-65-v1`, one zero byte, both raw public keys and the exact envelope bytes. Concatenate the two signatures in key order. Checking one component is insufficient.

Hybrid agent certificates carry a native ML-DSA-65 SubjectPublicKeyInfo and the 32-byte Ed25519 key under the critical project extension `1.3.6.1.4.1.99999.7`. Use `certificate_public_key` to retrieve both components. Generic PKIX implementations may reject that extension. A new CA can use `pki_ca_algorithm="ml-dsa-65"` independently. Existing issuer signatures and historical records keep their original security properties.

The standalone JS verifier and offline pages require WebCrypto support for the selected algorithm. Use Python for declared canonicalization profiles such as JCS. The application-specific hybrid and certificate format need independent review before deployment.
