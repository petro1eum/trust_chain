"""Interoperability and persistence tests with real, ephemeral signing keys."""

import asyncio
import base64
import json
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from trustchain import (
    AsyncTrustChain,
    TrustChain,
    TrustChainConfig,
    TrustChainVerifier,
    build_receipt,
)
from trustchain import signatures as suites
from trustchain import (
    verify_receipt,
)
from trustchain.kms import EnvVarKeyProvider, LocalFileKeyProvider
from trustchain.v2.signer import Signer
from trustchain.v2.x509_pki import TrustChainCA, certificate_public_key

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
PROFILES = [suites.ED, suites.HYBRID, suites.ML]


@pytest.mark.parametrize("name", PROFILES)
def test_response_profile_binding_and_interoperability(name):
    signer = Signer(name)
    key = signer.get_public_key()
    response = signer.sign(
        "test",
        {"name": "Проверка 🧪"},
        nonce="fixed",
        signer_role="tool",
        bind_custody=True,
        input_hash="xyz",
    )
    assert response.alg == (None if name == suites.ED else name)
    assert len(base64.b64decode(response.signature)) == suites.SIGNATURE_BYTES[name]
    assert Signer.from_keys(signer.export_keys()).verify(response)
    assert TrustChainVerifier(key, algorithm=name).verify(response.to_dict()).valid
    with pytest.raises(ValueError):
        signer.sign("test", {}, alg="unknown")
    assert not signer.verify(replace(response, alg="unknown"))
    if name != suites.ED:
        assert not signer.verify(replace(response, alg=None))
        assert not signer.verify(replace(response, signature_id=""))
    receipt = build_receipt(response, key)
    assert receipt.verify(expected_public_key_b64=key).valid
    if name != suites.ED:
        bad_bytes = receipt.to_dict()
        bad_bytes["signed_payload_base64"] = "e30="
        assert not verify_receipt(bad_bytes).valid
    wrong = receipt.to_dict()
    wrong["key"]["algorithm"] = suites.ED if name != suites.ED else suites.ML
    assert not verify_receipt(wrong).valid
    raw = bytearray(base64.b64decode(response.signature))
    for offset in (0, len(raw) - 1):
        changed = raw.copy()
        changed[offset] ^= 1
        assert not signer.verify(
            replace(response, signature=base64.b64encode(changed).decode())
        )
    if name == suites.HYBRID:
        assert not signer.verify(
            replace(response, signature=base64.b64encode(raw[64:]).decode())
        )


@pytest.mark.parametrize("backend", ["file", "verifiable"])
def test_verify_mixed_history_after_reload(backend, tmp_path):
    path = str(tmp_path / "keys.json")
    config = TrustChainConfig(
        key_file=path, chain_dir=str(tmp_path), chain_storage=backend
    )
    tc = TrustChain(config)
    tc.save_keys()
    keys = {}
    for name in PROFILES:
        if name != suites.ED:
            tc.rotate_keys(algorithm=name)
        keys[tc.get_key_id()] = tc.export_public_key()
        tc.sign(
            "test",
            [1, "two"],
            signer_role="agent",
            bind_custody=True,
            metadata={},
            input_hash="test",
        )
    tc = TrustChain(config)
    checked = tc.chain.verify(public_key=keys)
    assert checked["valid"] and checked["signatures_verified"] == 3, checked
    keys.pop(tc.get_key_id())
    assert not tc.chain.verify(public_key=keys)["valid"]
    with pytest.raises(ValueError):
        TrustChain(replace(config, algorithm=suites.ED))
    tc.rotate_keys()
    assert tc.export_keys()["algorithm"] == suites.ML


@pytest.mark.parametrize("name", PROFILES)
def test_providers_and_async(name, tmp_path):
    local = LocalFileKeyProvider(tmp_path / "keys.json", algorithm=name)
    env = EnvVarKeyProvider(
        "TEST", value=base64.b64encode((tmp_path / "keys.json").read_bytes()).decode()
    )
    for provider in [local, env]:
        assert provider.verify(b"message", provider.sign(b"message"))
        config = TrustChainConfig(
            algorithm=name, key_provider=provider, enable_chain=False
        )
        tc = TrustChain(config)
        atc = AsyncTrustChain(config)
        assert tc.export_public_key() == atc.export_public_key()
        assert tc.verify(asyncio.run(atc.sign("test", {})))
        with pytest.raises(ValueError):
            tc.rotate_keys()
    if name != suites.ED:
        with pytest.raises(ValueError):
            TrustChain(replace(config, algorithm=suites.ED))


@pytest.mark.parametrize("name", PROFILES)
def test_pki_public_binding_and_reload(name, tmp_path):
    config = TrustChainConfig(
        algorithm=name,
        enable_pki=True,
        pki_ca_algorithm=suites.ML,
        enable_chain=False,
        chain_dir=str(tmp_path),
    )
    chain = TrustChain(config)
    root = TrustChainCA.load(str(tmp_path / "pki"), "TrustChain Root CA")
    assert root.verify_cert(chain.pki_intermediate_ca.certificate).valid
    leaf = chain.pki_intermediate_ca.issue_agent_cert("test", algorithm=name)
    assert leaf.verify_signature(b"message", leaf.sign_data(b"message"))
    chain.rotate_keys()
    cert = chain.agent_cert.certificate
    assert chain.pki_intermediate_ca.verify_cert(cert).valid
    assert certificate_public_key(cert).public_bytes_raw() == base64.b64decode(
        chain.export_public_key()
    )


@pytest.mark.parametrize("name", PROFILES)
def test_node_and_offline_pages(name, tmp_path):
    node = shutil.which("node")
    if (
        not node
        or int(
            subprocess.check_output([node, "-p", "process.versions.node.split('.')[0]"])
        )
        < 24
    ):
        pytest.skip("Node with ML-DSA WebCrypto required")
    root = Path(__file__).resolve().parents[1]
    signer = Signer(name)
    receipt = build_receipt(
        signer.sign("unicode", {"test": "чек 🧪"}, bind_custody=True),
        signer.get_public_key(),
    )
    path = tmp_path / "receipt.json"
    path.write_text(receipt.to_json())
    if name != suites.ED:
        decimal = build_receipt(
            signer.sign("decimal", {"value": 2.0}), signer.get_public_key()
        )
        (tmp_path / "decimal.json").write_text(decimal.to_json())
    subprocess.run(
        [
            node,
            "--input-type=module",
            "-e",
            r"""
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {verifyReceipt} from './trustchain/js_sdk/receipt.mjs';
import sdk from './trustchain/js_sdk/trustchain.js';
const r = JSON.parse(readFileSync(process.argv[1]));
const verifier = new sdk.TrustChainVerifier({publicKey:r.key.public_key_b64});
assert(await verifier.verify(new sdk.SignedResponse(r.envelope)));
const verifiers = [verifyReceipt];
for (const dir of ['docs','examples']) {
  const script = readFileSync(dir+'/verify.html','utf8').split('<script>')[1].split('// ------------------------------------------------------------------ UI')[0];
  verifiers.push(new Function('crypto', script + '\nreturn verifyReceipt;')(crypto));
}
for (const verify of verifiers) {
  assert((await verify(r)).valid);
  if (r.signed_payload_base64) {
    const decimal = JSON.parse(readFileSync(process.argv[1].replace(/receipt.json$/, 'decimal.json')));
    assert((await verify(decimal)).valid);
    decimal.envelope.data.value = 3;
    assert(!(await verify(decimal)).valid);
    assert(!(await verify({...r,signed_payload_base64:'e30='})).valid);
  }
  const bad = structuredClone(r);
  bad.envelope.alg = 'unknown';
  assert(!(await verify(bad)).valid);
  for (const pos of [0, -1]) {
    const changed = structuredClone(r);
    const bytes = Buffer.from(r.envelope.signature, 'base64');
    bytes[pos === 0 ? 0 : bytes.length - 1] ^= 1;
    changed.envelope.signature = bytes.toString('base64');
    assert(!(await verify(changed)).valid);
  }
}
""",
            str(path),
        ],
        cwd=root,
        check=True,
        timeout=30,
    )


@pytest.mark.integration
def test_postgres_mixed_signatures_and_recovery(postgres_chain_reset, tmp_path):
    cfg = TrustChainConfig(
        key_file=str(tmp_path / "test.json"),
        chain_dir=str(tmp_path),
        chain_storage="postgres",
        chain_dsn=postgres_chain_reset,
    )
    tc = TrustChain(cfg)
    history = {}
    for profile in PROFILES:
        tc.rotate_keys(algorithm=profile)
        history[tc.get_key_id()] = tc.export_public_key()
        tc.sign(
            "test", {"ok": True}, signer_role="tool", bind_custody=True, metadata={}
        )
    recovered = TrustChain(cfg)
    result = recovered.chain.verify(public_key=history)
    assert result["valid"] and result["signatures_verified"] == len(PROFILES)
    history.pop(tc.get_key_id())
    assert not recovered.chain.verify(public_key=history)["valid"]


@pytest.mark.parametrize("profile", [suites.ML, suites.HYBRID])
def test_delegated_signer_and_jcs(profile):
    from trustchain.kms import KeyProviderError

    pytest.importorskip("rfc8785")
    key = suites.generate(profile)

    class Delegated:
        def get_seed(self):
            raise KeyProviderError("non-exportable")

        def get_public_key(self):
            return key.public_key().public_bytes_raw()

        def get_key_id(self):
            return "external-key"

        def sign(self, data):
            return key.sign(data)

    config = TrustChainConfig(
        key_provider=Delegated(), algorithm=profile, enable_chain=False
    )
    tc = TrustChain(config)
    result = tc.sign("test", {"name": "слово"}, bind_custody=True, canon="jcs")
    assert result.custody["type"] == "hard_kms"
    assert tc.verify(result)
    assert build_receipt(result, tc.export_public_key()).verify().valid
    with pytest.raises((RuntimeError, ValueError)):
        tc.export_keys()
    with pytest.raises(ValueError):
        TrustChain(replace(config, algorithm=suites.ED))
