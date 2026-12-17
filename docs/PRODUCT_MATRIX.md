# TrustChain product matrix — OSS, Pro, SaaS

## OSS — `trustchain` (PyPI, MIT)

- `@tc.tool` decorator, `TrustChain.sign` / `verify`, `TrustChainVerifier`  
- PostgreSQL operation log, temporary in-memory mode for tests and a legacy file-backed chain. [Storage settings](wiki/API-Reference.md#storage-and-replay).
- `.tcreceipt` portable proof: `tc receipt build/show/verify`, browser/offline verification  
- Standards export: `tc standards export --format scitt|w3c-vc|intoto`, plus `trustchain.standards.*` Python adapters  
- Chain anchoring: `tc anchor export` / `tc anchor verify` for external chain-head checkpoints  
- Tool PKI: `ToolCertificate`, `ToolRegistry`, source-code hash checks, local certificate store  
- Merkle proofs, signed chain verification and the `tc-verify` CLI for exported logs.
- Basic `ReasoningChain` (signed reasoning steps + `export_json`)  
- `policy_hooks` (lightweight validation callbacks); bare-key by default (no CA bootstrap)  
- Integrations: LangChain, MCP, FastAPI, Pydantic v2, OpenTelemetry  

## Working with APatch

[APatch Core](https://github.com/petro1eum/apatch-oss) uses TrustChain to sign evidence about software changes. [APatch Studio OSS](https://github.com/petro1eum/apatch-studio-oss) adds a local browser interface. Both can run locally without a hosted account. A connected CoWork project supplies its own membership, assignment and acceptance decisions.

## Pro — `trustchain-pro` (commercial)

Paid private distribution: authorized wheel or private repository access, not public PyPI. [License and access](https://petro1eum.github.io/trust_chain/pro.html).

- **License:** Ed25519 v2 token (`TRUSTCHAIN_PRO_LICENSE`); issue via `tc-license print-dev-token` (dev) or license server.  
- **Modules:** PolicyEngine (YAML governance), StreamingReasoningChain, Redis HA nonces, ExecutionGraph, TSA, FactSeal, FactCrypt (source encryption and owner-local formula calculation), KMS helpers, ComplianceReport, Analytics, Airgap, ChainExplorer HTML/PDF export + reasoning HTML audit reports (`export_reasoning_html`).
- **Note:** LangChain / MCP adapters, `.tcreceipt`, standards exports, Tool PKI, and basic anchoring ship in **OSS**; Pro adds governance, reporting, scheduled workflows, and enterprise hardening on top.

## SaaS — `TrustChain_Platform`

- Platform **Root / Intermediate CA**, CRL, public registry (`/api/pub/*`)  
- FactCrypt agent-to-source permissions, source authority and passport projection
- Agent certificate issuance and revocation  
- Tool/agent registry, CRL-backed revocation, and cross-company trust distribution  
- Transparency/custody path for anchors, witnesses, retention, and third-party evidence stores  
- Chrome extension (public verification UX)  
- License server (Postgres + `tc-license` CLI)  

## Agent product — `TrustChain_Agent`

- Chat BFF + SSE, tool execution with **real** `trustchain` signing  
- Panel UI, optional `trustchain-pro` routes under `/api/trustchain-pro/*`
