# TrustChain CI

A private GitHub App publishes the four required checks for `petro1eum/trust_chain`.
The Mac service polls open pull requests every 45 seconds when idle. Update a
behind branch before expecting a run. The controller checks that the current
base is an ancestor of the proposed head, fetches the PR ref anonymously and
verifies the exact SHA before running anything. A moved head, stale base,
missing result, timeout or failed step cannot produce a new passing result.
A fresh commit triggers a new run. Commit-message skip markers have no effect.

| Required check | Work |
| --- | --- |
| TrustChain CI / Python 3.11 | Format, imports, lint, controller tests, offline editable install and full pytest with coverage |
| TrustChain CI / Python 3.12 | Same checks plus docs, version, site links, notebook hygiene and fresh kernels |
| TrustChain CI / Python 3.13 | Same core checks plus examples and the 15 ms benchmark |
| TrustChain CI / security | Gitleaks over the full candidate history, Bandit at medium and above, runtime install |

The same checks run on the merged default branch. The security job repeats
each ISO week. The GitHub Actions copies are manual, including the optional
Windows, macOS and Python 3.10 matrix. Package publishing and Pages have
separate triggers. Coverage XML stays in the disposable job.

## Isolation

The operator installs a reviewed copy of the controller outside any checkout.
Pull requests cannot redeploy it, change the historical Gitleaks fingerprints
used by the scanner or choose images. Job images are pinned by local content
ID. Builds use the reviewed `pyproject.toml` alone with the Dockerfile and
resolve dependencies online only during operator provisioning. A new dependency
can require a reviewed image rebuild before its PR passes.

The controller streams a source archive without Git metadata to each job.
The history scanner gets a separate public Git bundle without a checkout.
Jobs have read-only root filesystems, unprivileged users, bounded scratch
space, dropped capabilities, time limits, no host mounts, no Docker socket
and no external network. Each Python job shares only the isolated network
namespace of its own disposable PostgreSQL 17 instance. No provider keys
are supplied. Live LLM tests skip. Node.js runs the WebCrypto parity tests.

## Operator setup on Apple silicon

Use a dedicated private GitHub App installed only on this repository. Grant
read access to contents, metadata and pull requests and write access to checks.
Disable the webhook. Keep the key and installation metadata outside Git.
Use an owner-only directory `~/.config/trustchain/ci-trust-chain` with `app.pem`
(mode 0600) and `app.json` containing the numeric `id`. Never run these commands
from a contributor checkout. Use a reviewed copy, Python 3.11+, Docker Desktop,
Git and OpenSSL. Review dependency and image changes before installation.

```sh
ci_dir="$HOME/.config/trustchain/ci-trust-chain"
runner=scripts/ci/trustchain
bash "$runner/build_images.sh" > "$ci_dir/images.next"
mv "$ci_dir/images.next" "$ci_dir/images.json"
echo main > "$ci_dir/base"
touch "$ci_dir/check-main"
python3 -I "$runner/install_macos.py"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/ai.trust-chain.ci.trust-chain.plist"
```

For updates wait for an idle service and unload that job using `launchctl bootout`
before replacing the controller. Bump `POLICY` when changing the trusted harness.
During qualification use a protected `codex/ci-qualification-YYYYMMDD` base.
Require all four checks from the specific app ID with strict updates and
administrator enforcement. Verify rejection of pending and failed revisions,
then a successful revision before switching the required checks atomically.

## Operations

Check `launchctl print gui/$(id -u)/ai.trust-chain.ci.trust-chain`,
`worker.log` and `errors.log`. Local job logs in `logs/` are keyed by SHA, job
and interpreter and retained for seven days. Treat output as untrusted.
Only summaries go to GitHub. An unavailable worker, sleeping Mac, disabled
Docker or invalid key blocks new merges. Restore the worker and push a new
commit to repeat a completed failed run. An interrupted in-progress run
resumes on a later poll. Keep strict protection and the app binding in place.
