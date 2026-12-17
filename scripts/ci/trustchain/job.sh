#!/bin/bash
# This program is supplied by the controller, never loaded from the candidate.
set -euo pipefail
export HOME=/tmp/home PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1
mkdir -p "$HOME" /tmp/src
cd /tmp/src
tar --no-same-owner --no-same-permissions -xf -
python -I -c 'import sys; assert ".".join(map(str,sys.version_info[:2])) == sys.argv[1]' "$1"
python -V
if [[ "$2" == security ]]; then
    bandit -r trustchain/ --severity-level medium
    python -I -m pip install --no-build-isolation --prefix /tmp/project -e .
    exit 0
fi
black --check trustchain/ tests/ examples/ scripts/ci/trustchain/
ruff check scripts/ci/trustchain/ --ignore I001
python -I -m unittest discover -s scripts/ci/trustchain -p 'test_*.py'
isort --check-only trustchain/ tests/ examples/ --skip trustchain/core/__init__.py
ruff check trustchain/ tests/ examples/ --ignore I001
python -I -m pip install --no-build-isolation --prefix /tmp/project -e '.[dev]'
python -I -m venv --without-pip /tmp/project
echo "/opt/venv/lib/python$1/site-packages" >"/tmp/project/lib/python$1/site-packages/ci.pth"
export PATH="/tmp/project/bin:$PATH"
echo "Checking $1"
if [[ "$1" == 3.12 ]]; then
    python scripts/check_doc_links.py
    python scripts/check_notebook_hygiene.py
    python scripts/check_site.py
    version=$(grep -oE '__version__ = "[^"]+"' trustchain/__init__.py | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
    if grep -R "TrustChain v2\.4" README.md GUIDE_*.md docs/wiki/*.md 2>/dev/null; then exit 1; fi
    grep -Fq "TrustChain v$version" README.md
    python scripts/check_notebooks.py examples/*.ipynb
elif [[ "$1" == 3.13 ]]; then
    python examples/basic_usage.py
    python examples/security_vulnerability_demo.py
    python examples/full_enforcement_demo.py
    python examples/llm_real_api_examples.py
    python - <<'PY'
import time
from trustchain.v2 import TrustChain, TrustChainConfig
tc = TrustChain(TrustChainConfig(enable_nonce=False, enable_cache=False))
@tc.tool("benchmark_tool")
def benchmark_tool(value):
    return {"processed": value}
start = time.perf_counter()
results = [benchmark_tool(f"data_{i}") for i in range(50)]
avg = (time.perf_counter() - start) * 1000 / len(results)
print(f"Average per operation {avg:.2f}ms")
assert all(r.is_verified for r in results)
assert avg < 15, f"Performance regression {avg:.2f}ms > 15ms"
PY
fi
python -m pytest tests/ --cov=trustchain --cov-report=xml -v
