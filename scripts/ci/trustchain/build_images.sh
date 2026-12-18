#!/bin/bash
# Manual operator action in a reviewed checkout. No credentials in the build context.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
cp "$here/Dockerfile" "$here/../../../pyproject.toml" "$context/"
pg=postgres@sha256:c7526c0f6c3f30260a563d7bcf8ad778effac59a44f8ffa86678c35418338609
docker image inspect "$pg" >/dev/null 2>&1 || docker pull "$pg" >&2
for version in 3.11 3.12 3.13; do
    docker build --platform linux/arm64 --build-arg "PY=$version" \
        -t "trustchain-ci-live:$version" "$context" >&2
done
python3 -I - "$pg" <<'PY'
import json
import subprocess
import sys

def image(tag):
    return subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", tag],text=True).strip()

refs = {v: image("trustchain-ci-live:" + v) for v in ("3.11", "3.12", "3.13")}
print(json.dumps({**refs, "postgres": image(sys.argv[1])}, indent=2))
PY
