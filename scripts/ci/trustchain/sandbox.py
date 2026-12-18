"""Run a pinned job against a GitHub PR snapshot. No host paths in the guest."""

from __future__ import annotations

import os
import re
import secrets
import subprocess as sp
import tempfile
import time
from pathlib import Path

REPO = "petro1eum/trust_chain"
JOBS = {f"TrustChain CI / Python {v}": (v, "test") for v in ("3.11", "3.12", "3.13")}
JOBS["TrustChain CI / security"] = ("3.13", "security")
FLAGS = [
    "--pull=never",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--log-driver=none",
    "--pids-limit=384",
    "--cpus=2",
]
RUN = Path(__file__).with_name("job.sh").read_text()


def snapshot(number: int | None, sha: str, dest: Path):
    """Fetch anonymously by PR number. Never check out a working tree on the host."""
    if (
        number is not None and (type(number) is not int or number < 1)
    ) or not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("invalid PR coordinates")
    with tempfile.TemporaryDirectory() as root:
        env = {
            "PATH": os.environ["PATH"],
            "HOME": root,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ATTR_NOSYSTEM": "1",
        }

        def git(*args):
            return sp.check_output(
                ["git", "-c", "core.hooksPath=/dev/null", *args],
                env=env,
                cwd=root,
                timeout=120,
            )

        git("init", "--bare", "-q")
        git(
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            f"https://github.com/{REPO}.git",
            f"refs/pull/{number}/head" if number is not None else "refs/heads/main",
        )
        if git("rev-parse", "FETCH_HEAD").decode().strip() != sha:
            raise RuntimeError("PR moved during fetch")
        # No symlinks, gitlinks, export exclusions or substitutions in test input.
        listing = git("ls-tree", "-rlz", sha).split(b"\0")
        size = 0
        for line in filter(None, listing):
            mode, kind, _, length = line.split(b"\t", 1)[0].split()
            if mode not in (b"100644", b"100755") or kind != b"blob":
                raise ValueError("unsupported Git entry")
            size += int(length)
        if size > 100 * 1024**2 or len(listing) > 20000:
            raise ValueError("snapshot over limit")
        Path(root, "info", "attributes").write_text("* -export-ignore -export-subst\n")
        git("archive", "--format=tar", "-o", str(dest.resolve()), sha)
        git("update-ref", "refs/heads/candidate", sha)
        git(
            "bundle",
            "create",
            str(dest.with_suffix(".bundle").resolve()),
            "refs/heads/candidate",
        )


def image_id(images, name):
    ref = images[name]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", ref):
        raise ValueError("expected local immutable Docker image ID")
    return ref


def postgres(name, images):
    sp.run(
        [
            "docker",
            "run",
            "--rm",
            "-d",
            "--name",
            name,
            *FLAGS,
            "--network=none",
            "--user=postgres",
            "--memory=1g",
            "--tmpfs=/tmp:rw,size=32m",
            "--tmpfs=/var/lib/postgresql/data:rw,uid=70,gid=70,size=512m",
            "--tmpfs=/var/run/postgresql:rw,uid=70,gid=70,size=8m",
            "-e",
            "PGDATA=/var/lib/postgresql/data/pg",
            "-e",
            "POSTGRES_DB=trustchain",
            "-e",
            "POSTGRES_USER=trustchain_admin",
            "-e",
            "POSTGRES_PASSWORD=admin_pw_test",
            image_id(images, "postgres"),
        ],
        stdout=sp.DEVNULL,
        check=True,
        timeout=60,
    )
    for _ in range(40):
        result = sp.run(
            [
                "docker",
                "exec",
                name,
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-U",
                "trustchain_admin",
                "-d",
                "trustchain",
            ],
            stdout=sp.DEVNULL,
            timeout=10,
        )
        if result.returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError("Postgres unavailable")


def command(name, images, version, kind):
    network = "none" if kind == "security" else f"container:{name}-pg"
    return [
        "docker",
        "run",
        "--rm",
        "-i",
        "--name",
        name,
        *FLAGS,
        f"--network={network}",
        "--user=65534:65534",
        "--memory=3g",
        "--tmpfs=/tmp:rw,nosuid,nodev,size=1g",
        "-e",
        "TC_CI_PG17_SIDECAR=1",
        image_id(images, version),
        "/bin/bash",
        "-ec",
        RUN,
        "--",
        version,
        kind,
    ]


def scan_history(name, images, archive, out):
    # A bare, public Git history with no candidate checkout or scanner configuration.
    # Only the operator's reviewed historical fingerprints may be ignored.
    script = """
set -euo pipefail
export HOME=/tmp
cat > /tmp/commits.bundle
git clone -q --no-checkout -b candidate /tmp/commits.bundle /tmp/history
cd /tmp/history
printf '%s' "$HISTORICAL_IDS" > .gitleaksignore
gitleaks git --redact --log-opts=HEAD .
"""
    with archive.with_suffix(".bundle").open("rb") as src:
        return sp.run(
            [
                "docker",
                "run",
                "--rm",
                "-i",
                "--name",
                name + "-history",
                *FLAGS,
                "--memory=1g",
                "--user=65534:65534",
                "--network=none",
                "--tmpfs=/tmp:rw,nosuid,nodev,size=512m",
                "-e",
                "HISTORICAL_IDS="
                + Path(__file__).with_name(".gitleaksignore").read_text(),
                image_id(images, "3.13"),
                "/bin/bash",
                "-ec",
                script,
            ],
            stdin=src,
            stdout=out,
            stderr=sp.STDOUT,
            timeout=240,
        ).returncode


def execute(job, images, archive, log):
    """Exit status alone controls the result. Untrusted log text stays local."""
    version, kind = JOBS[job]
    name = "trustchain-ci-" + secrets.token_hex(10)
    try:
        if kind == "test":
            postgres(name + "-pg", images)
        with archive.open("rb") as src, log.open("wb") as out:
            if kind == "security" and scan_history(name, images, archive, out) != 0:
                return 1
            result = sp.run(
                command(name, images, version, kind),
                stdin=src,
                stdout=out,
                stderr=sp.STDOUT,
                timeout=1200,
            )
        return result.returncode
    finally:
        sp.run(
            ["docker", "rm", "-f", "-v", name, name + "-pg", name + "-history"],
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
            timeout=45,
        )
