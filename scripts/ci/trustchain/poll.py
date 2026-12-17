"""Poll GitHub PRs using a trusted, operator-installed copy of the gate."""

from __future__ import annotations

import fcntl
import json
import os
import re
import resource
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))  # also works with python -I
from github_app import GitHub  # noqa: E402
from sandbox import JOBS, execute, snapshot  # noqa: E402

HOME = ROOT.parent
POLICY = "trustchain-ubuntu-v2"


def eligible(api, pr, base, tip):
    """Test the exact merge tree under strict protection, never a stale base."""
    if pr["state"] != "open" or pr["base"]["ref"] != base:
        return False
    sha = pr["head"]["sha"]
    if not re.fullmatch("[0-9a-f]{40}", sha):
        return False
    return api(f"compare/{tip}...{sha}?per_page=1")["status"] == "ahead"


def pending(api, sha, tip):
    """Recover interrupted jobs. Never accept names posted by other issuers."""
    checks = api(
        f"commits/{sha}/check-runs?app_id={api.app_id}&filter=latest&per_page=100"
    )
    previous = {
        c["name"]: c
        for c in checks["check_runs"]
        if c["app"]["id"] == api.app_id and c["head_sha"] == sha
    }
    jobs = {}
    for name in JOBS:
        key = f"{POLICY}:{tip}:{sha}"
        # Re-scan the default branch once per ISO week even without pushes.
        if sha == tip and JOBS[name][1] == "security":
            key += time.strftime(":%G-W%V", time.gmtime())
        old = previous.get(name)
        if old and old.get("external_id") == key:
            if old["status"] == "completed" and old["conclusion"] in (
                "success",
                "failure",
            ):
                continue
            if old["status"] == "in_progress":
                jobs[name] = old["id"]
                continue
        result = api(
            "check-runs",
            "POST",
            {
                "name": name,
                "head_sha": sha,
                "external_id": key,
                "status": "in_progress",
            },
        )
        if result["app"]["id"] != api.app_id or result["head_sha"] != sha:
            raise RuntimeError("unexpected issuer or head")
        jobs[name] = result["id"]
    return jobs


def finish(api, check, sha, conclusion, summary):
    if conclusion not in ("failure", "success"):
        raise ValueError("invalid result")
    api(
        f"check-runs/{check}",
        "PATCH",
        {
            "status": "completed",
            "conclusion": conclusion,
            "output": {
                "title": "TrustChain CI · " + conclusion,
                "summary": f"Commit `{sha}`\n\n{summary}",
            },
        },
    )


def tip_of(api, base):
    return api("git/ref/heads/" + quote(base, safe="/"))["object"]["sha"]


def run(api, pr, base, tip, images, logs):
    sha = pr["head"]["sha"] if pr else tip
    number = pr["number"] if pr else None
    jobs = pending(api, sha, tip)
    if not jobs:
        return
    print(f"#{number} {sha} starting {len(jobs)} job(s)", flush=True)
    with tempfile.TemporaryDirectory() as temp:
        archive = Path(temp, "src.tar")
        try:
            snapshot(number, sha, archive)
        except Exception as exc:
            for check in jobs.values():
                finish(
                    api,
                    check,
                    sha,
                    "failure",
                    "Source snapshot failed or head changed.",
                )
            print("Snapshot error:", type(exc).__name__, flush=True)
            return

        def task(name):
            version, kind = JOBS[name]
            path = logs / f"{sha}-{kind}-{version}.log"
            started = time.monotonic()
            try:
                rc = execute(name, images, archive, path)
                result = "success" if rc == 0 else "failure"
                detail = (
                    "Full-history Gitleaks and Bandit (medium and higher)"
                    if kind == "security"
                    else "Black, isort, Ruff, editable install, pytest with coverage, PostgreSQL 17 and Node.js"
                )
                if kind == "test" and version == "3.12":
                    detail += ", docs and notebooks"
                if kind == "test" and version == "3.13":
                    detail += ", examples and performance"
                summary = f"Ubuntu 24.04 · Python {version} · {detail} · exit {rc}."
                if result == "success":
                    latest = api(f"pulls/{number}") if pr else None
                    if tip_of(api, base) != tip or (
                        latest is not None
                        and (
                            latest["state"] != "open"
                            or latest["head"]["sha"] != sha
                            or latest["base"]["ref"] != base
                        )
                    ):
                        result, summary = (
                            "failure",
                            "Head, base or PR state changed during execution.",
                        )
            except Exception as exc:
                result, summary = (
                    "failure",
                    f"CI infrastructure failed ({type(exc).__name__}).",
                )
            duration = int(time.monotonic() - started)
            print(f"#{number} {sha} {name} {result} {duration}s {summary}", flush=True)
            finish(api, jobs[name], sha, result, summary + f" Duration {duration}s.")

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(task, jobs))


def sweep(home):
    started = time.monotonic()
    api = GitHub(home)
    images = json.loads((home / "images.json").read_text())
    base = (home / "base").read_text().strip()
    if not re.fullmatch(r"main|codex/ci-qualification-[0-9]+", base):
        raise ValueError("unexpected target")
    logs = home / "logs"
    logs.mkdir(exist_ok=True)
    for old in logs.glob("*.log"):
        if old.stat().st_mtime < time.time() - 7 * 86400:
            old.unlink()
    tip = tip_of(api, base)
    page = 1
    while True:
        pulls = api(
            f"pulls?state=open&base={quote(base,safe='')}&sort=updated&per_page=100&page={page}"
        )
        for pr in pulls:
            try:
                if eligible(api, pr, base, tip):
                    run(api, pr, base, tip, images, logs)
                    # Refresh credentials on the next poll if a run was slow.
                    if time.monotonic() - started > 1200:
                        return
            except Exception as exc:
                print(
                    f"#{pr['number']} poll error {type(exc).__name__} {getattr(exc, 'code', '')}",
                    flush=True,
                )
        if len(pulls) < 100:
            if (
                base == "main"
                and (home / "check-main").is_file()
                and tip_of(api, base) == tip
            ):
                run(api, None, base, tip, images, logs)
            return
        page += 1


if __name__ == "__main__":
    os.umask(0o077)
    # Bound single-file growth in git and docker client subprocesses.
    resource.setrlimit(resource.RLIMIT_FSIZE, (128 * 1024**2, 128 * 1024**2))
    with (HOME / "poll.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sweep(HOME)
