"""Install the operator-reviewed controller on the CI Mac. No PR-side invocation."""

import os
import plistlib
import shutil
import sys
from pathlib import Path

LABEL = "ai.trust-chain.ci.trust-chain"
HOME = Path.home() / ".config/trustchain/ci-trust-chain"


def install():
    os.umask(0o077)
    for name in ("app.json", "app.pem", "images.json", "base"):
        if not (HOME / name).is_file():
            raise SystemExit(f"Configure {name} first")
    if HOME.stat().st_mode & 0o077:
        raise SystemExit("Require owner-only CI directory")
    target = HOME / "controller"
    target.mkdir(mode=0o700, exist_ok=True)
    for name in ("poll.py", "github_app.py", "sandbox.py", "job.sh"):
        shutil.copyfile(Path(__file__).with_name(name), target / name)
    shutil.copyfile(
        Path(__file__).resolve().parents[3] / ".gitleaksignore",
        target / ".gitleaksignore",
    )
    plist = Path.home() / "Library/LaunchAgents" / f"{LABEL}.plist"
    config = {
        "Label": LABEL,
        "RunAtLoad": True,
        "StartInterval": 45,
        "ProgramArguments": [sys.executable, "-I", "-B", "-u", str(target / "poll.py")],
        "WorkingDirectory": str(HOME),
        "EnvironmentVariables": {
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
        },
        "StandardOutPath": str(HOME / "worker.log"),
        "StandardErrorPath": str(HOME / "errors.log"),
        "Umask": 0o077,
    }
    plist.write_bytes(plistlib.dumps(config))
    print(plist)


if __name__ == "__main__":
    install()
