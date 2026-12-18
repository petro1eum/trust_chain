"""GitHub App authentication. Only the host controller uses this module."""

import base64
import json
import os
import subprocess
import time
import urllib.request
from pathlib import Path

from sandbox import REPO

SCOPE = {"checks": "write", "contents": "read", "pull_requests": "read"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(token, method, path, body=None):
    req = urllib.request.Request(
        "https://api.github.com" + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "User-Agent": "TrustChain-CI",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.build_opener(NoRedirect).open(req, timeout=30) as resp:
        return json.load(resp)


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def jwt(app_id, key):
    if (
        key.is_symlink()
        or key.stat().st_uid != os.getuid()
        or key.stat().st_mode & 0o077
    ):
        raise PermissionError("The signing key must be owner-only")
    now = int(time.time())
    payload = json.dumps({"iss": app_id, "iat": now - 60, "exp": now + 480}).encode()
    message = encode(b'{"alg":"RS256","typ":"JWT"}') + b"." + encode(payload)
    sig = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", str(key)], input=message, timeout=10
    )
    return (message + b"." + encode(sig)).decode("ascii")


class GitHub:
    def __init__(self, directory: Path):
        self.app_id = int(json.loads((directory / "app.json").read_text())["id"])
        bearer = jwt(self.app_id, directory / "app.pem")
        install = request(bearer, "GET", f"/repos/{REPO}/installation")
        if (
            install["app_id"] != self.app_id
            or install["account"]["login"] != REPO.split("/")[0]
            or install["repository_selection"] != "selected"
        ):
            raise PermissionError("Expected the private single-repository installation")
        self.token = request(
            bearer,
            "POST",
            f"/app/installations/{install['id']}/access_tokens",
            {"repositories": [REPO.split("/")[1]], "permissions": SCOPE},
        )["token"]

    def __call__(self, path, method="GET", body=None):
        return request(self.token, method, f"/repos/{REPO}/{path}", body)
