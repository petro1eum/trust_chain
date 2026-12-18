"""Host policy tests. No credentials, Docker daemon or GitHub needed."""

import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

import poll
import sandbox

HEAD = "a" * 40
TIP = "b" * 40
PR = {"number": 12, "head": {"sha": HEAD}, "base": {"ref": "main"}, "state": "open"}
TEST = "TrustChain CI / Python 3.11"


class Gate(unittest.TestCase):
    def test_only_ahead_of_protected_tip_is_eligible(self):
        for state in ("behind", "identical", "diverged", "ahead"):
            api = Mock(return_value={"status": state})
            self.assertEqual(poll.eligible(api, PR, "main", TIP), state == "ahead")
        self.assertFalse(poll.eligible(api, PR, "other", TIP))
        self.assertFalse(poll.eligible(api, dict(PR, state="closed"), "main", TIP))

    def test_rejects_non_sha_and_repo_arguments_before_git(self):
        for number, sha in [(12, HEAD + "!"), (-1, HEAD), ("12", HEAD)]:
            with self.assertRaises(ValueError):
                sandbox.snapshot(number, sha, Path("never-created"))

    def test_only_matching_publisher_head_policy_and_base_are_reused(self):
        runs = [
            {
                "app": {"id": 1},
                "head_sha": HEAD,
                "name": name,
                "id": n,
                "external_id": f"{poll.POLICY}:{TIP}:{HEAD}",
                "status": "completed",
                "conclusion": "success",
            }
            for n, name in enumerate(sandbox.JOBS)
        ]

        def request(path, method="GET", body=None):
            if method == "POST":
                return {"id": 22, "app": {"id": 1}, "head_sha": HEAD}
            return {"check_runs": runs}

        request.app_id = 1
        self.assertEqual(poll.pending(request, HEAD, TIP), {})
        for change in (
            {"app": {"id": 2}},
            {"head_sha": TIP},
            {"external_id": "other"},
            {"conclusion": "neutral"},
            {"conclusion": "skipped"},
        ):
            original = runs[0]
            runs[0] = {**original, **change}
            self.assertEqual(poll.pending(request, HEAD, TIP), {TEST: 22})
            runs[0] = original
        runs[0]["status"] = "in_progress"
        self.assertEqual(poll.pending(request, HEAD, TIP), {TEST: 0})

    def test_zero_exit_with_current_head_and_base_required(self):
        for code, head, base, expected in [
            (0, HEAD, TIP, "success"),
            (1, HEAD, TIP, "failure"),
            (0, TIP, TIP, "failure"),
            (0, HEAD, HEAD, "failure"),
            (TimeoutError(), HEAD, TIP, "failure"),
        ]:
            with ExitStack() as stack:
                logs = stack.enter_context(tempfile.TemporaryDirectory())
                stack.enter_context(patch.object(poll, "snapshot"))
                stack.enter_context(
                    patch.object(poll, "pending", return_value={TEST: 42})
                )
                stack.enter_context(patch.object(poll, "execute", side_effect=[code]))
                finish = stack.enter_context(patch.object(poll, "finish"))
                api = Mock(
                    side_effect=[
                        dict(PR, head={"sha": head}),
                        {"object": {"sha": base}},
                    ]
                )
                poll.run(api, PR, "main", TIP, {}, Path(logs))
                self.assertEqual(finish.call_args.args[1:4], (42, HEAD, expected))

    def test_jobs_do_not_mount_host_or_receive_credentials(self):
        images = {"3.11": "sha256:" + "c" * 64}
        for kind, net in [("test", "container:trial-pg"), ("security", "none")]:
            cmd = sandbox.command("trial", images, "3.11", kind)
            self.assertTrue(
                {
                    "--network=" + net,
                    "--pull=never",
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--user=65534:65534",
                }.issubset(cmd)
            )
            self.assertFalse(
                {
                    "--mount",
                    "--privileged",
                    "--volume",
                    "-v",
                    "--env-file",
                }.intersection(cmd)
            )
            self.assertEqual(
                [cmd[i + 1] for i, v in enumerate(cmd) if v == "-e"],
                ["TC_CI_PG17_SIDECAR=1"],
            )
        with self.assertRaises(ValueError):
            sandbox.image_id({"3.11": "ubuntu:latest"}, "3.11")


if __name__ == "__main__":
    unittest.main()
