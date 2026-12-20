from __future__ import annotations

import base64
import email.message
import http.server
import io
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parents[1] / "skills" / "foureyes" / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))

import foureyes  # noqa: E402


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _generate_rsa_keypair(directory: Path) -> tuple[Path, Path]:
    priv = directory / "private-key.pem"
    pub = directory / "public-key.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    os.chmod(priv, 0o600)
    subprocess.run(
        ["openssl", "rsa", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )
    return priv, pub


def _can_connect_loopback() -> bool:
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        cli = socket.create_connection(("127.0.0.1", port), timeout=1.0)
        cli.close()
        srv.close()
        return True
    except OSError:
        return False


LOOPBACK_AVAILABLE = _can_connect_loopback()


class FakeHTTPResponse:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self._body = body
        msg = email.message.Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> FakeHTTPResponse:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


class FoureyesCryptoAndConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.priv_key, self.pub_key = _generate_rsa_keypair(self.tmp_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_make_jwt_produces_valid_rs256_signature(self) -> None:
        token = foureyes.make_jwt("Iv23liTestClientId", self.priv_key)
        parts = token.split(".")
        self.assertEqual(len(parts), 3)

        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        self.assertEqual(header, {"alg": "RS256", "typ": "JWT"})
        self.assertEqual(payload["iss"], "Iv23liTestClientId")
        self.assertEqual(payload["exp"] - payload["iat"], 600)

        sig_path = self.tmp_path / "jwt.sig"
        sig_path.write_bytes(_b64url_decode(parts[2]))
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        verify = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(self.pub_key), "-signature", str(sig_path)],
            input=signing_input,
            capture_output=True,
            check=False,
        )
        self.assertEqual(verify.returncode, 0, verify.stderr.decode("utf-8"))

    @unittest.skipUnless(os.name == "posix", "POSIX file mode checks only")
    def test_write_secret_file_enforces_0600_and_0700(self) -> None:
        cfg_dir = self.tmp_path / "nested" / "foureyes"
        secret_file = cfg_dir / "private-key.pem"
        foureyes.write_secret_file(secret_file, "SECRET_DATA")

        self.assertEqual(stat.S_IMODE(cfg_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(secret_file.stat().st_mode), 0o600)
        self.assertEqual(secret_file.read_text(encoding="utf-8"), "SECRET_DATA\n")

        with self.assertRaises(SystemExit):
            foureyes.write_secret_file(secret_file, "NEW_DATA", overwrite=False)

        foureyes.write_secret_file(secret_file, "NEW_DATA", overwrite=True)
        self.assertEqual(secret_file.read_text(encoding="utf-8"), "NEW_DATA\n")

    @unittest.skipUnless(os.name == "posix", "POSIX file mode checks only")
    def test_insecure_permissions_warn_and_strict_aborts(self) -> None:
        os.chmod(self.priv_key, 0o644)
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            foureyes.make_jwt("12345", self.priv_key, strict_perms=False)
        self.assertIn("Security warning", stderr_buf.getvalue())
        self.assertIn("chmod 600", stderr_buf.getvalue())

        with self.assertRaises(SystemExit) as ctx:
            foureyes.make_jwt("12345", self.priv_key, strict_perms=True)
        self.assertIn("--strict-perms", str(ctx.exception))

    @unittest.skipUnless(os.name == "posix", "POSIX executable mode check only")
    def test_script_is_directly_executable_for_harness_prefix_matching(self) -> None:
        script_path = SCRIPT_DIR / "foureyes.py"
        first_line = script_path.read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(first_line, "#!/usr/bin/env python3")
        self.assertTrue(
            os.access(script_path, os.X_OK),
            f"{script_path} must remain chmod +x (0755) so agent harnesses can invoke it directly",
        )
        proc = subprocess.run(
            [str(script_path), "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("usage: foureyes", proc.stdout)

    def test_parse_env_file_supports_quotes_comments_and_export(self) -> None:
        env_file = self.tmp_path / "config.env"
        env_file.write_text(
            "# comment\n"
            "GITHUB_APP_ID=123456\n"
            "export GITHUB_APP_CLIENT_ID='Iv23abc'\n"
            'GITHUB_APP_SLUG="foureyes"\n',
            encoding="utf-8",
        )
        os.chmod(env_file, 0o600)
        cfg = foureyes.parse_env_file(env_file)
        self.assertEqual(
            cfg,
            {
                "GITHUB_APP_ID": "123456",
                "GITHUB_APP_CLIENT_ID": "Iv23abc",
                "GITHUB_APP_SLUG": "foureyes",
            },
        )


class FoureyesLogicAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.priv_key, _ = _generate_rsa_keypair(self.tmp_path)
        self.config_path = self.tmp_path / "config.env"
        foureyes.write_secret_file(
            self.config_path,
            f"GITHUB_APP_CLIENT_ID=Iv23liUnit\nGITHUB_APP_PRIVATE_KEY_PATH={self.priv_key}\n",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_attribution_formatting_and_idempotency(self) -> None:
        body = foureyes.with_attribution("LGTM overall.", "Claude Opus 5.5", "high")
        expected = "LGTM overall.\n\n---\n_Reviewed by: Claude Opus 5.5 (effort: high)_"
        self.assertEqual(body, expected)
        # Idempotent on second pass
        self.assertEqual(foureyes.with_attribution(body, "Claude Opus 5.5", "high"), expected)

        # Empty body produces just the attribution line
        self.assertEqual(
            foureyes.with_attribution("   ", "Gemini 4 Neon", None),
            "_Reviewed by: Gemini 4 Neon_",
        )

    def test_validate_repo_rejects_malformed_inputs(self) -> None:
        self.assertEqual(foureyes.validate_repo("owner/my-repo.js"), "owner/my-repo.js")
        for bad in ("owner/repo#42", "just-owner", "../etc", "owner/..", "a/b/c"):
            with self.assertRaises(SystemExit):
                foureyes.validate_repo(bad)

    def test_group_threads_handles_replies_and_deleted_ghost_users(self) -> None:
        reviews = [
            {"id": 10, "user": None, "state": "CHANGES_REQUESTED", "commit_id": "a" * 40, "body": "Fix bug"}
        ]
        review_comments = [
            {
                "id": 101,
                "pull_request_review_id": 10,
                "user": {"login": "foureyes[bot]"},
                "path": "app.py",
                "line": 12,
                "side": "RIGHT",
                "body": "Root finding",
            },
            {
                "id": 102,
                "pull_request_review_id": 11,
                "in_reply_to_id": 101,
                "user": None,
                "path": "app.py",
                "line": 12,
                "side": "RIGHT",
                "body": "Fixed in latest commit",
            },
        ]
        issue_comments = [{"id": 500, "user": {"login": "alice"}, "body": "Ready for re-review"}]

        grouped = foureyes.group_threads(reviews, review_comments, issue_comments)
        self.assertEqual(grouped["reviews"][0]["user"], "ghost")
        self.assertEqual(len(grouped["inline_threads"]), 1)
        root = grouped["inline_threads"][0]
        self.assertEqual(root["id"], 101)
        self.assertEqual(len(root["replies"]), 1)
        self.assertEqual(root["replies"][0]["id"], 102)
        self.assertEqual(root["replies"][0]["user"], "ghost")
        self.assertEqual(grouped["conversation_comments"][0]["user"], "alice")

    def test_pagination_follows_next_link_and_blocks_off_origin(self) -> None:
        calls: list[str] = []

        def fake_urlopen(req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
            calls.append(req.full_url)
            if "page=2" not in req.full_url:
                return FakeHTTPResponse(
                    json.dumps([{"id": 1}]).encode("utf-8"),
                    headers={"Link": '<https://api.github.com/app/installations?per_page=100&page=2>; rel="next"'},
                )
            return FakeHTTPResponse(json.dumps([{"id": 2}]).encode("utf-8"))

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            items = foureyes.gh_paginate("/app/installations", "tok123")
        self.assertEqual(items, [{"id": 1}, {"id": 2}])
        self.assertEqual(len(calls), 2)

        # Off-origin pagination link must be rejected before leaking Bearer token
        def evil_urlopen(req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
            return FakeHTTPResponse(
                json.dumps([{"id": 1}]).encode("utf-8"),
                headers={"Link": '<https://evil.example.com/steal?page=2>; rel="next"'},
            )

        with mock.patch("urllib.request.urlopen", side_effect=evil_urlopen):
            with self.assertRaises(SystemExit) as ctx:
                foureyes.gh_paginate("/app/installations", "tok123")
        self.assertIn("off-origin", str(ctx.exception))

    def test_cli_review_submission_and_validation(self) -> None:
        head_sha = "1234567890abcdef1234567890abcdef12345678"
        payload_file = self.tmp_path / "review.json"
        payload_file.write_text(
            json.dumps(
                {
                    "commit_id": head_sha,
                    "event": "APPROVE",
                    "body": "Clean implementation.",
                    "comments": [],
                }
            ),
            encoding="utf-8",
        )

        captured_review_body: dict[str, Any] = {}

        def fake_urlopen(req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
            path = urllib.parse.urlparse(req.full_url).path
            if path == "/app":
                return FakeHTTPResponse(json.dumps({"id": 99, "slug": "foureyes", "name": "foureyes"}).encode())
            if path == "/repos/acme/widgets/installation":
                return FakeHTTPResponse(json.dumps({"id": 777, "account": {"login": "acme"}}).encode())
            if path == "/app/installations/777/access_tokens":
                return FakeHTTPResponse(
                    json.dumps({"token": "ghs_secret_inst_tok", "expires_at": "2026-12-18T03:00:00Z"}).encode()
                )
            if path == "/repos/acme/widgets/pulls/42/reviews" and req.method == "POST":
                assert req.data is not None
                captured_review_body.update(json.loads(req.data.decode("utf-8")))
                return FakeHTTPResponse(
                    json.dumps(
                        {
                            "id": 555,
                            "state": "APPROVED",
                            "user": {"login": "foureyes[bot]"},
                            "html_url": "https://github.com/acme/widgets/pull/42#pullrequestreview-555",
                        }
                    ).encode()
                )
            raise AssertionError(f"Unexpected request: {req.method} {path}")

        out = io.StringIO()
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen), redirect_stdout(out):
            foureyes.main(
                [
                    "--config",
                    str(self.config_path),
                    "review",
                    "acme/widgets",
                    "42",
                    str(payload_file),
                    "--model",
                    "Claude Opus 5.5",
                    "--effort",
                    "high",
                ]
            )

        self.assertIn("Posted review id=555 state=APPROVED by=foureyes[bot]", out.getvalue())
        self.assertNotIn("ghs_secret_inst_tok", out.getvalue())
        self.assertIn("_Reviewed by: Claude Opus 5.5 (effort: high)_", captured_review_body["body"])

    def test_cli_review_rejects_short_sha_and_diagnoses_http_422(self) -> None:
        bad_sha_file = self.tmp_path / "short.json"
        bad_sha_file.write_text(
            json.dumps({"commit_id": "abc1234", "event": "COMMENT", "body": "Hi"}),
            encoding="utf-8",
        )

        def base_handlers(req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
            path = urllib.parse.urlparse(req.full_url).path
            if path == "/app":
                return FakeHTTPResponse(json.dumps({"id": 99, "slug": "foureyes"}).encode())
            if path == "/repos/acme/widgets/installation":
                return FakeHTTPResponse(json.dumps({"id": 777}).encode())
            if path == "/app/installations/777/access_tokens":
                return FakeHTTPResponse(json.dumps({"token": "ghs_tok"}).encode())
            if path == "/repos/acme/widgets/pulls/42/reviews":
                err_fp = io.BytesIO(b'{"message":"Unprocessable Entity"}')
                raise urllib.error.HTTPError(req.full_url, 422, "Unprocessable Entity", {}, err_fp)  # type: ignore[arg-type]
            raise AssertionError(path)

        with mock.patch("urllib.request.urlopen", side_effect=base_handlers):
            with self.assertRaises(SystemExit) as short_ctx:
                foureyes.main(
                    [
                        "--config",
                        str(self.config_path),
                        "review",
                        "acme/widgets",
                        "42",
                        str(bad_sha_file),
                        "--model",
                        "Gemini 4 Neon",
                    ]
                )
            self.assertIn("40-character commit SHA", str(short_ctx.exception))

            full_sha_file = self.tmp_path / "full.json"
            full_sha_file.write_text(
                json.dumps({"commit_id": "f" * 40, "event": "REQUEST_CHANGES", "body": "Out of hunk"}),
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit) as err422_ctx:
                foureyes.main(
                    [
                        "--config",
                        str(self.config_path),
                        "review",
                        "acme/widgets",
                        "42",
                        str(full_sha_file),
                        "--model",
                        "Gemini 4 Neon",
                    ]
                )
            self.assertIn("diff hunk", str(err422_ctx.exception))

    def test_cli_dismiss_and_diff_and_uninstalled_404(self) -> None:
        def fake_urlopen(req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
            path = urllib.parse.urlparse(req.full_url).path
            if path == "/app":
                return FakeHTTPResponse(json.dumps({"id": 99, "slug": "foureyes"}).encode())
            if path == "/repos/acme/uninstalled/installation":
                err_fp = io.BytesIO(b'{"message":"Not Found"}')
                raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, err_fp)  # type: ignore[arg-type]
            if path == "/repos/acme/widgets/installation":
                return FakeHTTPResponse(json.dumps({"id": 777}).encode())
            if path == "/app/installations/777/access_tokens":
                return FakeHTTPResponse(json.dumps({"token": "ghs_tok"}).encode())
            if path == "/repos/acme/widgets/pulls/42":
                self.assertEqual(req.get_header("Accept"), "application/vnd.github.diff")
                return FakeHTTPResponse(b"diff --git a/x.py b/x.py\n+hello\n")
            if path == "/repos/acme/widgets/pulls/42/reviews/555/dismissals" and req.method == "PUT":
                return FakeHTTPResponse(
                    json.dumps(
                        {
                            "id": 555,
                            "state": "DISMISSED",
                            "html_url": "https://github.com/acme/widgets/pull/42#pullrequestreview-555",
                        }
                    ).encode()
                )
            raise AssertionError(f"{req.method} {path}")

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            # 1. 404 uninstalled repo gives actionable guidance
            with self.assertRaises(SystemExit) as ctx404:
                foureyes.main(["--config", str(self.config_path), "get", "acme/uninstalled", "1"])
            self.assertIn("GitHub App is not installed on acme/uninstalled", str(ctx404.exception))

            # 2. diff outputs raw unified diff
            diff_out = io.StringIO()
            with redirect_stdout(diff_out):
                foureyes.main(["--config", str(self.config_path), "diff", "acme/widgets", "42"])
            self.assertIn("diff --git a/x.py b/x.py", diff_out.getvalue())

            # 3. dismiss calls PUT .../dismissals
            dis_out = io.StringIO()
            with redirect_stdout(dis_out):
                foureyes.main(
                    [
                        "--config",
                        str(self.config_path),
                        "dismiss",
                        "acme/widgets",
                        "42",
                        "555",
                        "--message",
                        "Resolved offline",
                    ]
                )
            self.assertIn("Dismissed review id=555 state=DISMISSED", dis_out.getvalue())


class FoureyesManifestSetupTests(unittest.TestCase):
    def test_manifest_permissions_and_html_escaping(self) -> None:
        manifest = foureyes.build_manifest("foureyes", "http://127.0.0.1:9999/callback")
        self.assertFalse(manifest["public"])
        self.assertFalse(manifest["hook_attributes"]["active"])
        self.assertEqual(
            manifest["default_permissions"],
            {
                "pull_requests": "write",
                "contents": "read",
                "issues": "read",
                "metadata": "read",
            },
        )
        landing = foureyes._render_manifest_landing_html(
            'https://github.com/settings/apps/new?state=abc"def',
            json.dumps(manifest),
            '<script>alert(1)</script>',
        ).decode("utf-8")
        self.assertNotIn("<script>alert(1)</script>", landing)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", landing)

    @unittest.skipUnless(LOOPBACK_AVAILABLE, "Loopback TCP sockets restricted by sandbox")
    def test_end_to_end_manifest_setup_with_csrf_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            priv_key, _ = _generate_rsa_keypair(tmp_path)
            pem_text = priv_key.read_text(encoding="utf-8")
            new_cfg = tmp_path / "foureyes-cfg" / "config.env"

            # Mock GitHub's POST /app-manifests/{code}/conversions endpoint
            class FakeGitHubAPI(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt: str, *args: Any) -> None:
                    return

                def do_POST(self) -> None:
                    if self.path == "/app-manifests/temp_code_123/conversions":
                        # Must be unauthenticated per GitHub API spec
                        assert self.headers.get("Authorization") is None
                        body = json.dumps(
                            {
                                "id": 424242,
                                "client_id": "Iv23liManifest",
                                "slug": "foureyes",
                                "name": "foureyes",
                                "pem": pem_text,
                            }
                        ).encode("utf-8")
                        self.send_response(201)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_response(404)
                    self.end_headers()

            gh_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHubAPI)
            gh_port = gh_srv.server_address[1]
            gh_thread = threading.Thread(target=gh_srv.serve_forever, daemon=True)
            gh_thread.start()

            try:
                out_buf = io.StringIO()
                err_holder: list[BaseException] = []

                def simulate_browser() -> None:
                    try:
                        # Wait until run_setup prints the localhost URL
                        deadline = 5.0
                        waited = 0.0
                        local_url = ""
                        while waited < deadline:
                            text = out_buf.getvalue()
                            m = re.search(r"http://127\.0\.0\.1:\d+/", text)
                            if m:
                                local_url = m.group(0)
                                break
                            threading.Event().wait(0.02)
                            waited += 0.02
                        assert local_url, "Setup server did not print URL"

                        # 1. Fetch landing page & extract CSRF state
                        with urllib.request.urlopen(local_url, timeout=3) as resp:
                            html_text = resp.read().decode("utf-8")
                        state_match = re.search(r"state=([^\"&]+)", html_text)
                        assert state_match, "Missing state in form action"
                        csrf_state = urllib.parse.unquote(state_match.group(1))

                        # 2. Verify mismatched CSRF state is rejected with HTTP 400
                        bad_cb = f"{local_url}callback?code=temp_code_123&state=wrong_state"
                        try:
                            urllib.request.urlopen(bad_cb, timeout=3)
                            raise AssertionError("Expected HTTP 400 on bad CSRF state")
                        except urllib.error.HTTPError as exc:
                            assert exc.code == 400

                        # 3. Complete valid callback
                        good_cb = (
                            f"{local_url}callback?code=temp_code_123&state={urllib.parse.quote(csrf_state)}"
                        )
                        with urllib.request.urlopen(good_cb, timeout=3) as resp:
                            success_html = resp.read().decode("utf-8")
                        assert "foureyes[bot]" in success_html
                    except BaseException as exc:
                        err_holder.append(exc)

                browser_thread = threading.Thread(target=simulate_browser, daemon=True)
                browser_thread.start()

                with redirect_stdout(out_buf):
                    app = foureyes.run_setup(
                        config_path=new_cfg,
                        app_name="foureyes",
                        org=None,
                        homepage_url="https://github.com/utkarsh1097/foureyes",
                        port=0,
                        open_browser=False,
                        force=False,
                        timeout=5,
                        api_url=f"http://127.0.0.1:{gh_port}",
                        web_url="https://github.com",
                    )
                browser_thread.join(timeout=2)
                self.assertFalse(err_holder)
                self.assertEqual(app["slug"], "foureyes")
                self.assertTrue(new_cfg.exists())
                saved_key = new_cfg.parent / "private-key.pem"
                self.assertTrue(saved_key.exists())
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(new_cfg.stat().st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE(saved_key.stat().st_mode), 0o600)
                parsed_cfg = foureyes.parse_env_file(new_cfg)
                self.assertEqual(parsed_cfg["GITHUB_APP_ID"], "424242")
                self.assertEqual(parsed_cfg["GITHUB_APP_CLIENT_ID"], "Iv23liManifest")
            finally:
                gh_srv.shutdown()
                gh_srv.server_close()


if __name__ == "__main__":
    unittest.main()
