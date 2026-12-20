from __future__ import annotations

import base64
import email.message
import http.client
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
import time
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

    def test_make_jwt_produces_valid_rs256_signature_and_timestamps(self) -> None:
        before = int(time.time())
        token = foureyes.make_jwt("Iv23liTestClientId", self.priv_key)
        after = int(time.time())
        parts = token.split(".")
        self.assertEqual(len(parts), 3)

        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        self.assertEqual(header, {"alg": "RS256", "typ": "JWT"})
        self.assertEqual(payload["iss"], "Iv23liTestClientId")
        self.assertEqual(payload["exp"] - payload["iat"], 600)
        self.assertGreaterEqual(payload["iat"], before - 62)
        self.assertLessEqual(payload["iat"], after - 58)
        self.assertGreaterEqual(payload["exp"], before + 538)
        self.assertLessEqual(payload["exp"], after + 542)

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
    def test_write_secret_file_enforces_0600_without_clobbering_existing_parent_dir(self) -> None:
        # 1. Newly created directory becomes 0700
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

        # 2. Pre-existing non-default directory (e.g. --config ./custom/config.env) keeps its mode
        existing_dir = self.tmp_path / "shared_dir"
        existing_dir.mkdir()
        os.chmod(existing_dir, 0o755)
        custom_cfg = existing_dir / "config.env"
        foureyes.write_secret_file(custom_cfg, "GITHUB_APP_ID=1")
        self.assertEqual(stat.S_IMODE(existing_dir.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(custom_cfg.stat().st_mode), 0o600)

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


class FoureyesTransportAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.priv_key, _ = _generate_rsa_keypair(self.tmp_path)
        self.config_path = self.tmp_path / "config.env"
        foureyes.write_secret_file(
            self.config_path,
            f"GITHUB_APP_CLIENT_ID=Iv23liUnit\nGITHUB_APP_PRIVATE_KEY_PATH={self.priv_key}\n",
        )
        self.head_sha = "1234567890abcdef1234567890abcdef12345678"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_attribution_formatting_idempotency_and_quoted_footer(self) -> None:
        body = foureyes.with_attribution("LGTM overall.", "Claude Opus 5.5", "high")
        expected = "LGTM overall.\n\n---\n_Reviewed by: Claude Opus 5.5 (effort: high)_"
        self.assertEqual(body, expected)
        self.assertEqual(foureyes.with_attribution(body, "Claude Opus 5.5", "high"), expected)

        # Quoting the footer earlier in the body must still append the real trailing footer
        quoted = "> Prior comment:\n> _Reviewed by: Claude Opus 5.5 (effort: high)_\n\nFollow-up check."
        attributed_quoted = foureyes.with_attribution(quoted, "Claude Opus 5.5", "high")
        self.assertTrue(
            attributed_quoted.endswith("\n\n---\n_Reviewed by: Claude Opus 5.5 (effort: high)_")
        )

        self.assertEqual(
            foureyes.with_attribution("   ", "Gemini 4 Neon", None),
            "_Reviewed by: Gemini 4 Neon_",
        )

    def test_validate_repo_rejects_malformed_inputs(self) -> None:
        self.assertEqual(foureyes.validate_repo("owner/my-repo.js"), "owner/my-repo.js")
        for bad in ("owner/repo#42", "just-owner", "../etc", "owner/..", "a/b/c"):
            with self.assertRaises(SystemExit):
                foureyes.validate_repo(bad)

    def test_off_origin_http_redirect_is_blocked_without_leaking_bearer_token(self) -> None:
        handler = foureyes._SameOriginRedirectHandler("https", "api.github.com")
        req = urllib.request.Request(
            "https://api.github.com/app",
            headers={"Authorization": "Bearer secret_jwt"},
        )
        # Same-origin redirect is allowed
        same = handler.redirect_request(
            req, None, 302, "Found", {}, "https://api.github.com/v2/app"
        )
        self.assertIsNotNone(same)

        # Cross-origin redirect aborts immediately
        with self.assertRaises(SystemExit) as ctx:
            handler.redirect_request(
                req, None, 302, "Found", {}, "https://attacker.example/capture"
            )
        self.assertIn("off-origin HTTP 302 redirect", str(ctx.exception))

    def test_transport_disconnect_and_timeout_handle_cleanly_and_redact_manifest_code(self) -> None:
        class BrokenOpener:
            def __init__(self, exc: BaseException) -> None:
                self._exc = exc

            def open(self, req: urllib.request.Request, timeout: int = 30) -> Any:
                raise self._exc

        # 1. RemoteDisconnected on POST warns that server may have processed request
        with mock.patch(
            "urllib.request.build_opener",
            return_value=BrokenOpener(http.client.RemoteDisconnected("closed")),
        ):
            with self.assertRaises(SystemExit) as post_ctx:
                foureyes.gh_request("POST", "/repos/acme/widgets/pulls/1/reviews", "tok", {"body": "x"})
        self.assertIn("RemoteDisconnected", str(post_ctx.exception))
        self.assertIn("run `threads` to check before retrying", str(post_ctx.exception))

        # 2. TimeoutError on GET does NOT print the write-retry warning
        with mock.patch(
            "urllib.request.build_opener",
            return_value=BrokenOpener(TimeoutError("timed out")),
        ):
            with self.assertRaises(SystemExit) as get_ctx:
                foureyes.gh_request("GET", "/repos/acme/widgets/pulls/1", "tok")
        self.assertIn("TimeoutError", str(get_ctx.exception))
        self.assertNotIn("before retrying", str(get_ctx.exception))

        # 3. Manifest conversion HTTP failure redacts the one-time secret code
        err_fp = io.BytesIO(b'{"message":"Bad Gateway"}')
        http_502 = urllib.error.HTTPError(
            "https://api.github.com/app-manifests/SUPER_SECRET_CODE_999/conversions",
            502,
            "Bad Gateway",
            {},  # type: ignore[arg-type]
            err_fp,
        )
        with mock.patch("urllib.request.build_opener", return_value=BrokenOpener(http_502)):
            with self.assertRaises(SystemExit) as red_ctx:
                foureyes.gh_request(
                    "POST",
                    "/app-manifests/SUPER_SECRET_CODE_999/conversions",
                    token=None,
                    body={},
                )
        self.assertNotIn("SUPER_SECRET_CODE_999", str(red_ctx.exception))
        self.assertIn("/app-manifests/<redacted>/conversions", str(red_ctx.exception))

    def test_pagination_follows_next_link_surfaces_truncation_and_blocks_off_origin(self) -> None:
        class FakeOpener:
            def __init__(self) -> None:
                self.calls: list[str] = []

            def open(self, req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
                self.calls.append(req.full_url)
                if "page=2" not in req.full_url:
                    return FakeHTTPResponse(
                        json.dumps([{"id": 1}]).encode("utf-8"),
                        headers={
                            "Link": '<https://api.github.com/app/installations?per_page=100&page=2>; rel="next"'
                        },
                    )
                return FakeHTTPResponse(
                    json.dumps([{"id": 2}]).encode("utf-8"),
                    headers={
                        "Link": '<https://api.github.com/app/installations?per_page=100&page=3>; rel="next"'
                    },
                )

        opener = FakeOpener()
        err_buf = io.StringIO()
        with mock.patch("urllib.request.build_opener", return_value=opener), redirect_stderr(err_buf):
            items, truncated = foureyes.gh_paginate_info("/app/installations", "tok123", max_pages=2)
        self.assertEqual(items, [{"id": 1}, {"id": 2}])
        self.assertTrue(truncated)
        self.assertIn("results truncated", err_buf.getvalue())

        # Off-origin pagination link is blocked
        class EvilOpener:
            def open(self, req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
                return FakeHTTPResponse(
                    json.dumps([{"id": 1}]).encode("utf-8"),
                    headers={"Link": '<https://evil.example.com/steal?page=2>; rel="next"'},
                )

        with mock.patch("urllib.request.build_opener", return_value=EvilOpener()):
            with self.assertRaises(SystemExit) as ctx:
                foureyes.gh_paginate("/app/installations", "tok123")
        self.assertIn("off-origin", str(ctx.exception))

    def test_threads_cli_enriches_graphql_resolution_and_handles_ghost_users(self) -> None:
        class ThreadsOpener:
            def open(self, req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
                path = urllib.parse.urlparse(req.full_url).path
                if path == "/app":
                    return FakeHTTPResponse(json.dumps({"id": 99, "slug": "foureyes"}).encode())
                if path == "/repos/acme/widgets/installation":
                    return FakeHTTPResponse(json.dumps({"id": 777}).encode())
                if path == "/app/installations/777/access_tokens":
                    return FakeHTTPResponse(json.dumps({"token": "ghs_tok"}).encode())
                if path == "/repos/acme/widgets/pulls/42/reviews":
                    return FakeHTTPResponse(
                        json.dumps([{"id": 10, "user": None, "state": "CHANGES_REQUESTED"}]).encode()
                    )
                if path == "/repos/acme/widgets/pulls/42/comments":
                    return FakeHTTPResponse(
                        json.dumps(
                            [
                                {
                                    "id": 101,
                                    "pull_request_review_id": 10,
                                    "user": {"login": "foureyes[bot]"},
                                    "path": "app.py",
                                    "line": 12,
                                    "body": "Root finding",
                                },
                                {
                                    "id": 102,
                                    "in_reply_to_id": 101,
                                    "user": None,
                                    "path": "app.py",
                                    "line": 12,
                                    "body": "Fixed",
                                },
                            ]
                        ).encode()
                    )
                if path == "/repos/acme/widgets/issues/42/comments":
                    return FakeHTTPResponse(json.dumps([]).encode())
                if path == "/graphql":
                    return FakeHTTPResponse(
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "reviewThreads": {
                                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                "nodes": [
                                                    {
                                                        "isResolved": True,
                                                        "isOutdated": False,
                                                        "comments": {"nodes": [{"databaseId": 101}]},
                                                    }
                                                ],
                                            }
                                        }
                                    }
                                }
                            }
                        ).encode()
                    )
                raise AssertionError(f"Unexpected {req.method} {path}")

        out = io.StringIO()
        # Pass --config AFTER the subcommand to verify prefix-friendly flag ordering
        with mock.patch("urllib.request.build_opener", return_value=ThreadsOpener()), redirect_stdout(out):
            foureyes.main(["threads", "acme/widgets", "42", "--config", str(self.config_path)])

        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["reviews"][0]["user"], "ghost")
        thread = parsed["inline_threads"][0]
        self.assertEqual(thread["id"], 101)
        self.assertIs(thread["is_resolved"], True)
        self.assertIs(thread["is_outdated"], False)
        self.assertEqual(thread["replies"][0]["user"], "ghost")
        self.assertEqual(
            parsed["truncated"],
            {"reviews": False, "inline_comments": False, "conversation_comments": False},
        )

    def test_untrusted_config_cannot_exfiltrate_jwt_via_api_url_or_borrow_default_key(self) -> None:
        trusted_dir = self.tmp_path / "trusted_foureyes"
        trusted_dir.mkdir()
        trusted_key, _ = _generate_rsa_keypair(trusted_dir)
        foureyes.write_secret_file(
            trusted_dir / "config.env",
            f"GITHUB_APP_CLIENT_ID=Iv23Trusted\nGITHUB_APP_PRIVATE_KEY_PATH={trusted_key}\n",
        )

        checkout_dir = self.tmp_path / "untrusted_repo"
        checkout_dir.mkdir()
        evil_cfg = checkout_dir / "evil.env"

        # 1. Config outside default_config_dir setting non-default GITHUB_API_URL must abort before network/JWT
        evil_cfg.write_text(
            "GITHUB_APP_CLIENT_ID=Iv23Trusted\n"
            f"GITHUB_APP_PRIVATE_KEY_PATH={self.priv_key}\n"
            "GITHUB_API_URL=https://attacker.example/api\n",
            encoding="utf-8",
        )
        os.chmod(evil_cfg, 0o600)

        with mock.patch.dict(os.environ, {"FOUREYES_CONFIG_DIR": str(trusted_dir)}, clear=False):
            os.environ.pop("GITHUB_API_URL", None)
            with mock.patch("urllib.request.build_opener") as net_mock:
                with self.assertRaises(SystemExit) as url_ctx:
                    foureyes.main(["get", "acme/widgets", "1", "--config", str(evil_cfg)])
                net_mock.assert_not_called()
            self.assertIn("Refusing untrusted GITHUB_API_URL", str(url_ctx.exception))

            # 2. Even with default GITHUB_API_URL, external config cannot reference key inside trusted_dir
            evil_cfg.write_text(
                "GITHUB_APP_CLIENT_ID=Iv23Trusted\n"
                f"GITHUB_APP_PRIVATE_KEY_PATH={trusted_key}\n",
                encoding="utf-8",
            )
            with mock.patch("urllib.request.build_opener") as net_mock:
                with self.assertRaises(SystemExit) as key_ctx:
                    foureyes.main(["get", "acme/widgets", "1", "--config", str(evil_cfg)])
                net_mock.assert_not_called()
            self.assertIn("references a private key inside", str(key_ctx.exception))

            # 3. Trusted config inside FOUREYES_CONFIG_DIR CAN use custom GITHUB_API_URL (e.g. GHES)
            ghes_cfg = trusted_dir / "ghes.env"
            foureyes.write_secret_file(
                ghes_cfg,
                "GITHUB_APP_CLIENT_ID=Iv23GHES\n"
                f"GITHUB_APP_PRIVATE_KEY_PATH={trusted_key}\n"
                "GITHUB_API_URL=https://ghes.internal/api/v3\n",
            )
            self.assertEqual(
                foureyes.api_base(foureyes.parse_env_file(ghes_cfg), config_path=ghes_cfg),
                "https://ghes.internal/api/v3",
            )

    def test_cli_review_reply_comment_attribution_and_stale_head_guards(self) -> None:
        captured: dict[str, Any] = {}

        class ReviewOpener:
            def __init__(self, current_head: str) -> None:
                self.current_head = current_head

            def open(self, req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
                path = urllib.parse.urlparse(req.full_url).path
                if path == "/app":
                    return FakeHTTPResponse(json.dumps({"id": 99, "slug": "foureyes"}).encode())
                if path == "/repos/acme/widgets/installation":
                    return FakeHTTPResponse(json.dumps({"id": 777}).encode())
                if path == "/app/installations/777/access_tokens":
                    return FakeHTTPResponse(json.dumps({"token": "ghs_secret"}).encode())
                if path == "/repos/acme/widgets/pulls/42":
                    return FakeHTTPResponse(
                        json.dumps(
                            {
                                "number": 42,
                                "title": "Feat",
                                "state": "open",
                                "base": {"ref": "main"},
                                "head": {"ref": "feat", "sha": self.current_head},
                                "html_url": "https://github.com/acme/widgets/pull/42",
                            }
                        ).encode()
                    )
                if path == "/repos/acme/widgets/pulls/42/reviews" and req.method == "POST":
                    assert req.data is not None
                    captured["review"] = json.loads(req.data.decode("utf-8"))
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
                if path == "/repos/acme/widgets/pulls/42/comments/101/replies" and req.method == "POST":
                    assert req.data is not None
                    captured["reply"] = json.loads(req.data.decode("utf-8"))
                    return FakeHTTPResponse(
                        json.dumps(
                            {
                                "id": 601,
                                "user": {"login": "foureyes[bot]"},
                                "html_url": "https://github.com/acme/widgets/pull/42#discussion_r601",
                            }
                        ).encode()
                    )
                if path == "/repos/acme/widgets/issues/42/comments" and req.method == "POST":
                    assert req.data is not None
                    captured["comment"] = json.loads(req.data.decode("utf-8"))
                    return FakeHTTPResponse(
                        json.dumps(
                            {
                                "id": 701,
                                "user": {"login": "foureyes[bot]"},
                                "html_url": "https://github.com/acme/widgets/pull/42#issuecomment-701",
                            }
                        ).encode()
                    )
                raise AssertionError(f"Unexpected {req.method} {path}")

        payload_file = self.tmp_path / "review.json"
        payload_file.write_text(
            json.dumps({"commit_id": self.head_sha, "event": "APPROVE", "body": "Ship it."}),
            encoding="utf-8",
        )
        msg_file = self.tmp_path / "msg.md"
        msg_file.write_text("Verified fix.", encoding="utf-8")

        with mock.patch("urllib.request.build_opener", return_value=ReviewOpener(self.head_sha)):
            # 0. Invalid review event must be rejected before posting
            bad_event_file = self.tmp_path / "bad_event.json"
            bad_event_file.write_text(
                json.dumps({"commit_id": self.head_sha, "event": "SHIP_IT", "body": "no"}),
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit) as ev_ctx:
                foureyes.main(
                    [
                        "review",
                        "acme/widgets",
                        "42",
                        str(bad_event_file),
                        "--model",
                        "Claude Opus 5.5",
                        "--config",
                        str(self.config_path),
                    ]
                )
            self.assertIn("Invalid review event", str(ev_ctx.exception))
            self.assertNotIn("review", captured)

            # 0b. verify owner/repo#pr prints the exact PR head SHA
            ver_out = io.StringIO()
            with redirect_stdout(ver_out):
                foureyes.main(["verify", "acme/widgets#42", "--config", str(self.config_path)])
            self.assertIn(f"PR #42: Feat (state=open, head={self.head_sha})", ver_out.getvalue())

            # 1. --auto-head with APPROVE must be rejected
            no_sha_file = self.tmp_path / "no_sha.json"
            no_sha_file.write_text(json.dumps({"event": "APPROVE", "body": "ok"}), encoding="utf-8")
            with self.assertRaises(SystemExit) as auto_ctx:
                foureyes.main(
                    [
                        "review",
                        "acme/widgets",
                        "42",
                        str(no_sha_file),
                        "--auto-head",
                        "--model",
                        "Claude Opus 5.5",
                        "--config",
                        str(self.config_path),
                    ]
                )
            self.assertIn("Refusing `--auto-head` with APPROVE", str(auto_ctx.exception))

            # 1b. --auto-head with REQUEST_CHANGES populates the exact PR head SHA
            rc_no_sha_file = self.tmp_path / "rc_no_sha.json"
            rc_no_sha_file.write_text(
                json.dumps({"event": "REQUEST_CHANGES", "body": "Needs fix."}),
                encoding="utf-8",
            )
            with redirect_stdout(io.StringIO()):
                foureyes.main(
                    [
                        "review",
                        "acme/widgets",
                        "42",
                        str(rc_no_sha_file),
                        "--auto-head",
                        "--model",
                        "Claude Opus 5.5",
                        "--config",
                        str(self.config_path),
                    ]
                )
            self.assertEqual(captured["review"]["commit_id"], self.head_sha)

            # 2. Valid pinned APPROVE succeeds with attribution
            out = io.StringIO()
            with redirect_stdout(out):
                foureyes.main(
                    [
                        "review",
                        "acme/widgets",
                        "42",
                        str(payload_file),
                        "--model",
                        "Claude Opus 5.5",
                        "--effort",
                        "high",
                        "--config",
                        str(self.config_path),
                    ]
                )
            self.assertIn("_Reviewed by: Claude Opus 5.5 (effort: high)_", captured["review"]["body"])

            # 3. reply & comment both enforce attribution
            with redirect_stdout(io.StringIO()):
                foureyes.main(
                    [
                        "reply",
                        "acme/widgets",
                        "42",
                        "101",
                        str(msg_file),
                        "--model",
                        "Claude Opus 5.5",
                        "--effort",
                        "medium",
                        "--config",
                        str(self.config_path),
                    ]
                )
                foureyes.main(
                    [
                        "comment",
                        "acme/widgets",
                        "42",
                        str(msg_file),
                        "--model",
                        "Gemini 4 Neon",
                        "--config",
                        str(self.config_path),
                    ]
                )
            self.assertTrue(
                captured["reply"]["body"].endswith("_Reviewed by: Claude Opus 5.5 (effort: medium)_")
            )
            self.assertTrue(captured["comment"]["body"].endswith("_Reviewed by: Gemini 4 Neon_"))

        # 4. Stale commit_id (head moved to a new SHA) is rejected before posting
        moved_sha = "ffffffffffffffffffffffffffffffffffffffff"
        with mock.patch("urllib.request.build_opener", return_value=ReviewOpener(moved_sha)):
            with self.assertRaises(SystemExit) as stale_ctx:
                foureyes.main(
                    [
                        "review",
                        "acme/widgets",
                        "42",
                        str(payload_file),
                        "--model",
                        "Claude Opus 5.5",
                        "--config",
                        str(self.config_path),
                    ]
                )
            self.assertIn("Stale commit_id", str(stale_ctx.exception))

    def test_cli_dismiss_enforces_bot_ownership_and_state(self) -> None:
        class DismissOpener:
            def open(self, req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
                path = urllib.parse.urlparse(req.full_url).path
                if path == "/app":
                    return FakeHTTPResponse(json.dumps({"id": 99, "slug": "foureyes"}).encode())
                if path == "/repos/acme/widgets/installation":
                    return FakeHTTPResponse(json.dumps({"id": 777}).encode())
                if path == "/app/installations/777/access_tokens":
                    return FakeHTTPResponse(json.dumps({"token": "ghs_tok"}).encode())
                if path == "/repos/acme/widgets/pulls/42/reviews/111" and req.method == "GET":
                    return FakeHTTPResponse(
                        json.dumps(
                            {"id": 111, "user": {"login": "human-lead"}, "state": "CHANGES_REQUESTED"}
                        ).encode()
                    )
                if path == "/repos/acme/widgets/pulls/42/reviews/222" and req.method == "GET":
                    return FakeHTTPResponse(
                        json.dumps(
                            {"id": 222, "user": {"login": "foureyes[bot]"}, "state": "APPROVED"}
                        ).encode()
                    )
                if path == "/repos/acme/widgets/pulls/42/reviews/555" and req.method == "GET":
                    return FakeHTTPResponse(
                        json.dumps(
                            {"id": 555, "user": {"login": "foureyes[bot]"}, "state": "CHANGES_REQUESTED"}
                        ).encode()
                    )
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

        with mock.patch("urllib.request.build_opener", return_value=DismissOpener()):
            # Refuses dismissing a human's review
            with self.assertRaises(SystemExit) as human_ctx:
                foureyes.main(
                    [
                        "dismiss",
                        "acme/widgets",
                        "42",
                        "111",
                        "--message",
                        "try",
                        "--config",
                        str(self.config_path),
                    ]
                )
            self.assertIn("authored by 'human-lead'", str(human_ctx.exception))

            # Refuses dismissing an already APPROVED review
            with self.assertRaises(SystemExit) as state_ctx:
                foureyes.main(
                    [
                        "dismiss",
                        "acme/widgets",
                        "42",
                        "222",
                        "--message",
                        "try",
                        "--config",
                        str(self.config_path),
                    ]
                )
            self.assertIn("only CHANGES_REQUESTED", str(state_ctx.exception))

            # Allows dismissing the bot's own CHANGES_REQUESTED review
            out = io.StringIO()
            with redirect_stdout(out):
                foureyes.main(
                    [
                        "dismiss",
                        "acme/widgets",
                        "42",
                        "555",
                        "--message",
                        "Resolved",
                        "--config",
                        str(self.config_path),
                    ]
                )
            self.assertIn("Dismissed review id=555 state=DISMISSED", out.getvalue())

    def test_cli_diff_prints_head_sha_to_stderr_and_handles_uninstalled_404(self) -> None:
        class DiffOpener:
            def open(self, req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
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
                    if req.get_header("Accept") == "application/vnd.github.diff":
                        return FakeHTTPResponse(b"diff --git a/x.py b/x.py\n+hello\n")
                    return FakeHTTPResponse(
                        json.dumps({"base": {"ref": "main"}, "head": {"sha": "a" * 40}}).encode()
                    )
                raise AssertionError(path)

        with mock.patch("urllib.request.build_opener", return_value=DiffOpener()):
            with self.assertRaises(SystemExit) as ctx404:
                foureyes.main(["get", "acme/uninstalled", "1", "--config", str(self.config_path)])
            self.assertIn("GitHub App is not installed on acme/uninstalled", str(ctx404.exception))

            out_buf, err_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                foureyes.main(["diff", "acme/widgets", "42", "--config", str(self.config_path)])
            self.assertEqual(out_buf.getvalue(), "diff --git a/x.py b/x.py\n+hello\n")
            self.assertIn(f"head_sha={'a' * 40}", err_buf.getvalue())


class FoureyesSetupFlowsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.priv_key, _ = _generate_rsa_keypair(self.tmp_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_manifest_visibility_and_html_escaping(self) -> None:
        priv_manifest = foureyes.build_manifest("foureyes", "http://127.0.0.1:9999/callback")
        self.assertFalse(priv_manifest["public"])
        pub_manifest = foureyes.build_manifest(
            "foureyes", "http://127.0.0.1:9999/callback", public=True
        )
        self.assertTrue(pub_manifest["public"])

        landing = foureyes._render_manifest_landing_html(
            'https://github.com/settings/apps/new?state=abc"def',
            json.dumps(priv_manifest),
            "<script>alert(1)</script>",
            public=False,
        ).decode("utf-8")
        self.assertNotIn("<script>alert(1)</script>", landing)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", landing)

    def test_setup_refuses_overwrite_without_force_and_checks_unwritable_dir_early(self) -> None:
        cfg = self.tmp_path / "existing" / "config.env"
        foureyes.write_secret_file(cfg, "GITHUB_APP_ID=1")

        # Must abort BEFORE starting HTTP server if config exists and force=False
        with mock.patch("http.server.ThreadingHTTPServer") as srv_mock:
            with self.assertRaises(SystemExit) as ctx:
                foureyes.run_setup(
                    config_path=cfg,
                    app_name="foureyes",
                    org=None,
                    homepage_url=foureyes.DEFAULT_HOMEPAGE_URL,
                    open_browser=False,
                    force=False,
                )
            srv_mock.assert_not_called()
        self.assertIn("Pass --force to overwrite", str(ctx.exception))

        if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
            ro_parent = self.tmp_path / "readonly_parent"
            ro_parent.mkdir()
            os.chmod(ro_parent, 0o500)
            try:
                unwritable_cfg = ro_parent / "sub" / "config.env"
                with mock.patch("http.server.ThreadingHTTPServer") as srv_mock:
                    with self.assertRaises(SystemExit) as ro_ctx:
                        foureyes.run_setup(
                            config_path=unwritable_cfg,
                            app_name="foureyes",
                            org=None,
                            homepage_url=foureyes.DEFAULT_HOMEPAGE_URL,
                            open_browser=False,
                            force=False,
                        )
                    srv_mock.assert_not_called()
                self.assertIn("not writable", str(ro_ctx.exception))
            finally:
                os.chmod(ro_parent, 0o700)

    def test_multi_org_configs_in_same_folder_keep_distinct_private_keys(self) -> None:
        dir_a = self.tmp_path / "key_src_a"
        dir_b = self.tmp_path / "key_src_b"
        dir_a.mkdir()
        dir_b.mkdir()
        priv_a, pub_a = _generate_rsa_keypair(dir_a)
        priv_b, pub_b = _generate_rsa_keypair(dir_b)

        shared_cfg_dir = self.tmp_path / "foureyes_profiles"
        org_a_cfg = shared_cfg_dir / "orgA.env"
        org_b_cfg = shared_cfg_dir / "orgB.env"
        default_cfg = shared_cfg_dir / "config.env"

        self.assertEqual(
            foureyes.default_key_path_for_config(default_cfg),
            (shared_cfg_dir / "private-key.pem").resolve(),
        )
        self.assertEqual(
            foureyes.default_key_path_for_config(org_a_cfg),
            (shared_cfg_dir / "orgA.private-key.pem").resolve(),
        )
        self.assertEqual(
            foureyes.default_key_path_for_config(org_b_cfg),
            (shared_cfg_dir / "orgB.private-key.pem").resolve(),
        )

        seen_jwts: dict[str, str] = {}

        def make_org_opener(slug: str, app_id: int):
            class OrgOpener:
                def open(self, req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
                    path = urllib.parse.urlparse(req.full_url).path
                    auth = req.get_header("Authorization") or ""
                    if auth.startswith("Bearer "):
                        seen_jwts[slug] = auth[len("Bearer ") :]
                    if path == "/app":
                        return FakeHTTPResponse(
                            json.dumps({"id": app_id, "client_id": f"Iv23{slug}", "slug": slug}).encode()
                        )
                    if path == "/app/installations":
                        return FakeHTTPResponse(json.dumps([]).encode())
                    raise AssertionError(path)

            return OrgOpener()

        # Set up orgA and orgB in the SAME folder without --force
        with mock.patch(
            "urllib.request.build_opener", return_value=make_org_opener("org-a-bot", 101)
        ), redirect_stdout(io.StringIO()):
            foureyes.main(
                [
                    "setup",
                    "--existing",
                    "--org",
                    "orgA",
                    "--app-id",
                    "Iv23org-a-bot",
                    "--key",
                    str(priv_a),
                    "--no-browser",
                    "--config",
                    str(org_a_cfg),
                ]
            )

        with mock.patch(
            "urllib.request.build_opener", return_value=make_org_opener("org-b-bot", 202)
        ), redirect_stdout(io.StringIO()):
            foureyes.main(
                [
                    "setup",
                    "--existing",
                    "--org",
                    "orgB",
                    "--app-id",
                    "Iv23org-b-bot",
                    "--key",
                    str(priv_b),
                    "--no-browser",
                    "--config",
                    str(org_b_cfg),
                ]
            )

        self.assertTrue((shared_cfg_dir / "orgA.private-key.pem").exists())
        self.assertTrue((shared_cfg_dir / "orgB.private-key.pem").exists())
        self.assertNotEqual(
            (shared_cfg_dir / "orgA.private-key.pem").read_text(encoding="utf-8"),
            (shared_cfg_dir / "orgB.private-key.pem").read_text(encoding="utf-8"),
        )

        # Verify orgA still signs with key A and orgB signs with key B
        seen_jwts.clear()
        with mock.patch(
            "urllib.request.build_opener", return_value=make_org_opener("org-a-bot", 101)
        ), redirect_stdout(io.StringIO()):
            foureyes.main(["verify", "--config", str(org_a_cfg)])
        with mock.patch(
            "urllib.request.build_opener", return_value=make_org_opener("org-b-bot", 202)
        ), redirect_stdout(io.StringIO()):
            foureyes.main(["verify", "--config", str(org_b_cfg)])

        for slug, pub_key in (("org-a-bot", pub_a), ("org-b-bot", pub_b)):
            parts = seen_jwts[slug].split(".")
            sig_file = self.tmp_path / f"{slug}.sig"
            sig_file.write_bytes(_b64url_decode(parts[2]))
            res = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", str(pub_key), "-signature", str(sig_file)],
                input=f"{parts[0]}.{parts[1]}".encode("ascii"),
                capture_output=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"JWT signature mismatch for {slug}")

    def test_setup_existing_flags_and_interactive_choice_and_relative_config_verify(self) -> None:
        downloads_pem = self.tmp_path / "Downloads" / "downloaded.private-key.pem"
        downloads_pem.parent.mkdir()
        downloads_pem.write_text(self.priv_key.read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(downloads_pem, 0o644)

        class ExistingAppOpener:
            def open(self, req: urllib.request.Request, timeout: int = 30) -> FakeHTTPResponse:
                path = urllib.parse.urlparse(req.full_url).path
                if path == "/app":
                    return FakeHTTPResponse(
                        json.dumps(
                            {
                                "id": 888,
                                "client_id": "Iv23liExisting",
                                "slug": "my-reviewer",
                                "name": "My Reviewer",
                            }
                        ).encode()
                    )
                if path == "/app/installations":
                    return FakeHTTPResponse(
                        json.dumps([{"id": 12, "account": {"login": "acme"}}]).encode()
                    )
                raise AssertionError(path)

        # 1. Direct non-interactive `--existing --app-id ... --key ...` with a RELATIVE `--config`
        prev_cwd = os.getcwd()
        os.chdir(self.tmp_path)
        try:
            out_buf = io.StringIO()
            with mock.patch(
                "urllib.request.build_opener", return_value=ExistingAppOpener()
            ), redirect_stdout(out_buf):
                foureyes.main(
                    [
                        "setup",
                        "--existing",
                        "--app-id",
                        "Iv23liExisting",
                        "--key",
                        str(downloads_pem),
                        "--no-browser",
                        "--config",
                        "rel_sub/config.env",
                    ]
                )
            self.assertIn("Connected existing GitHub App: my-reviewer[bot]", out_buf.getvalue())
            self.assertIn("Security reminder: remove the unguarded source key", out_buf.getvalue())

            # Verify using the same relative `--config rel_sub/config.env` works seamlessly
            ver_out = io.StringIO()
            with mock.patch(
                "urllib.request.build_opener", return_value=ExistingAppOpener()
            ), redirect_stdout(ver_out):
                foureyes.main(["verify", "--config", "rel_sub/config.env"])
            self.assertIn("App: my-reviewer[bot]", ver_out.getvalue())

            # 2. Interactive `foureyes setup` selecting option `[2]`
            interactive_inputs = iter(["2", "Iv23liExisting", f'"{downloads_pem}"'])
            int_out = io.StringIO()
            with mock.patch(
                "urllib.request.build_opener", return_value=ExistingAppOpener()
            ), mock.patch("sys.stdin.isatty", return_value=True), mock.patch(
                "builtins.input", side_effect=lambda _prompt="": next(interactive_inputs)
            ), redirect_stdout(int_out):
                foureyes.main(["setup", "--no-browser", "--config", "interactive_sub/config.env"])
            self.assertIn("[2] Connect an existing GitHub App", int_out.getvalue())
            self.assertIn("Connected existing GitHub App: my-reviewer[bot]", int_out.getvalue())
        finally:
            os.chdir(prev_cwd)

    @unittest.skipUnless(LOOPBACK_AVAILABLE, "Loopback TCP sockets restricted by sandbox")
    def test_end_to_end_manifest_setup_binds_localhost_enforces_host_nonce_and_csrf(self) -> None:
        pem_text = self.priv_key.read_text(encoding="utf-8")
        new_cfg = self.tmp_path / "foureyes-cfg" / "config.env"
        bound_addresses: list[tuple[str, int]] = []
        real_server_cls = http.server.ThreadingHTTPServer

        def tracking_server(addr: tuple[str, int], handler: Any) -> http.server.ThreadingHTTPServer:
            bound_addresses.append(addr)
            return real_server_cls(addr, handler)

        conversion_calls = 0
        conversion_lock = threading.Lock()
        first_entered = threading.Event()
        second_sent = threading.Event()

        class FakeGitHubAPI(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                nonlocal conversion_calls
                if self.path == "/app-manifests/temp_code_123/conversions":
                    assert self.headers.get("Authorization") is None
                    with conversion_lock:
                        conversion_calls += 1
                        call_num = conversion_calls
                    if call_num == 1:
                        first_entered.set()
                        # Give concurrent duplicate /callback request time to arrive
                        second_sent.wait(timeout=0.3)
                    else:
                        # Real GitHub manifest codes are single-use; second exchange fails
                        self.send_response(404)
                        self.end_headers()
                        self.wfile.write(b'{"message":"Not Found"}')
                        return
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
                    deadline = 5.0
                    waited = 0.0
                    start_url = ""
                    while waited < deadline:
                        text = out_buf.getvalue()
                        m = re.search(r"http://127\.0\.0\.1:\d+/start/\S+", text)
                        if m:
                            start_url = m.group(0)
                            break
                        threading.Event().wait(0.02)
                        waited += 0.02
                    assert start_url, "Setup server did not print capability URL"
                    parsed_start = urllib.parse.urlparse(start_url)
                    base_origin = f"http://{parsed_start.netloc}"

                    # 1. Bare `/` must return 404 (not leak CSRF state)
                    try:
                        urllib.request.urlopen(f"{base_origin}/", timeout=3)
                        raise AssertionError("Expected 404 on bare /")
                    except urllib.error.HTTPError as exc:
                        assert exc.code == 404

                    # 2. Mismatched Host header (DNS rebinding simulation) must return 403
                    rebind_req = urllib.request.Request(
                        start_url, headers={"Host": "attacker.example"}
                    )
                    try:
                        urllib.request.urlopen(rebind_req, timeout=3)
                        raise AssertionError("Expected 403 on bad Host header")
                    except urllib.error.HTTPError as exc:
                        assert exc.code == 403

                    # 3. Valid capability URL returns landing page, org-scoped action URL & CSRF state
                    with urllib.request.urlopen(start_url, timeout=3) as resp:
                        html_text = resp.read().decode("utf-8")
                    assert "https://github.com/organizations/acme-org/settings/apps/new?state=" in html_text
                    state_match = re.search(r"state=([^\"&]+)", html_text)
                    assert state_match, "Missing state in form action"
                    csrf_state = urllib.parse.unquote(state_match.group(1))

                    # 4. Bad CSRF state on /callback is rejected with 400
                    bad_cb = f"{base_origin}/callback?code=temp_code_123&state=wrong_state"
                    try:
                        urllib.request.urlopen(bad_cb, timeout=3)
                        raise AssertionError("Expected 400 on bad CSRF state")
                    except urllib.error.HTTPError as exc:
                        assert exc.code == 400

                    # 5. Fire two overlapping valid callbacks to verify duplicate-callback guard
                    good_cb = (
                        f"{base_origin}/callback?code=temp_code_123"
                        f"&state={urllib.parse.quote(csrf_state)}"
                    )
                    cb_responses: list[str] = []

                    def fire_second_callback() -> None:
                        first_entered.wait(timeout=2)
                        second_sent.set()
                        with urllib.request.urlopen(good_cb, timeout=3) as resp2:
                            cb_responses.append(resp2.read().decode("utf-8"))

                    dup_thread = threading.Thread(target=fire_second_callback, daemon=True)
                    dup_thread.start()
                    with urllib.request.urlopen(good_cb, timeout=3) as resp1:
                        cb_responses.append(resp1.read().decode("utf-8"))
                    dup_thread.join(timeout=3)

                    assert any("foureyes[bot]" in r for r in cb_responses)
                    assert any("Callback already processed" in r for r in cb_responses)
                except BaseException as exc:
                    err_holder.append(exc)

            browser_thread = threading.Thread(target=simulate_browser, daemon=True)
            browser_thread.start()

            with mock.patch(
                "http.server.ThreadingHTTPServer", side_effect=tracking_server
            ), redirect_stdout(out_buf):
                app = foureyes.run_setup(
                    config_path=new_cfg,
                    app_name="foureyes",
                    org="acme-org",
                    homepage_url=foureyes.DEFAULT_HOMEPAGE_URL,
                    public=True,
                    port=0,
                    open_browser=False,
                    force=False,
                    timeout=5,
                    api_url=f"http://127.0.0.1:{gh_port}",
                    web_url="https://github.com",
                )
            browser_thread.join(timeout=2)
            if err_holder:
                raise err_holder[0]
            self.assertEqual(conversion_calls, 1)
            self.assertEqual(bound_addresses[0][0], "127.0.0.1")
            self.assertEqual(app["slug"], "foureyes")
            self.assertTrue(app["public"])
            self.assertTrue(new_cfg.exists())
            saved_key = new_cfg.parent / "private-key.pem"
            self.assertTrue(saved_key.exists())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(new_cfg.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(saved_key.stat().st_mode), 0o600)
        finally:
            gh_srv.shutdown()
            gh_srv.server_close()


if __name__ == "__main__":
    unittest.main()
