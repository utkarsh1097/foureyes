#!/usr/bin/env python3
"""foureyes: Independent GitHub App PR reviewer CLI for local coding agents.

Zero third-party Python dependencies (Python 3.9+ stdlib + openssl CLI).
"""

from __future__ import annotations

import argparse
import base64
import hmac
import html
import http.server
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

VERSION = "0.1.0"
USER_AGENT = f"foureyes/{VERSION}"
DEFAULT_API_URL = "https://api.github.com"
DEFAULT_WEB_URL = "https://github.com"
HTTP_TIMEOUT_SECONDS = 30

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def default_config_dir() -> Path:
    override = os.environ.get("FOUREYES_CONFIG_DIR")
    if override:
        return Path(os.path.expanduser(override))
    return Path.home() / ".config" / "foureyes"


def default_config_path() -> Path:
    return default_config_dir() / "config.env"


def parse_env_file(path: Path) -> dict[str, str]:
    if not path.exists():
        raise SystemExit(
            f"Config not found: {path}\n"
            f"Run `python3 {Path(__file__).name} setup` to create your personal GitHub App."
        )
    cfg: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if k.startswith("export "):
            k = k[len("export ") :].strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
            v = v[1:-1]
        cfg[k] = v
    return cfg


def check_secret_permissions(path: Path, *, strict: bool = False) -> None:
    if os.name != "posix" or not path.exists():
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        msg = (
            f"Security warning: {path} has permissions {oct(mode)} "
            f"(group/world accessible). Run: chmod 600 {path}"
        )
        if strict:
            raise SystemExit(f"{msg} (aborted due to --strict-perms)")
        print(msg, file=sys.stderr)


def write_secret_file(path: Path, content: str, *, overwrite: bool = False) -> None:
    if path.exists() and not overwrite:
        raise SystemExit(
            f"Refusing to overwrite existing file: {path} (pass --force to overwrite)"
        )
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(parent, 0o700)

    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            if not content.endswith("\n"):
                handle.write("\n")
        os.replace(str(tmp_path), str(path))
        if os.name == "posix":
            os.chmod(path, 0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def validate_repo(repo: str) -> str:
    repo = repo.strip()
    if "#" in repo:
        raise SystemExit(
            f"Invalid repository {repo!r}: pass owner/repo and PR number separately "
            f"(only `verify` accepts owner/repo#pr shorthand)."
        )
    if not REPO_RE.match(repo):
        raise SystemExit(f"Invalid repository {repo!r}: expected 'owner/repo' format.")
    owner, name = repo.split("/", 1)
    if name in (".", "..") or owner in (".", ".."):
        raise SystemExit(f"Invalid repository {repo!r}.")
    return repo


def api_base(cfg: dict[str, str] | None = None) -> str:
    raw = (cfg or {}).get("GITHUB_API_URL") or os.environ.get("GITHUB_API_URL") or DEFAULT_API_URL
    return raw.rstrip("/")


def web_base(cfg: dict[str, str] | None = None) -> str:
    raw = (cfg or {}).get("GITHUB_WEB_URL") or os.environ.get("GITHUB_WEB_URL") or DEFAULT_WEB_URL
    return raw.rstrip("/")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_jwt(issuer: str, key_path: Path, *, strict_perms: bool = False) -> str:
    if not key_path.exists():
        raise SystemExit(f"Private key not found: {key_path}")
    check_secret_permissions(key_path, strict=strict_perms)
    if not shutil.which("openssl"):
        raise SystemExit("Required binary `openssl` not found in PATH.")

    now = int(time.time())
    header = b64url(
        json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("ascii")
    )
    payload = b64url(
        json.dumps(
            {"iat": now - 60, "exp": now + 540, "iss": issuer},
            separators=(",", ":"),
        ).encode("ascii")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    try:
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
            input=signing_input,
            capture_output=True,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        err = exc.stderr.decode("utf-8", errors="replace").strip()
        raise SystemExit(f"Failed to sign JWT with openssl using {key_path}: {err}") from None
    return f"{header}.{payload}.{b64url(proc.stdout)}"


def _parse_next_link(link_header: str | None) -> str | None:
    if not link_header:
        return None
    for part in link_header.split(","):
        section = part.strip().split(";")
        if len(section) < 2:
            continue
        url_part = section[0].strip()
        rels = [s.strip() for s in section[1:]]
        if 'rel="next"' in rels and url_part.startswith("<") and url_part.endswith(">"):
            return url_part[1:-1]
    return None


def gh_request_raw(
    method: str,
    url_or_path: str,
    token: str | None = None,
    body: dict[str, Any] | None = None,
    *,
    accept: str = "application/vnd.github+json",
    base_url: str = DEFAULT_API_URL,
) -> tuple[bytes, dict[str, str]]:
    if url_or_path.startswith(("https://", "http://")):
        base_parsed = urllib.parse.urlparse(base_url)
        target_parsed = urllib.parse.urlparse(url_or_path)
        if (target_parsed.scheme, target_parsed.netloc) != (base_parsed.scheme, base_parsed.netloc):
            raise SystemExit(
                f"Refusing off-origin redirect/pagination URL: {target_parsed.netloc}"
            )
        url = url_or_path
    else:
        url = f"{base_url.rstrip('/')}{url_or_path}"

    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers: dict[str, str] = {
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return raw, resp_headers
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise GitHubAPIError(exc.code, method, url_or_path, detail) from None
    except urllib.error.URLError as exc:
        raise SystemExit(f"Network error on {method} {url_or_path}: {exc.reason}") from None


class GitHubAPIError(SystemExit):
    def __init__(self, status: int, method: str, path: str, detail: str) -> None:
        self.status = status
        self.method = method
        self.path = path
        self.detail = detail
        super().__init__(f"HTTP {status} on {method} {path}: {detail}")


def gh_request(
    method: str,
    path: str,
    token: str | None = None,
    body: dict[str, Any] | None = None,
    *,
    base_url: str = DEFAULT_API_URL,
) -> Any:
    raw, _ = gh_request_raw(method, path, token, body, base_url=base_url)
    if not raw:
        return {}
    return json.loads(raw.decode("utf-8"))


def gh_paginate(
    path: str,
    token: str,
    *,
    base_url: str = DEFAULT_API_URL,
    max_pages: int = 10,
) -> list[Any]:
    sep = "&" if "?" in path else "?"
    next_url: str | None = f"{path}{sep}per_page=100"
    results: list[Any] = []
    pages = 0
    while next_url and pages < max_pages:
        raw, headers = gh_request_raw("GET", next_url, token, base_url=base_url)
        page_data = json.loads(raw.decode("utf-8")) if raw else []
        if not isinstance(page_data, list):
            raise SystemExit(f"Expected paginated list from {path}, got {type(page_data).__name__}")
        results.extend(page_data)
        next_url = _parse_next_link(headers.get("link"))
        pages += 1
    return results


def get_app_jwt(
    cfg: dict[str, str],
    *,
    config_path: Path,
    strict_perms: bool = False,
) -> tuple[str, dict[str, Any]]:
    issuer = (
        cfg.get("GITHUB_APP_CLIENT_ID")
        or cfg.get("GITHUB_APP_ID")
        or cfg.get("GITHUB_REVIEWER_CLIENT_ID")
        or cfg.get("GITHUB_REVIEWER_APP_ID")
    )
    if not issuer:
        raise SystemExit(
            f"Missing GITHUB_APP_CLIENT_ID or GITHUB_APP_ID in {config_path}"
        )
    default_key = str(config_path.parent / "private-key.pem")
    raw_key_path = (
        cfg.get("GITHUB_APP_PRIVATE_KEY_PATH")
        or cfg.get("GITHUB_REVIEWER_PRIVATE_KEY_PATH")
        or default_key
    )
    key_path = Path(os.path.expanduser(raw_key_path))
    if not key_path.is_absolute():
        key_path = (config_path.parent / key_path).resolve()

    jwt_token = make_jwt(issuer, key_path, strict_perms=strict_perms)
    app_info = gh_request("GET", "/app", jwt_token, base_url=api_base(cfg))
    return jwt_token, app_info


def resolve_installation(
    jwt_token: str,
    repo: str | None,
    override_id: str | None,
    cfg: dict[str, str],
) -> tuple[str, str | None]:
    if override_id:
        return override_id, None
    base = api_base(cfg)
    if repo:
        validated = validate_repo(repo)
        owner, name = validated.split("/", 1)
        encoded = f"{urllib.parse.quote(owner)}/{urllib.parse.quote(name)}"
        try:
            inst = gh_request("GET", f"/repos/{encoded}/installation", jwt_token, base_url=base)
        except GitHubAPIError as exc:
            if exc.status == 404:
                raise SystemExit(
                    f"GitHub App is not installed on {validated} "
                    f"(GET /repos/{validated}/installation returned 404).\n"
                    f"Install your App on this repository or organization first."
                ) from None
            raise
        account = (inst.get("account") or {}).get("login")
        return str(inst["id"]), account

    inst_id = cfg.get("GITHUB_APP_INSTALLATION_ID") or cfg.get("GITHUB_REVIEWER_INSTALLATION_ID")
    if not inst_id:
        raise SystemExit(
            "No repository specified and GITHUB_APP_INSTALLATION_ID is not set."
        )
    return inst_id, None


def get_installation_token(
    jwt_token: str,
    inst_id: str,
    *,
    base_url: str = DEFAULT_API_URL,
) -> tuple[str, dict[str, Any]]:
    tok_info = gh_request(
        "POST",
        f"/app/installations/{urllib.parse.quote(str(inst_id))}/access_tokens",
        jwt_token,
        {},
        base_url=base_url,
    )
    return tok_info["token"], {k: v for k, v in tok_info.items() if k != "token"}


def attribution_line(model: str, effort: str | None) -> str:
    model = model.strip()
    if not model:
        raise SystemExit("--model must be a non-empty human-readable model name")
    if effort and effort.strip():
        return f"_Reviewed by: {model} (effort: {effort.strip()})_"
    return f"_Reviewed by: {model}_"


def with_attribution(body: str, model: str, effort: str | None) -> str:
    footer = attribution_line(model, effort)
    body = body.rstrip()
    if footer in body:
        return body
    if not body:
        return footer
    return f"{body}\n\n---\n{footer}"


def read_text_arg(path_str: str) -> str:
    if path_str == "-":
        return sys.stdin.read()
    return Path(path_str).read_text(encoding="utf-8")


def actor_login(obj: dict[str, Any] | None) -> str:
    user = (obj or {}).get("user") or {}
    return user.get("login") or "ghost"


def group_threads(
    reviews: list[dict[str, Any]],
    review_comments: list[dict[str, Any]],
    issue_comments: list[dict[str, Any]],
) -> dict[str, Any]:
    roots: dict[int, dict[str, Any]] = {}
    orphans: list[dict[str, Any]] = []

    sorted_rc = sorted(review_comments, key=lambda c: (c.get("id") or 0))
    for c in sorted_rc:
        entry = {
            "id": c.get("id"),
            "review_id": c.get("pull_request_review_id"),
            "user": actor_login(c),
            "path": c.get("path"),
            "line": c.get("line"),
            "original_line": c.get("original_line"),
            "side": c.get("side"),
            "start_line": c.get("start_line"),
            "created_at": c.get("created_at"),
            "body": c.get("body", ""),
            "html_url": c.get("html_url"),
        }
        parent_id = c.get("in_reply_to_id")
        if not parent_id:
            entry["replies"] = []
            if entry["id"] is not None:
                roots[int(entry["id"])] = entry
        elif int(parent_id) in roots:
            roots[int(parent_id)]["replies"].append(entry)
        else:
            entry["in_reply_to_id"] = parent_id
            orphans.append(entry)

    compact_reviews = [
        {
            "id": r.get("id"),
            "user": actor_login(r),
            "state": r.get("state"),
            "commit_id": r.get("commit_id"),
            "submitted_at": r.get("submitted_at"),
            "body": r.get("body") or "",
            "html_url": r.get("html_url"),
        }
        for r in reviews
    ]
    compact_issue_comments = [
        {
            "id": ic.get("id"),
            "user": actor_login(ic),
            "created_at": ic.get("created_at"),
            "body": ic.get("body") or "",
            "html_url": ic.get("html_url"),
        }
        for ic in issue_comments
    ]
    return {
        "reviews": compact_reviews,
        "inline_threads": list(roots.values()),
        **({"orphan_replies": orphans} if orphans else {}),
        "conversation_comments": compact_issue_comments,
    }


def build_manifest(
    app_name: str,
    redirect_url: str,
    homepage_url: str = "https://github.com/utkarsh1097/foureyes",
) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "url": homepage_url,
        "hook_attributes": {"url": "https://example.invalid/foureyes-no-webhook", "active": False},
        "redirect_url": redirect_url,
        "public": False,
        "default_permissions": {
            "pull_requests": "write",
            "contents": "read",
            "issues": "read",
            "metadata": "read",
        },
        "default_events": [],
        "description": "Independent PR reviewer identity for local coding agents (foureyes).",
    }
    if app_name.strip():
        manifest["name"] = app_name.strip()
    return manifest


def _render_manifest_landing_html(action_url: str, manifest_json: str, app_name: str) -> bytes:
    escaped_action = html.escape(action_url, quote=True)
    escaped_manifest = html.escape(manifest_json, quote=True)
    escaped_name = html.escape(app_name or "foureyes", quote=True)
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>foureyes — Register Personal GitHub App</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0d1117; color: #e6edf3;
      display: grid; place-items: center; min-height: 92vh; margin: 0;
    }}
    .box {{
      max-width: 480px; padding: 32px; border-radius: 12px;
      background: #161b22; border: 1px solid #30363d; text-align: center;
    }}
    h1 {{ font-size: 1.25rem; margin: 0 0 10px; }}
    p {{ color: #8b949e; font-size: 0.92rem; line-height: 1.5; margin-bottom: 20px; }}
    button {{
      background: #238636; color: #fff; border: none; border-radius: 8px;
      padding: 10px 20px; font-size: 0.95rem; font-weight: 600; cursor: pointer;
    }}
    button:hover {{ background: #2ea043; }}
    code {{ background: #0d1117; padding: 2px 6px; border-radius: 4px; }}
  </style>
</head>
<body>
  <div class="box">
    <h1>Register Your <code>foureyes</code> Reviewer App</h1>
    <p>
      Redirecting to GitHub with least-privilege permissions pre-filled
      (<code>pull_requests: write</code>, <code>contents: read</code>, <code>issues: read</code>).
      If <code>{escaped_name}</code> is already taken on GitHub, pick any unique name on the next screen.
    </p>
    <form id="mf" action="{escaped_action}" method="post">
      <input type="hidden" name="manifest" value="{escaped_manifest}" />
      <button type="submit">Continue to GitHub &rarr;</button>
    </form>
  </div>
  <script>document.getElementById('mf').submit();</script>
</body>
</html>"""
    return page.encode("utf-8")


def _render_setup_success_html(slug: str, install_url: str, config_path: Path) -> bytes:
    esc_slug = html.escape(f"{slug}[bot]", quote=True)
    esc_install = html.escape(install_url, quote=True)
    esc_cfg = html.escape(str(config_path), quote=True)
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>foureyes — App Created</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0d1117; color: #e6edf3;
      display: grid; place-items: center; min-height: 92vh; margin: 0;
    }}
    .box {{
      max-width: 520px; padding: 32px; border-radius: 12px;
      background: #161b22; border: 1px solid #30363d; text-align: center;
    }}
    h1 {{ font-size: 1.25rem; margin: 0 0 12px; color: #3fb950; }}
    p {{ color: #8b949e; font-size: 0.92rem; line-height: 1.55; margin-bottom: 22px; }}
    a.btn {{
      display: inline-block; text-decoration: none;
      background: #238636; color: #fff; border-radius: 8px;
      padding: 11px 22px; font-size: 0.95rem; font-weight: 600;
    }}
    a.btn:hover {{ background: #2ea043; }}
    code {{ background: #0d1117; padding: 2px 6px; border-radius: 4px; color: #e6edf3; }}
  </style>
</head>
<body>
  <div class="box">
    <h1>Created <code>{esc_slug}</code></h1>
    <p>
      Credentials saved with <code>0600</code> permissions to <code>{esc_cfg}</code>.<br />
      Final step: install the App onto the personal or organization repositories you want it to review.
    </p>
    <a class="btn" href="{esc_install}">Install App on Repositories &rarr;</a>
  </div>
</body>
</html>"""
    return page.encode("utf-8")


def run_setup(
    *,
    config_path: Path,
    app_name: str | None,
    org: str | None,
    homepage_url: str,
    port: int,
    open_browser: bool,
    force: bool,
    timeout: int,
    api_url: str = DEFAULT_API_URL,
    web_url: str = DEFAULT_WEB_URL,
) -> dict[str, Any]:
    key_path = config_path.parent / "private-key.pem"
    if not force:
        for existing in (config_path, key_path):
            if existing.exists():
                raise SystemExit(
                    f"Config/key already exists at {existing}. Pass --force to overwrite."
                )

    if org:
        org = org.strip()
        if not OWNER_RE.match(org):
            raise SystemExit(f"Invalid GitHub organization login: {org!r}")

    chosen_name = app_name
    if chosen_name is None:
        if sys.stdin.isatty() and open_browser:
            prompt = (
                "Choose a GitHub App name (must be globally unique on GitHub, "
                f"press Enter for 'foureyes-{secrets.token_hex(2)}'): "
            )
            entered = input(prompt).strip()
            chosen_name = entered or f"foureyes-{secrets.token_hex(2)}"
        else:
            chosen_name = f"foureyes-{secrets.token_hex(2)}"

    csrf_state = secrets.token_urlsafe(24)
    result_holder: dict[str, Any] = {}
    done_event = threading.Event()
    callback_lock = threading.Lock()

    if org:
        gh_new_app_base = f"{web_url.rstrip('/')}/organizations/{urllib.parse.quote(org)}/settings/apps/new"
    else:
        gh_new_app_base = f"{web_url.rstrip('/')}/settings/apps/new"
    action_url = f"{gh_new_app_base}?state={urllib.parse.quote(csrf_state)}"

    class ManifestHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return  # silence default stderr access logs (avoid logging ?code=...)

        def _send(self, status: int, content: bytes, content_type: str = "text/html; charset=utf-8") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                actual_port = self.server.server_address[1]
                redirect_url = f"http://127.0.0.1:{actual_port}/callback"
                manifest = build_manifest(chosen_name or "", redirect_url, homepage_url=homepage_url)
                body = _render_manifest_landing_html(
                    action_url, json.dumps(manifest), chosen_name or ""
                )
                self._send(200, body)
                return

            if parsed.path == "/callback":
                params = urllib.parse.parse_qs(parsed.query)
                got_state = (params.get("state") or [""])[0]
                code = (params.get("code") or [""])[0]
                if not got_state or not hmac.compare_digest(got_state, csrf_state):
                    self._send(
                        400,
                        b"Invalid or missing CSRF state parameter.",
                        "text/plain; charset=utf-8",
                    )
                    return
                if not code:
                    self._send(
                        400,
                        b"Missing manifest temporary code parameter.",
                        "text/plain; charset=utf-8",
                    )
                    return

                with callback_lock:
                    if done_event.is_set():
                        self._send(200, b"Callback already processed.", "text/plain; charset=utf-8")
                        return
                    try:
                        converted = gh_request(
                            "POST",
                            f"/app-manifests/{urllib.parse.quote(code)}/conversions",
                            token=None,
                            body={},
                            base_url=api_url,
                        )
                        pem = converted.get("pem")
                        app_id = converted.get("id")
                        client_id = converted.get("client_id")
                        slug = converted.get("slug") or converted.get("name") or "app"
                        if not pem or not app_id:
                            raise RuntimeError("Manifest conversion response missing 'pem' or 'id'.")

                        write_secret_file(key_path, pem, overwrite=force)
                        cfg_lines = [
                            "# Generated by foureyes setup",
                            f"GITHUB_APP_ID={app_id}",
                            *(
                                [f"GITHUB_APP_CLIENT_ID={client_id}"]
                                if client_id
                                else []
                            ),
                            f"GITHUB_APP_SLUG={slug}",
                            f"GITHUB_APP_PRIVATE_KEY_PATH={key_path}",
                        ]
                        if api_url.rstrip("/") != DEFAULT_API_URL:
                            cfg_lines.append(f"GITHUB_API_URL={api_url.rstrip('/')}")
                        if web_url.rstrip("/") != DEFAULT_WEB_URL:
                            cfg_lines.append(f"GITHUB_WEB_URL={web_url.rstrip('/')}")

                        write_secret_file(config_path, "\n".join(cfg_lines) + "\n", overwrite=force)
                        install_url = f"{web_url.rstrip('/')}/apps/{urllib.parse.quote(str(slug))}/installations/new"
                        result_holder["app"] = {
                            "id": app_id,
                            "client_id": client_id,
                            "slug": slug,
                            "name": converted.get("name"),
                            "config_path": str(config_path),
                            "key_path": str(key_path),
                            "install_url": install_url,
                        }
                        self._send(200, _render_setup_success_html(str(slug), install_url, config_path))
                    except BaseException as exc:
                        result_holder["error"] = exc
                        err_msg = html.escape(str(exc))
                        self._send(
                            500,
                            f"Setup failed: {err_msg}".encode("utf-8"),
                            "text/plain; charset=utf-8",
                        )
                    finally:
                        done_event.set()
                return

            self._send(404, b"Not found", "text/plain; charset=utf-8")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), ManifestHandler)
    actual_port = server.server_address[1]
    local_url = f"http://127.0.0.1:{actual_port}/"

    serve_thread = threading.Thread(target=server.serve_forever, daemon=True)
    serve_thread.start()
    try:
        print(f"Open this URL in your browser to create your GitHub App:\n  {local_url}")
        if open_browser:
            webbrowser.open(local_url)
        finished = done_event.wait(timeout=timeout)
        if not finished:
            raise SystemExit(f"Setup timed out after {timeout} seconds waiting for GitHub callback.")
    finally:
        server.shutdown()
        server.server_close()

    if "error" in result_holder:
        err = result_holder["error"]
        if isinstance(err, SystemExit):
            raise err
        raise SystemExit(f"Setup failed: {err}") from None

    app = result_holder["app"]
    print(f"\nCreated GitHub App: {app['slug']}[bot] (id={app['id']})")
    print(f"Saved config:       {app['config_path']} (0600)")
    print(f"Saved private key:  {app['key_path']} (0600)")
    print(f"\nNext step — install the App on your repositories:\n  {app['install_url']}")
    return app


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="foureyes",
        description="Post independent GitHub PR reviews as your own GitHub App (<app>[bot]).",
    )
    ap.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to config.env (default: ~/.config/foureyes/config.env)",
    )
    ap.add_argument(
        "--installation-id",
        default=None,
        help="Optional GitHub App installation ID override",
    )
    ap.add_argument(
        "--strict-perms",
        action="store_true",
        help="Abort if private key file permissions allow group/world access",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_setup = sub.add_parser(
        "setup",
        help="Create a personal GitHub App in 2 clicks via GitHub's App Manifest flow",
    )
    p_setup.add_argument(
        "--name",
        default=None,
        help="Suggested GitHub App name (must be globally unique on GitHub)",
    )
    p_setup.add_argument(
        "--org",
        default=None,
        help="Optional GitHub organization login to own the App instead of your personal account",
    )
    p_setup.add_argument(
        "--url",
        default="https://github.com/utkarsh1097/foureyes",
        help="Homepage URL recorded on the GitHub App metadata",
    )
    p_setup.add_argument(
        "--port",
        type=int,
        default=0,
        help="Localhost callback port (default: ephemeral free port)",
    )
    p_setup.add_argument(
        "--no-browser",
        action="store_true",
        help="Print the localhost setup URL without opening a browser automatically",
    )
    p_setup.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing config.env and private-key.pem",
    )
    p_setup.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="Seconds to wait for the browser callback (default: 300)",
    )

    p_ver = sub.add_parser(
        "verify",
        help="Verify GitHub App auth, installations, and optional owner/repo or owner/repo#pr",
    )
    p_ver.add_argument("target", nargs="?", help="Optional owner/repo or owner/repo#pr")

    p_get = sub.add_parser("get", help="Fetch PR metadata (title, state, author, head SHA, base)")
    p_get.add_argument("repo", help="owner/repo")
    p_get.add_argument("pr", type=int, help="Pull request number")

    p_diff = sub.add_parser("diff", help="Fetch unified PR diff using the App installation token")
    p_diff.add_argument("repo", help="owner/repo")
    p_diff.add_argument("pr", type=int, help="Pull request number")

    p_thr = sub.add_parser(
        "threads",
        help="Fetch existing PR reviews, grouped inline review threads, and timeline comments",
    )
    p_thr.add_argument("repo", help="owner/repo")
    p_thr.add_argument("pr", type=int, help="Pull request number")

    def add_model_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--model",
            required=True,
            help="Human-readable reviewer model name (e.g. 'Claude Opus 4.6', 'Gemini 4 Neon')",
        )
        p.add_argument(
            "--effort",
            default=None,
            help="Optional reasoning/effort level (e.g. high, medium, low)",
        )

    p_rev = sub.add_parser("review", help="Submit a PR review (APPROVE, REQUEST_CHANGES, COMMENT)")
    p_rev.add_argument("repo", help="owner/repo")
    p_rev.add_argument("pr", type=int, help="Pull request number")
    p_rev.add_argument("payload", help="Path to review JSON payload file (or '-' for stdin)")
    p_rev.add_argument(
        "--auto-head",
        action="store_true",
        help="Populate commit_id from current PR head SHA if omitted in payload",
    )
    add_model_flags(p_rev)

    p_rep = sub.add_parser("reply", help="Reply to an inline PR review comment thread")
    p_rep.add_argument("repo", help="owner/repo")
    p_rep.add_argument("pr", type=int, help="Pull request number")
    p_rep.add_argument("comment_id", type=int, help="Root review comment ID to reply to")
    p_rep.add_argument("body_file", help="Path to Markdown body file (or '-' for stdin)")
    add_model_flags(p_rep)

    p_cmt = sub.add_parser("comment", help="Post a general PR conversation comment")
    p_cmt.add_argument("repo", help="owner/repo")
    p_cmt.add_argument("pr", type=int, help="Pull request number")
    p_cmt.add_argument("body_file", help="Path to Markdown body file (or '-' for stdin)")
    add_model_flags(p_cmt)

    p_dis = sub.add_parser(
        "dismiss",
        help="Dismiss a prior REQUEST_CHANGES review submitted by this App",
    )
    p_dis.add_argument("repo", help="owner/repo")
    p_dis.add_argument("pr", type=int, help="Pull request number")
    p_dis.add_argument("review_id", type=int, help="Review ID to dismiss")
    p_dis.add_argument(
        "--message",
        required=True,
        help="Reason for dismissing the review",
    )

    return ap


def _encoded_repo(repo: str) -> str:
    validated = validate_repo(repo)
    owner, name = validated.split("/", 1)
    return f"{urllib.parse.quote(owner)}/{urllib.parse.quote(name)}"


def main(argv: list[str] | None = None) -> None:
    ap = build_parser()
    args = ap.parse_args(argv)
    config_path = Path(os.path.expanduser(str(args.config))) if args.config else default_config_path()

    if args.cmd == "setup":
        run_setup(
            config_path=config_path,
            app_name=args.name,
            org=args.org,
            homepage_url=args.url,
            port=args.port,
            open_browser=not args.no_browser,
            force=args.force,
            timeout=args.timeout,
            api_url=os.environ.get("GITHUB_API_URL", DEFAULT_API_URL),
            web_url=os.environ.get("GITHUB_WEB_URL", DEFAULT_WEB_URL),
        )
        return

    check_secret_permissions(config_path, strict=args.strict_perms)
    cfg = parse_env_file(config_path)
    base = api_base(cfg)
    jwt_token, app_info = get_app_jwt(cfg, config_path=config_path, strict_perms=args.strict_perms)

    if args.cmd == "verify":
        print(
            f"App: {app_info.get('slug')}[bot] "
            f"(id={app_info.get('id')}, name={app_info.get('name')})"
        )
        if not args.target and not args.installation_id:
            installations = gh_paginate("/app/installations", jwt_token, base_url=base)
            print(f"Installations ({len(installations)}):")
            for inst in installations:
                acct = (inst.get("account") or {}).get("login")
                print(
                    f"  - id={inst.get('id')} account={acct} "
                    f"repos={inst.get('repository_selection')} "
                    f"permissions={inst.get('permissions')}"
                )
            return

        if args.target and "#" in args.target:
            repo_part, pr_part = args.target.split("#", 1)
            if not pr_part.isdigit():
                raise SystemExit(f"Invalid PR number in {args.target!r}: expected owner/repo#123")
            pr_num: int | None = int(pr_part)
        else:
            repo_part, pr_num = args.target, None

        inst_id, account = resolve_installation(jwt_token, repo_part, args.installation_id, cfg)
        token, tok_meta = get_installation_token(jwt_token, inst_id, base_url=base)
        acct_str = f" (account={account})" if account else ""
        print(f"Installation: {inst_id}{acct_str}")
        print(f"Token expires: {tok_meta.get('expires_at')}")
        print(f"Repository selection: {tok_meta.get('repository_selection')}")
        print(f"Permissions: {tok_meta.get('permissions')}")
        if repo_part and pr_num is not None:
            enc_repo = _encoded_repo(repo_part)
            pr_info = gh_request("GET", f"/repos/{enc_repo}/pulls/{pr_num}", token, base_url=base)
            print(
                f"PR #{pr_num}: {pr_info['title']} "
                f"(state={pr_info['state']}, head={pr_info['head']['sha']})"
            )
        return

    enc_repo = _encoded_repo(args.repo)
    inst_id, _ = resolve_installation(jwt_token, args.repo, args.installation_id, cfg)
    token, _ = get_installation_token(jwt_token, inst_id, base_url=base)

    if args.cmd == "get":
        pr_info = gh_request("GET", f"/repos/{enc_repo}/pulls/{args.pr}", token, base_url=base)
        out = {
            "number": pr_info["number"],
            "title": pr_info["title"],
            "state": pr_info["state"],
            "draft": bool(pr_info.get("draft", False)),
            "author": actor_login(pr_info),
            "base": pr_info["base"]["ref"],
            "head_ref": pr_info["head"]["ref"],
            "head_sha": pr_info["head"]["sha"],
            "html_url": pr_info["html_url"],
        }
        print(json.dumps(out, indent=2))

    elif args.cmd == "diff":
        try:
            raw_diff, _ = gh_request_raw(
                "GET",
                f"/repos/{enc_repo}/pulls/{args.pr}",
                token,
                accept="application/vnd.github.diff",
                base_url=base,
            )
        except GitHubAPIError as exc:
            if exc.status == 406:
                raise SystemExit(
                    f"HTTP 406 on PR #{args.pr} diff: diff exceeds GitHub's REST size limit. "
                    f"Inspect the checked-out git branch locally instead."
                ) from None
            raise
        sys.stdout.write(raw_diff.decode("utf-8", errors="replace"))

    elif args.cmd == "threads":
        reviews = gh_paginate(f"/repos/{enc_repo}/pulls/{args.pr}/reviews", token, base_url=base)
        review_comments = gh_paginate(
            f"/repos/{enc_repo}/pulls/{args.pr}/comments", token, base_url=base
        )
        issue_comments = gh_paginate(
            f"/repos/{enc_repo}/issues/{args.pr}/comments", token, base_url=base
        )
        grouped = group_threads(reviews, review_comments, issue_comments)
        print(json.dumps(grouped, indent=2))

    elif args.cmd == "review":
        try:
            payload = json.loads(read_text_arg(args.payload))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"Invalid review payload JSON: {exc}") from None
        if not isinstance(payload, dict):
            raise SystemExit("Review payload JSON must be a JSON object.")

        event = payload.get("event")
        if event not in ("APPROVE", "REQUEST_CHANGES", "COMMENT"):
            raise SystemExit(
                f"Invalid review event {event!r}; use APPROVE, REQUEST_CHANGES, or COMMENT."
            )

        commit_id = payload.get("commit_id")
        if not commit_id and args.auto_head:
            pr_info = gh_request("GET", f"/repos/{enc_repo}/pulls/{args.pr}", token, base_url=base)
            commit_id = pr_info["head"]["sha"]
            payload["commit_id"] = commit_id
        if not commit_id:
            raise SystemExit(
                "Missing `commit_id` in review payload: pin the full 40-character PR head SHA "
                f"(from `verify {args.repo}#{args.pr}` or `get {args.repo} {args.pr}`), "
                "or pass `--auto-head`."
            )
        if not SHA40_RE.match(str(commit_id)):
            raise SystemExit(
                f"Invalid commit_id {commit_id!r}: GitHub requires a full 40-character commit SHA "
                f"(run `verify {args.repo}#{args.pr}` or `get {args.repo} {args.pr}` to fetch head_sha)."
            )

        payload["body"] = with_attribution(str(payload.get("body") or ""), args.model, args.effort)
        try:
            res = gh_request(
                "POST",
                f"/repos/{enc_repo}/pulls/{args.pr}/reviews",
                token,
                payload,
                base_url=base,
            )
        except GitHubAPIError as exc:
            if exc.status == 422:
                raise SystemExit(
                    f"{exc}\nHint: HTTP 422 on pull request review usually means either:\n"
                    f"  1. An inline comment `line` (or `start_line`) lies outside the PR diff hunk for `path` "
                    f"(move comments on unchanged lines into top-level `body`), or\n"
                    f"  2. `commit_id` is stale or does not belong to PR #{args.pr}."
                ) from None
            raise

        print(f"Posted review id={res['id']} state={res['state']} by={actor_login(res)}")
        print(f"URL: {res['html_url']}")

    elif args.cmd == "reply":
        body = with_attribution(read_text_arg(args.body_file), args.model, args.effort)
        res = gh_request(
            "POST",
            f"/repos/{enc_repo}/pulls/{args.pr}/comments/{args.comment_id}/replies",
            token,
            {"body": body},
            base_url=base,
        )
        print(f"Posted reply id={res['id']} by={actor_login(res)}")
        print(f"URL: {res['html_url']}")

    elif args.cmd == "comment":
        body = with_attribution(read_text_arg(args.body_file), args.model, args.effort)
        res = gh_request(
            "POST",
            f"/repos/{enc_repo}/issues/{args.pr}/comments",
            token,
            {"body": body},
            base_url=base,
        )
        print(f"Posted comment id={res['id']} by={actor_login(res)}")
        print(f"URL: {res['html_url']}")

    elif args.cmd == "dismiss":
        msg = args.message.strip()
        if not msg:
            raise SystemExit("--message must be non-empty when dismissing a review.")
        res = gh_request(
            "PUT",
            f"/repos/{enc_repo}/pulls/{args.pr}/reviews/{args.review_id}/dismissals",
            token,
            {"message": msg},
            base_url=base,
        )
        print(f"Dismissed review id={res['id']} state={res['state']}")
        print(f"URL: {res['html_url']}")


if __name__ == "__main__":
    main()
