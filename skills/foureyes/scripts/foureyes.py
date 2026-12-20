#!/usr/bin/env python3
"""foureyes: Independent GitHub App PR reviewer CLI for local coding agents.

Zero third-party Python dependencies (Python 3.9+ stdlib + openssl CLI).
"""

from __future__ import annotations

import argparse
import base64
import hmac
import html
import http.client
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
DEFAULT_HOMEPAGE_URL = "https://github.com/utkarsh1097/foureyes"
HTTP_TIMEOUT_SECONDS = 30

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
MANIFEST_PATH_RE = re.compile(r"/app-manifests/[^/?#]+/conversions")


def default_config_dir() -> Path:
    override = os.environ.get("FOUREYES_CONFIG_DIR")
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return (Path.home() / ".config" / "foureyes").resolve()


def default_config_path() -> Path:
    return default_config_dir() / "config.env"


def resolve_config_path(raw_config: Path | str | None) -> Path:
    if raw_config is None:
        return default_config_path().resolve()
    return Path(os.path.expanduser(str(raw_config))).resolve()


def default_key_path_for_config(config_path: Path) -> Path:
    resolved = config_path.resolve()
    if resolved.name == "config.env":
        return resolved.parent / "private-key.pem"
    if resolved.suffix.lower() == ".env" and resolved.stem:
        return resolved.parent / f"{resolved.stem}.private-key.pem"
    return resolved.parent / f"{resolved.name}.private-key.pem"


def _is_within_dir(path: Path, directory: Path) -> bool:
    try:
        path.resolve().relative_to(directory.resolve())
        return True
    except ValueError:
        return False


def redact_sensitive_path(text: str) -> str:
    return MANIFEST_PATH_RE.sub("/app-manifests/<redacted>/conversions", text)


def parse_env_file(path: Path) -> dict[str, str]:
    if not path.exists():
        raise SystemExit(
            f"Config not found: {path}\n"
            f"Run `{Path(__file__).resolve()} setup` to create or connect your GitHub App."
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


def ensure_writable_config_dir(parent: Path) -> bool:
    """Ensure `parent` exists and is writable before starting interactive flows.

    Returns True if `parent` was newly created by this call.
    """
    parent = parent.resolve()
    created = not parent.exists()
    try:
        parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix" and (created or parent == default_config_dir()):
            os.chmod(parent, 0o700)
        fd, probe_name = tempfile.mkstemp(prefix=".foureyes-write-check.", dir=str(parent))
        os.close(fd)
        Path(probe_name).unlink(missing_ok=True)
    except OSError as exc:
        raise SystemExit(f"Config directory {parent} is not writable: {exc}") from None
    return created


def write_secret_file(path: Path, content: str, *, overwrite: bool = False) -> None:
    path = path.resolve()
    if path.exists() and not overwrite:
        raise SystemExit(
            f"Refusing to overwrite existing file: {path} (pass --force to overwrite)"
        )
    parent = path.parent
    created_parent = not parent.exists()
    parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix" and (created_parent or parent == default_config_dir()):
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


def check_setup_targets(config_path: Path, key_path: Path, *, force: bool) -> None:
    if force:
        return
    if config_path.exists():
        raise SystemExit(
            f"Config already exists at {config_path}. Pass --force to overwrite."
        )
    if key_path.exists():
        if config_path.name == "config.env" and key_path.name == "private-key.pem":
            raise SystemExit(
                f"Private key already exists at {key_path}, but config {config_path} does not.\n"
                f"This key is likely left over from an earlier setup. Back it up if you still "
                f"need it, or re-run with --force to replace it."
            )
        raise SystemExit(
            f"Private key already exists at {key_path}, but config {config_path} does not.\n"
            f"Another profile (for example `orgA` and `orgA.env`) may already own {key_path.name}; "
            f"choose a distinct config name instead of overwriting it with --force."
        )


def api_base(
    cfg: dict[str, str] | None = None,
    *,
    config_path: Path | None = None,
    raw_config_path: Path | None = None,
) -> str:
    env_url = (os.environ.get("GITHUB_API_URL") or "").strip().rstrip("/")
    cfg_url = ((cfg or {}).get("GITHUB_API_URL") or "").strip().rstrip("/")
    if cfg_url and cfg_url != DEFAULT_API_URL:
        trusted_dir = default_config_dir()
        in_trusted_dir = config_path is not None and _is_within_dir(config_path, trusted_dir)
        if not in_trusted_dir and env_url != cfg_url:
            symlink_hint = ""
            if raw_config_path is not None and raw_config_path.is_symlink():
                symlink_hint = (
                    f"\nNote: {raw_config_path} is a symlink resolving to {config_path.resolve()}. "
                    f"Store the real config file inside {trusted_dir} (instead of symlinking "
                    f"from another folder)."
                )
            raise SystemExit(
                f"Refusing untrusted GITHUB_API_URL {cfg_url!r} from config {config_path} "
                f"outside {trusted_dir}.\n"
                f"Move this config inside {trusted_dir} to trust its custom API host "
                f"(exporting GITHUB_API_URL globally can redirect other profiles that omit it)."
                f"{symlink_hint}"
            )
    raw = cfg_url or env_url or DEFAULT_API_URL
    return raw.rstrip("/")


def graphql_endpoint(base_url: str) -> str:
    base = base_url.rstrip("/")
    if base.endswith("/api/v3"):
        return f"{base[:-len('/api/v3')]}/api/graphql"
    return f"{base}/graphql"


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


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_scheme: str, allowed_netloc: str) -> None:
        super().__init__()
        self._allowed = (allowed_scheme, allowed_netloc)

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlparse(resolved)
        if (parsed.scheme, parsed.netloc) != self._allowed:
            raise SystemExit(
                f"Refusing off-origin HTTP {code} redirect to {parsed.netloc}"
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


class GitHubAPIError(SystemExit):
    def __init__(self, status: int, method: str, path: str, detail: str) -> None:
        self.status = status
        self.method = method
        self.path = redact_sensitive_path(path)
        self.detail = detail
        super().__init__(f"HTTP {status} on {method} {self.path}: {detail}")


def gh_request_raw(
    method: str,
    url_or_path: str,
    token: str | None = None,
    body: dict[str, Any] | None = None,
    *,
    accept: str = "application/vnd.github+json",
    base_url: str = DEFAULT_API_URL,
) -> tuple[bytes, dict[str, str]]:
    base_parsed = urllib.parse.urlparse(base_url)
    if url_or_path.startswith(("https://", "http://")):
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
    opener = urllib.request.build_opener(
        _SameOriginRedirectHandler(base_parsed.scheme, base_parsed.netloc)
    )
    safe_label = redact_sensitive_path(url_or_path)
    retry_note = (
        f"\nNote: the server may have already processed this {method} request; "
        "run `threads` to check before retrying."
        if method.upper() != "GET"
        else ""
    )
    try:
        with opener.open(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return raw, resp_headers
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise GitHubAPIError(exc.code, method, safe_label, detail) from None
    except urllib.error.URLError as exc:
        raise SystemExit(
            f"Network error on {method} {safe_label}: {exc.reason}{retry_note}"
        ) from None
    except (http.client.HTTPException, TimeoutError, OSError) as exc:
        raise SystemExit(
            f"Transport error on {method} {safe_label}: {type(exc).__name__}: {exc}{retry_note}"
        ) from None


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


def gh_paginate_info(
    path: str,
    token: str,
    *,
    base_url: str = DEFAULT_API_URL,
    max_pages: int = 10,
) -> tuple[list[Any], bool]:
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
    truncated = next_url is not None
    if truncated:
        print(
            f"Warning: pagination limit ({max_pages} pages) reached for {path}; results truncated.",
            file=sys.stderr,
        )
    return results, truncated


def gh_paginate(
    path: str,
    token: str,
    *,
    base_url: str = DEFAULT_API_URL,
    max_pages: int = 10,
) -> list[Any]:
    items, _ = gh_paginate_info(path, token, base_url=base_url, max_pages=max_pages)
    return items


def get_app_jwt(
    cfg: dict[str, str],
    *,
    config_path: Path,
    raw_config_path: Path | None = None,
    strict_perms: bool = False,
) -> tuple[str, dict[str, Any]]:
    config_path = config_path.resolve()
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
    default_key = str(default_key_path_for_config(config_path))
    raw_key_path = (
        cfg.get("GITHUB_APP_PRIVATE_KEY_PATH")
        or cfg.get("GITHUB_REVIEWER_PRIVATE_KEY_PATH")
        or default_key
    )
    key_path = Path(os.path.expanduser(raw_key_path))
    if not key_path.is_absolute():
        key_path = (config_path.parent / key_path).resolve()
    else:
        key_path = key_path.resolve()

    trusted_dir = default_config_dir()
    if not _is_within_dir(config_path, trusted_dir) and _is_within_dir(key_path, trusted_dir):
        symlink_hint = ""
        if raw_config_path is not None and raw_config_path.is_symlink():
            symlink_hint = (
                f"\nNote: {raw_config_path} is a symlink resolving outside {trusted_dir}. "
                f"Copy the real config file into {trusted_dir} (or keep its key outside "
                f"{trusted_dir} alongside the symlink target)."
            )
        raise SystemExit(
            f"Refusing config {config_path} outside {trusted_dir} that references a private key "
            f"inside {trusted_dir} ({key_path}).{symlink_hint}"
        )

    base = api_base(cfg, config_path=config_path, raw_config_path=raw_config_path)
    jwt_token = make_jwt(issuer, key_path, strict_perms=strict_perms)
    app_info = gh_request("GET", "/app", jwt_token, base_url=base)
    return jwt_token, app_info


def resolve_installation(
    jwt_token: str,
    repo: str | None,
    override_id: str | None,
    cfg: dict[str, str],
    *,
    config_path: Path | None = None,
) -> tuple[str, str | None]:
    if override_id:
        return override_id, None
    base = api_base(cfg, config_path=config_path)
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
                    f"Install your App on this repository or organization first "
                    f"(note: private Apps can only be installed on their owning account; "
                    f"make the App public or create a dedicated org App for external orgs)."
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


TRAILING_ATTRIBUTION_RE = re.compile(r"(?:^|\n\n---\n)_Reviewed by: [^\n]+_$")


def strip_attribution(body: str) -> str:
    normalized = body.replace("\r\n", "\n").rstrip()
    return TRAILING_ATTRIBUTION_RE.sub("", normalized).rstrip()


def with_attribution(body: str, model: str, effort: str | None) -> str:
    footer = attribution_line(model, effort)
    body = body.rstrip()
    if body.endswith(footer):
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


THREAD_RESOLUTION_QUERY = """
query($owner: String!, $name: String!, $pr: Int!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $pr) {
      reviewThreads(first: 100, after: $cursor) {
        pageInfo {
          hasNextPage
          endCursor
        }
        nodes {
          isResolved
          isOutdated
          comments(first: 1) {
            nodes {
              databaseId
            }
          }
        }
      }
    }
  }
}
""".strip()


def fetch_thread_resolution_map(
    repo: str,
    pr: int,
    token: str,
    *,
    base_url: str = DEFAULT_API_URL,
    max_pages: int = 10,
) -> dict[int, dict[str, bool]] | None:
    validated = validate_repo(repo)
    owner, name = validated.split("/", 1)
    gql_url = graphql_endpoint(base_url)
    resolution_map: dict[int, dict[str, bool]] = {}
    cursor: str | None = None
    pages = 0

    try:
        while pages < max_pages:
            resp = gh_request(
                "POST",
                gql_url,
                token,
                {
                    "query": THREAD_RESOLUTION_QUERY,
                    "variables": {
                        "owner": owner,
                        "name": name,
                        "pr": pr,
                        "cursor": cursor,
                    },
                },
                base_url=base_url,
            )
            if not isinstance(resp, dict) or resp.get("errors"):
                return None
            threads_conn = (
                ((resp.get("data") or {}).get("repository") or {})
                .get("pullRequest")
                or {}
            ).get("reviewThreads")
            if not isinstance(threads_conn, dict):
                return None
            for node in threads_conn.get("nodes") or []:
                if not isinstance(node, dict):
                    continue
                first_comments = ((node.get("comments") or {}).get("nodes")) or []
                if first_comments and isinstance(first_comments[0], dict):
                    db_id = first_comments[0].get("databaseId")
                    if db_id is not None:
                        resolution_map[int(db_id)] = {
                            "is_resolved": bool(node.get("isResolved", False)),
                            "is_outdated": bool(node.get("isOutdated", False)),
                        }
            page_info = threads_conn.get("pageInfo") or {}
            if not page_info.get("hasNextPage"):
                break
            cursor = page_info.get("endCursor")
            pages += 1
        return resolution_map
    except SystemExit:
        return None


def group_threads(
    reviews: list[dict[str, Any]],
    review_comments: list[dict[str, Any]],
    issue_comments: list[dict[str, Any]],
    *,
    resolution_map: dict[int, dict[str, bool]] | None = None,
    truncated: dict[str, bool] | None = None,
) -> dict[str, Any]:
    roots: dict[int, dict[str, Any]] = {}
    orphans: list[dict[str, Any]] = []

    sorted_rc = sorted(review_comments, key=lambda c: (c.get("id") or 0))
    for c in sorted_rc:
        entry: dict[str, Any] = {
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
            cid = entry["id"]
            res_state = (resolution_map or {}).get(int(cid)) if cid is not None and resolution_map is not None else None
            entry["is_resolved"] = res_state["is_resolved"] if res_state is not None else None
            entry["is_outdated"] = res_state["is_outdated"] if res_state is not None else None
            entry["replies"] = []
            if cid is not None:
                roots[int(cid)] = entry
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
    result: dict[str, Any] = {
        "reviews": compact_reviews,
        "inline_threads": list(roots.values()),
        **({"orphan_replies": orphans} if orphans else {}),
        "conversation_comments": compact_issue_comments,
    }
    if truncated is not None:
        result["truncated"] = truncated
    return result


def build_manifest(
    app_name: str,
    redirect_url: str,
    *,
    homepage_url: str = DEFAULT_HOMEPAGE_URL,
    public: bool = False,
) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "url": homepage_url,
        "hook_attributes": {"url": "https://example.invalid/foureyes-no-webhook", "active": False},
        "redirect_url": redirect_url,
        "public": bool(public),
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


def _write_app_credentials(
    *,
    config_path: Path,
    key_path: Path,
    pem: str,
    app_id: Any,
    client_id: str | None,
    slug: str,
    force: bool,
    api_url: str,
    web_url: str,
) -> None:
    config_path = config_path.resolve()
    key_path = key_path.resolve()
    write_secret_file(key_path, pem, overwrite=force)
    cfg_lines = [
        "# Generated by foureyes setup",
        f"GITHUB_APP_ID={app_id}",
        *([f"GITHUB_APP_CLIENT_ID={client_id}"] if client_id else []),
        f"GITHUB_APP_SLUG={slug}",
        f"GITHUB_APP_PRIVATE_KEY_PATH={key_path}",
        f"GITHUB_API_URL={api_url.rstrip('/')}",
    ]
    if web_url.rstrip("/") != DEFAULT_WEB_URL:
        cfg_lines.append(f"GITHUB_WEB_URL={web_url.rstrip('/')}")
    write_secret_file(config_path, "\n".join(cfg_lines) + "\n", overwrite=force)


def _render_manifest_landing_html(
    action_url: str,
    manifest_json: str,
    app_name: str,
    *,
    public: bool,
) -> bytes:
    escaped_action = html.escape(action_url, quote=True)
    escaped_manifest = html.escape(manifest_json, quote=True)
    escaped_name = html.escape(app_name or "foureyes", quote=True)
    vis_label = "Public (installable across multiple orgs)" if public else "Private (owning account only)"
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
      max-width: 500px; padding: 32px; border-radius: 12px;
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
      (<code>pull_requests: write</code>, <code>contents: read</code>, <code>issues: read</code>;
      visibility: <code>{vis_label}</code>).<br />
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
      Final step: install the App onto the repositories you want it to review.
    </p>
    <a class="btn" href="{esc_install}">Install App on Repositories &rarr;</a>
  </div>
</body>
</html>"""
    return page.encode("utf-8")


def _clean_user_path_input(raw: str) -> Path:
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ('"', "'"):
        cleaned = cleaned[1:-1]
    return Path(os.path.expanduser(cleaned)).resolve()


def run_setup_existing(
    *,
    config_path: Path,
    app_id_or_client_id: str | None,
    source_key_path: str | Path | None,
    org: str | None,
    open_browser: bool,
    force: bool,
    api_url: str = DEFAULT_API_URL,
    web_url: str = DEFAULT_WEB_URL,
) -> dict[str, Any]:
    config_path = config_path.resolve()
    key_path = default_key_path_for_config(config_path)
    check_setup_targets(config_path, key_path, force=force)

    if org:
        org = org.strip()
        if not OWNER_RE.match(org):
            raise SystemExit(f"Invalid GitHub organization login: {org!r}")

    ensure_writable_config_dir(config_path.parent)

    settings_url = (
        f"{web_url.rstrip('/')}/organizations/{urllib.parse.quote(org)}/settings/apps"
        if org
        else f"{web_url.rstrip('/')}/settings/apps"
    )

    issuer = (app_id_or_client_id or "").strip()
    raw_src = str(source_key_path).strip() if source_key_path is not None else ""

    if (not issuer or not raw_src) and not sys.stdin.isatty():
        raise SystemExit(
            "Non-interactive `setup --existing` requires both `--app-id <id-or-client-id>` "
            "and `--key <path-to-private-key.pem>`."
        )

    if not issuer or not raw_src:
        print(
            f"\nTo connect an existing GitHub App on this device:\n"
            f"  1. Open {settings_url} and select your reviewer GitHub App.\n"
            f"  2. Copy its Client ID (or App ID) and click 'Generate a private key' "
            f"(GitHub allows up to 25 per-device keys per App).",
            flush=True,
        )
        if open_browser:
            webbrowser.open(settings_url)
        if not issuer:
            issuer = input("\nEnter GitHub App Client ID (or numeric App ID): ").strip()
        if not raw_src:
            raw_src = input("Enter path to downloaded .pem private key: ").strip()

    if not issuer:
        raise SystemExit("GitHub App Client ID / App ID cannot be empty.")
    if not raw_src:
        raise SystemExit("Private key file path cannot be empty.")

    src_path = _clean_user_path_input(raw_src)
    if not src_path.exists() or not src_path.is_file():
        raise SystemExit(f"Private key file not found: {src_path}")

    pem_text = src_path.read_text(encoding="utf-8")
    if "PRIVATE KEY-----" not in pem_text:
        raise SystemExit(f"File does not appear to be a PEM private key: {src_path}")

    # Verify key + App ID against GET /app using a 0600 temporary copy first
    fd, verify_tmp_name = tempfile.mkstemp(prefix=".verify-key.", dir=str(config_path.parent))
    verify_tmp = Path(verify_tmp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(pem_text if pem_text.endswith("\n") else pem_text + "\n")
        jwt_token = make_jwt(issuer, verify_tmp, strict_perms=True)
        app_info = gh_request("GET", "/app", jwt_token, base_url=api_url)
    finally:
        verify_tmp.unlink(missing_ok=True)

    app_id = app_info.get("id")
    client_id = app_info.get("client_id") or (issuer if not issuer.isdigit() else None)
    slug = str(app_info.get("slug") or app_info.get("name") or "app")
    if not app_id:
        raise SystemExit("GitHub /app response did not include an App ID.")

    _write_app_credentials(
        config_path=config_path,
        key_path=key_path,
        pem=pem_text,
        app_id=app_id,
        client_id=client_id,
        slug=slug,
        force=force,
        api_url=api_url,
        web_url=web_url,
    )
    installations = gh_paginate("/app/installations", jwt_token, base_url=api_url)
    install_url = f"{web_url.rstrip('/')}/apps/{urllib.parse.quote(slug)}/installations/new"

    print(f"\nConnected existing GitHub App: {slug}[bot] (id={app_id})", flush=True)
    print(f"Saved config:       {config_path} (0600)", flush=True)
    print(f"Saved private key:  {key_path} (0600)", flush=True)
    if installations:
        accts = ", ".join(
            str((inst.get("account") or {}).get("login") or inst.get("id"))
            for inst in installations
        )
        print(f"Active installations ({len(installations)}): {accts}", flush=True)
    else:
        print(f"No repositories installed yet. Install at:\n  {install_url}", flush=True)

    if src_path != key_path:
        print(
            f"\nSecurity reminder: remove the unguarded source key copy if it came from Downloads:\n"
            f"  rm {src_path}",
            flush=True,
        )

    return {
        "id": app_id,
        "client_id": client_id,
        "slug": slug,
        "name": app_info.get("name"),
        "config_path": str(config_path),
        "key_path": str(key_path),
        "install_url": install_url,
    }


def run_setup(
    *,
    config_path: Path,
    app_name: str | None,
    org: str | None,
    homepage_url: str,
    public: bool = False,
    existing: bool = False,
    existing_app_id: str | None = None,
    existing_key_path: str | Path | None = None,
    port: int = 0,
    open_browser: bool = True,
    force: bool = False,
    timeout: int = 300,
    api_url: str = DEFAULT_API_URL,
    web_url: str = DEFAULT_WEB_URL,
) -> dict[str, Any]:
    config_path = config_path.resolve()
    key_path = default_key_path_for_config(config_path)

    if existing_app_id or existing_key_path:
        existing = True
    if existing and (app_name is not None or public):
        raise SystemExit("Cannot combine `--existing` with new-App flags (`--name` or `--public`).")

    check_setup_targets(config_path, key_path, force=force)

    if org:
        org = org.strip()
        if not OWNER_RE.match(org):
            raise SystemExit(f"Invalid GitHub organization login: {org!r}")

    ensure_writable_config_dir(config_path.parent)

    # Interactive mode choice when user runs bare `foureyes.py setup`
    if not existing and app_name is None and not public and sys.stdin.isatty():
        print(
            "Set up foureyes on this device:\n"
            "  [1] Create a new GitHub App (2-click browser setup) [default]\n"
            "  [2] Connect an existing GitHub App (new device / existing .pem key)",
            flush=True,
        )
        choice = input("Choice [1/2]: ").strip()
        if choice == "2":
            existing = True
        elif choice not in ("", "1"):
            raise SystemExit(f"Invalid choice {choice!r}; enter 1 or 2.")

    if existing:
        return run_setup_existing(
            config_path=config_path,
            app_id_or_client_id=existing_app_id,
            source_key_path=existing_key_path,
            org=org,
            open_browser=open_browser,
            force=force,
            api_url=api_url,
            web_url=web_url,
        )

    chosen_name = app_name
    if chosen_name is None:
        default_name = f"foureyes-{secrets.token_hex(2)}"
        if sys.stdin.isatty():
            prompt = (
                "Choose a GitHub App name (must be globally unique on GitHub, "
                f"press Enter for '{default_name}'): "
            )
            entered = input(prompt).strip()
            chosen_name = entered or default_name
        else:
            chosen_name = default_name

    csrf_state = secrets.token_urlsafe(24)
    launch_nonce = secrets.token_urlsafe(24)
    start_path = f"/start/{launch_nonce}"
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
            return  # silence stderr access logs (never log nonce or ?code=...)

        def _send(self, status: int, content: bytes, content_type: str = "text/html; charset=utf-8") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:
            actual_port = self.server.server_address[1]
            expected_host = f"127.0.0.1:{actual_port}"
            if (self.headers.get("Host") or "") != expected_host:
                self._send(
                    403,
                    b"Forbidden: invalid Host header.",
                    "text/plain; charset=utf-8",
                )
                return

            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == start_path:
                redirect_url = f"http://127.0.0.1:{actual_port}/callback"
                manifest = build_manifest(
                    chosen_name or "",
                    redirect_url,
                    homepage_url=homepage_url,
                    public=public,
                )
                body = _render_manifest_landing_html(
                    action_url,
                    json.dumps(manifest),
                    chosen_name or "",
                    public=public,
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
                        slug = str(converted.get("slug") or converted.get("name") or "app")
                        if not pem or not app_id:
                            raise RuntimeError("Manifest conversion response missing 'pem' or 'id'.")

                        _write_app_credentials(
                            config_path=config_path,
                            key_path=key_path,
                            pem=pem,
                            app_id=app_id,
                            client_id=client_id,
                            slug=slug,
                            force=force,
                            api_url=api_url,
                            web_url=web_url,
                        )
                        install_url = f"{web_url.rstrip('/')}/apps/{urllib.parse.quote(slug)}/installations/new"
                        result_holder["app"] = {
                            "id": app_id,
                            "client_id": client_id,
                            "slug": slug,
                            "name": converted.get("name"),
                            "public": bool(public),
                            "config_path": str(config_path),
                            "key_path": str(key_path),
                            "install_url": install_url,
                        }
                    except BaseException as exc:
                        result_holder["error"] = exc
                        err_msg = html.escape(redact_sensitive_path(str(exc)))
                        try:
                            self._send(
                                500,
                                f"Setup failed: {err_msg}".encode("utf-8"),
                                "text/plain; charset=utf-8",
                            )
                        except OSError:
                            pass
                        done_event.set()
                        return

                    # Credentials are already persisted; ignore browser disconnects sending HTML.
                    try:
                        self._send(200, _render_setup_success_html(slug, install_url, config_path))
                    except OSError:
                        pass
                    finally:
                        done_event.set()
                return

            self._send(404, b"Not found", "text/plain; charset=utf-8")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), ManifestHandler)
    actual_port = server.server_address[1]
    local_url = f"http://127.0.0.1:{actual_port}{start_path}"

    serve_thread = threading.Thread(target=server.serve_forever, daemon=True)
    serve_thread.start()
    try:
        print(
            f"Open this URL in your browser to create your GitHub App:\n  {local_url}",
            flush=True,
        )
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
        raise SystemExit(f"Setup failed: {redact_sensitive_path(str(err))}") from None

    app = result_holder["app"]
    vis_note = (
        "public (installable across external orgs)"
        if public
        else "private (owning account only; pass --public or toggle Public in GitHub App settings for multi-org use)"
    )
    print(f"\nCreated GitHub App: {app['slug']}[bot] (id={app['id']}, {vis_note})", flush=True)
    print(f"Saved config:       {app['config_path']} (0600)", flush=True)
    print(f"Saved private key:  {app['key_path']} (0600)", flush=True)
    print(f"\nNext step — install the App on your repositories:\n  {app['install_url']}", flush=True)
    return app


def _make_common_parser(*, suppress_defaults: bool) -> argparse.ArgumentParser:
    default_val: Any = argparse.SUPPRESS if suppress_defaults else None
    strict_default: Any = argparse.SUPPRESS if suppress_defaults else False
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--config",
        type=Path,
        default=default_val,
        help="Path to config.env (default: ~/.config/foureyes/config.env)",
    )
    common.add_argument(
        "--installation-id",
        default=default_val,
        help="Optional GitHub App installation ID override",
    )
    common.add_argument(
        "--strict-perms",
        action="store_true",
        default=strict_default,
        help="Abort if config/private-key file permissions allow group/world access",
    )
    return common


def build_parser() -> argparse.ArgumentParser:
    root_common = _make_common_parser(suppress_defaults=False)
    sub_common = _make_common_parser(suppress_defaults=True)

    ap = argparse.ArgumentParser(
        prog="foureyes",
        parents=[root_common],
        description="Post independent GitHub PR reviews as your own GitHub App (<app>[bot]).",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_setup = sub.add_parser(
        "setup",
        parents=[sub_common],
        help="Create a personal GitHub App in 2 clicks (or connect an existing App on a new device)",
    )
    p_setup.add_argument(
        "--name",
        default=None,
        help="Suggested GitHub App name when creating a new App (must be globally unique on GitHub)",
    )
    p_setup.add_argument(
        "--org",
        default=None,
        help="Optional GitHub organization login that owns the App instead of your personal account",
    )
    p_setup.add_argument(
        "--public",
        action="store_true",
        help="Register the new App as public so it can be installed across multiple accounts/orgs "
        "(default is private to the owning account)",
    )
    p_setup.add_argument(
        "--existing",
        action="store_true",
        help="Connect an existing GitHub App on this device using an App/Client ID and .pem key",
    )
    p_setup.add_argument(
        "--app-id",
        default=None,
        help="Existing GitHub App Client ID or numeric App ID (implies --existing)",
    )
    p_setup.add_argument(
        "--key",
        default=None,
        help="Path to downloaded .pem private key for an existing App (implies --existing)",
    )
    p_setup.add_argument(
        "--url",
        default=DEFAULT_HOMEPAGE_URL,
        help="Homepage URL recorded on new GitHub App metadata",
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
        help="Print the setup URL without opening a browser automatically",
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
        parents=[sub_common],
        help="Verify GitHub App auth, installations, and optional owner/repo or owner/repo#pr",
    )
    p_ver.add_argument("target", nargs="?", help="Optional owner/repo or owner/repo#pr")

    p_get = sub.add_parser(
        "get",
        parents=[sub_common],
        help="Fetch PR metadata (title, state, author, head SHA, base)",
    )
    p_get.add_argument("repo", help="owner/repo")
    p_get.add_argument("pr", type=int, help="Pull request number")

    p_diff = sub.add_parser(
        "diff",
        parents=[sub_common],
        help="Fetch unified PR diff using the App installation token",
    )
    p_diff.add_argument("repo", help="owner/repo")
    p_diff.add_argument("pr", type=int, help="Pull request number")

    p_thr = sub.add_parser(
        "threads",
        parents=[sub_common],
        help="Fetch existing PR reviews, grouped inline review threads (with resolution state), and comments",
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

    p_rev = sub.add_parser(
        "review",
        parents=[sub_common],
        help="Submit a PR review (APPROVE, REQUEST_CHANGES, COMMENT)",
    )
    p_rev.add_argument("repo", help="owner/repo")
    p_rev.add_argument("pr", type=int, help="Pull request number")
    p_rev.add_argument("payload", help="Path to review JSON payload file (or '-' for stdin)")
    p_rev.add_argument(
        "--auto-head",
        action="store_true",
        help="Populate commit_id from current PR head SHA if omitted (disallowed for APPROVE)",
    )
    p_rev.add_argument(
        "--allow-stale",
        action="store_true",
        help="Allow posting a COMMENT review on a non-head commit SHA",
    )
    add_model_flags(p_rev)

    p_rep = sub.add_parser(
        "reply",
        parents=[sub_common],
        help="Reply to an inline PR review comment thread",
    )
    p_rep.add_argument("repo", help="owner/repo")
    p_rep.add_argument("pr", type=int, help="Pull request number")
    p_rep.add_argument("comment_id", type=int, help="Root review comment ID to reply to")
    p_rep.add_argument("body_file", help="Path to Markdown body file (or '-' for stdin)")
    add_model_flags(p_rep)

    p_cmt = sub.add_parser(
        "comment",
        parents=[sub_common],
        help="Post a general PR conversation comment",
    )
    p_cmt.add_argument("repo", help="owner/repo")
    p_cmt.add_argument("pr", type=int, help="Pull request number")
    p_cmt.add_argument("body_file", help="Path to Markdown body file (or '-' for stdin)")
    add_model_flags(p_cmt)

    p_edit = sub.add_parser(
        "edit",
        parents=[sub_common],
        help="Edit a prior comment authored by this App",
    )
    p_edit.add_argument("repo", help="owner/repo")
    p_edit.add_argument("comment_id", type=int, help="Comment ID to edit")
    p_edit.add_argument("body_file", help="Path to updated Markdown body file (or '-' for stdin)")
    p_edit.add_argument(
        "--kind",
        choices=("review", "issue"),
        default="review",
        help="Comment type: 'review' for inline PR comments (default), 'issue' for top-level PR comments",
    )
    add_model_flags(p_edit)

    p_dis = sub.add_parser(
        "dismiss",
        parents=[sub_common],
        help="Dismiss a prior CHANGES_REQUESTED review submitted by this App",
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
    raw_config_path = (
        Path(os.path.expanduser(str(args.config))) if args.config is not None else default_config_path()
    )
    config_path = resolve_config_path(args.config)

    if args.cmd == "setup":
        run_setup(
            config_path=config_path,
            app_name=args.name,
            org=args.org,
            homepage_url=args.url,
            public=args.public,
            existing=args.existing,
            existing_app_id=args.app_id,
            existing_key_path=args.key,
            port=args.port,
            open_browser=not args.no_browser,
            force=args.force,
            timeout=args.timeout,
            api_url=(os.environ.get("GITHUB_API_URL") or "").strip() or DEFAULT_API_URL,
            web_url=(os.environ.get("GITHUB_WEB_URL") or "").strip() or DEFAULT_WEB_URL,
        )
        return

    check_secret_permissions(config_path, strict=args.strict_perms)
    cfg = parse_env_file(config_path)
    base = api_base(cfg, config_path=config_path, raw_config_path=raw_config_path)
    jwt_token, app_info = get_app_jwt(
        cfg,
        config_path=config_path,
        raw_config_path=raw_config_path,
        strict_perms=args.strict_perms,
    )
    bot_login = f"{app_info.get('slug')}[bot]"

    if args.cmd == "verify":
        print(
            f"App: {bot_login} "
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

        inst_id, account = resolve_installation(
            jwt_token, repo_part, args.installation_id, cfg, config_path=config_path
        )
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
    inst_id, _ = resolve_installation(
        jwt_token, args.repo, args.installation_id, cfg, config_path=config_path
    )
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
        pr_info = gh_request("GET", f"/repos/{enc_repo}/pulls/{args.pr}", token, base_url=base)
        print(
            f"# PR #{args.pr} head_sha={pr_info['head']['sha']} base={pr_info['base']['ref']}",
            file=sys.stderr,
        )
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
        reviews, rev_trunc = gh_paginate_info(
            f"/repos/{enc_repo}/pulls/{args.pr}/reviews", token, base_url=base
        )
        review_comments, rc_trunc = gh_paginate_info(
            f"/repos/{enc_repo}/pulls/{args.pr}/comments", token, base_url=base
        )
        issue_comments, ic_trunc = gh_paginate_info(
            f"/repos/{enc_repo}/issues/{args.pr}/comments", token, base_url=base
        )
        resolution_map = fetch_thread_resolution_map(args.repo, args.pr, token, base_url=base)
        grouped = group_threads(
            reviews,
            review_comments,
            issue_comments,
            resolution_map=resolution_map,
            truncated={
                "reviews": rev_trunc,
                "inline_comments": rc_trunc,
                "conversation_comments": ic_trunc,
            },
        )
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

        if args.auto_head and event == "APPROVE":
            raise SystemExit(
                "Refusing `--auto-head` with APPROVE: inspect the diff first and pin "
                "the exact 40-character `commit_id` you reviewed."
            )

        pr_info = gh_request("GET", f"/repos/{enc_repo}/pulls/{args.pr}", token, base_url=base)
        current_head_sha = str(pr_info["head"]["sha"])

        commit_id = payload.get("commit_id")
        if not commit_id and args.auto_head:
            commit_id = current_head_sha
            payload["commit_id"] = commit_id
        if not commit_id:
            raise SystemExit(
                "Missing `commit_id` in review payload: pin the full 40-character PR head SHA "
                f"(current head_sha={current_head_sha} from `verify {args.repo}#{args.pr}` "
                f"or `get {args.repo} {args.pr}`)."
            )
        if not SHA40_RE.match(str(commit_id)):
            raise SystemExit(
                f"Invalid commit_id {commit_id!r}: GitHub requires a full 40-character commit SHA "
                f"(current head_sha={current_head_sha})."
            )
        if str(commit_id).lower() != current_head_sha.lower():
            if not (args.allow_stale and event == "COMMENT"):
                raise SystemExit(
                    f"Stale commit_id {commit_id}: PR #{args.pr} head has moved to "
                    f"{current_head_sha}. Verify the new commits before submitting {event}."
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
                    f"  2. `commit_id` does not belong to PR #{args.pr}."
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

    elif args.cmd == "edit":
        raw_body = read_text_arg(args.body_file)
        stripped_body = strip_attribution(raw_body)
        if not stripped_body.strip():
            raise SystemExit(
                "GitHub rejects empty comment bodies (HTTP 422); replace with a short note "
                "(e.g. '_[Removed — posted in error]_') instead."
            )
        endpoint = (
            f"/repos/{enc_repo}/pulls/comments/{args.comment_id}"
            if args.kind == "review"
            else f"/repos/{enc_repo}/issues/comments/{args.comment_id}"
        )
        existing_comment = gh_request("GET", endpoint, token, base_url=base)
        author = actor_login(existing_comment)
        if author != bot_login:
            raise SystemExit(
                f"Refusing to edit comment {args.comment_id}: authored by {author!r}, "
                f"not {bot_login!r}."
            )
        body = with_attribution(stripped_body, args.model, args.effort)
        res = gh_request("PATCH", endpoint, token, {"body": body}, base_url=base)
        print(f"Edited {args.kind} comment id={res['id']} by={actor_login(res)}")
        print(f"URL: {res['html_url']}")

    elif args.cmd == "dismiss":
        msg = args.message.strip()
        if not msg:
            raise SystemExit("--message must be non-empty when dismissing a review.")
        existing_review = gh_request(
            "GET",
            f"/repos/{enc_repo}/pulls/{args.pr}/reviews/{args.review_id}",
            token,
            base_url=base,
        )
        rev_author = actor_login(existing_review)
        rev_state = existing_review.get("state")
        if rev_author != bot_login:
            raise SystemExit(
                f"Refusing to dismiss review {args.review_id}: authored by {rev_author!r}, "
                f"not {bot_login!r}."
            )
        if rev_state != "CHANGES_REQUESTED":
            raise SystemExit(
                f"Refusing to dismiss review {args.review_id}: state is {rev_state!r} "
                f"(only CHANGES_REQUESTED reviews can be dismissed)."
            )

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
