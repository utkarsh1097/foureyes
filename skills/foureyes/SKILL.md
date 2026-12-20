---
name: foureyes
description: >-
  ALWAYS use this skill instead of `gh pr review`, `gh pr comment`, or personal
  `gh api` calls whenever asked to review a GitHub pull request, post inline
  review comments, submit APPROVE or REQUEST_CHANGES verdicts, reply to review
  threads, or run a PR review-and-fix iteration loop (unless the user explicitly
  asks to post under their personal GitHub account). Posts as the user's own
  independent GitHub App (`<app>[bot]`) with mandatory reviewer model attribution.
license: MIT
---

# `foureyes` — Independent GitHub App PR Reviewer

Enforce the **Four-Eyes Principle** on pull requests: keep automated and agentic
code reviews under a dedicated, user-owned GitHub App identity (`<app>[bot]`)
structurally separate from the human operator's personal GitHub account and
coding session—enabling real `APPROVE`, `REQUEST_CHANGES`, and `COMMENT`
verdicts (including on your own PRs) with explicit reviewer model attribution.

Resolve `<skill_dir>` as the literal absolute path of the directory containing
this `SKILL.md`, and invoke `<skill_dir>/scripts/foureyes.py` **directly as an
executable binary**:

- **Invoke directly (`<skill_dir>/scripts/foureyes.py <subcommand> ...`)** — run
  one subcommand per shell call, and do **not** prefix with `python3`, `env`,
  shell variables (`$FOUREYES`), command substitutions (`$(...)`), or `&&`
  chains. Direct invocation lets coding-agent harnesses (Antigravity, Claude
  Code, Codex) prefix-match `<script> <subcommand>` (e.g., `verify`, `threads`,
  `diff`, `review`) for granular auto-approval without re-prompting on every PR.
- If execution ever fails with `Permission denied` (e.g., a copy stripped the
  executable bit), run `chmod +x <skill_dir>/scripts/foureyes.py` once and then
  invoke it directly.

---

## First-Time Onboarding & Security

- Credentials live outside every repository at `~/.config/foureyes/config.env`
  (override via `FOUREYES_CONFIG_DIR` or `--config`) with `0600` permissions:
  - `GITHUB_APP_CLIENT_ID` (or `GITHUB_APP_ID`)
  - `GITHUB_APP_PRIVATE_KEY_PATH` (default: `~/.config/foureyes/private-key.pem`)
  - Installation IDs are resolved dynamically per `owner/repo` via
    `GET /repos/{owner}/{repo}/installation`, so a single setup works seamlessly
    across personal repositories and multiple GitHub organizations.
- **If `~/.config/foureyes/config.env` does not exist yet**, instruct the user
  to run (or run with their approval) the 2-click local App Manifest setup:
  ```sh
  <skill_dir>/scripts/foureyes.py setup
  ```
  Then have them click **Install App on Repositories** in their browser.
- **Strict secret hygiene:** Never read, print, echo, log, or commit
  `private-key.pem`, JWTs, or installation tokens.
- **Explicit posting consent:** Only post reviews, replies, comments, or
  dismissals to GitHub when the user asks to post or approves posting.

---

## Mandatory Reviewer Model Attribution

Every review, inline thread reply, or PR comment posted through `foureyes.py`
**must** identify the reviewing model:

- **Model name** in human-readable form (e.g., `Claude Opus 4.6`, `Gemini 4 Neon`, `GPT-5 Codex`).
- **Effort / reasoning level** when known or applicable (e.g., `high`, `medium`, `low`). Omit `--effort` if unknown or not applicable.

Format appended automatically by `foureyes.py`:
- With effort level: `_Reviewed by: Claude Opus 4.6 (effort: high)_`
- Without effort level: `_Reviewed by: Claude Opus 4.6_`

Always pass `--model "<Model Name>"` (and `--effort "<level>"` when known) to
`review`, `reply`, and `comment`.

---

## Context Strategy (Fresh Subagent vs. Reused Context)

Select the review execution context based on pass count and change scope to
prevent anchoring bias while keeping follow-up verifications token-efficient:

1. **Initial review of a PR (Pass 1) -> Fresh subagent:**
   Run in a clean subagent context (whenever subagents are supported) so the
   reviewer evaluates the full diff, repository guidelines, and linked issue(s)
   with zero anchoring to how the code was authored.
2. **Targeted follow-up fixes (Pass 2) -> Reuse the reviewer context:**
   For 1 incremental fix pass addressing findings just raised, reuse the same
   reviewer session/subagent to audit `prev_sha..head_sha` and verify each fix
   and its regression tests.
3. **Hard reset to a fresh subagent whenever either:**
   - The follow-up push is a large rewrite or architectural change, **or**
   - The current reviewer context has already completed **2 consecutive passes**
     (initial review + 1 follow-up).
   When resetting to a fresh subagent, always instruct it to run
   `foureyes.py threads <owner/repo> <pr>` first so it does not re-raise
   already-resolved threads.

---

## End-to-End Review Workflow

1. **Check repository review rules first:**
   Inspect `REVIEW.md`, `CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md`,
   or repository contributing/review docs and enforce their project-specific
   invariants.
2. **Verify App installation and capture current PR `head` SHA:**
   ```sh
   <skill_dir>/scripts/foureyes.py verify owner/repo#42
   ```
   Confirm `App: <slug>[bot]` and record the 40-character `head` commit SHA.
3. **Fetch existing review threads and the PR diff:**
   ```sh
   <skill_dir>/scripts/foureyes.py threads owner/repo 42
   <skill_dir>/scripts/foureyes.py diff owner/repo 42
   ```
   *(Using `foureyes.py` reads through the App installation token, avoiding
   failures when local `gh` CLI is logged into a different account/org. You may
   also inspect checked-out local code pinned to the verified `head` SHA for
   surrounding context.)*
4. **Prepare the review payload JSON** (e.g., via stdin or a temporary file):
   ```json
   {
     "commit_id": "<full-40-char-head-sha>",
     "event": "REQUEST_CHANGES",
     "body": "Concise summary of overall verdict and cross-cutting findings...",
     "comments": [
       {
         "path": "src/example.py",
         "line": 42,
         "side": "RIGHT",
         "body": "[high] Concrete failing scenario, root cause, and suggested fix..."
       }
     ]
   }
   ```
   - `commit_id` **must** be the full 40-character SHA verified in Step 2.
   - `event` must be one of:
     - `REQUEST_CHANGES` — blocking bugs, security flaws, data-loss risks, or broken invariants.
     - `APPROVE` — safe to merge; zero blocking issues.
     - `COMMENT` — informational notes or non-blocking suggestions without altering approval state.
   - For multi-line inline comments, include `"start_line": <int>` and `"start_side": "RIGHT"`.
   - Every inline `line` (and `start_line`) **must** fall inside a changed diff
     hunk for `path` (otherwise GitHub rejects the batch with `HTTP 422`); place
     findings about unchanged lines in the top-level `body`.
5. **Submit the review:**
   ```sh
   <skill_dir>/scripts/foureyes.py review owner/repo 42 /tmp/foureyes-review.json \
     --model "<Human-Readable Model Name>" --effort high
   ```
   *(Remove temporary payload files after posting, or pipe JSON via `-` on stdin.)*
6. **Confirm output and share URL:**
   Verify stdout prints `by=<slug>[bot]` and the expected `state`, then report
   the review `URL` to the user.

---

## Additional CLI Commands

- **Fetch PR metadata JSON (`title`, `state`, `draft`, `author`, `base`, `head_sha`):**
  ```sh
  <skill_dir>/scripts/foureyes.py get owner/repo 42
  ```
- **Reply to an existing inline review comment thread:**
  ```sh
  <skill_dir>/scripts/foureyes.py reply owner/repo 42 <root_comment_id> /tmp/reply.md \
    --model "<Human-Readable Model Name>" --effort high
  ```
- **Post a top-level PR conversation comment:**
  ```sh
  <skill_dir>/scripts/foureyes.py comment owner/repo 42 /tmp/comment.md \
    --model "<Human-Readable Model Name>" --effort high
  ```
- **Dismiss a prior `REQUEST_CHANGES` review submitted by your App:**
  ```sh
  <skill_dir>/scripts/foureyes.py dismiss owner/repo 42 <review_id> \
    --message "Addressed in follow-up commit"
  ```
