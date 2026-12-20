# `foureyes` — Independent GitHub App PR Reviewer for Local Coding Agents

**Enforce the Four-Eyes Principle on pull requests using the local coding-agent subscriptions you already pay for.**

`foureyes` is a portable, zero-dependency Agent Skill (`SKILL.md` + Python stdlib/`openssl` CLI) for **Claude Code**, **Codex**, **Gemini CLI / Antigravity**, and **Cursor**. Instead of posting AI reviews under your personal GitHub account via `gh pr review`, `foureyes` posts through a **user-owned personal GitHub App (`<app>[bot]`)**—drawing a hard line between **you + your coder harness** (the author) and **the reviewer seat** (`<app>[bot]`).

---

## Why `foureyes`?

- **Real `APPROVE` and `REQUEST_CHANGES` on your own PRs:** GitHub blocks `gh pr review --approve` and `--request-changes` under your personal account (`Pull request authors can't approve their own pull requests` / HTTP 422). A dedicated GitHub App is a distinct actor on GitHub with real review states.
- **Cross-model review & iteration loops without per-seat SaaS or API bills:** Author a PR in Claude Code, then ask Codex or Gemini (in a clean session) to review, post inline `REQUEST_CHANGES`, verify your fix commit (`prev..HEAD`), and `APPROVE`—all on flat-rate CLI subscriptions you already have.
- **Clean PR timelines with mandatory model attribution:** AI feedback never masquerades as your personal comments. Every review, reply, and comment automatically carries an attribution footer:
  > `_Reviewed by: Claude Opus 4.6 (effort: high)_`
- **One config across personal repos and multiple organizations:** Dynamically resolves installation IDs per `owner/repo` (`GET /repos/{owner}/{repo}/installation`) and fetches diffs/threads via the App token—even when local `gh` CLI is logged into a different account.
- **Zero dependencies, 100% user-owned keys:** Single Python 3.9+ script using only the standard library + `openssl`. No `pip install`, no Docker container, no hosted backend, and no shared keys.

---

## Quickstart (2 Commands)

### 1. Install the skill

Using the [`skills`](https://skills.sh) CLI (installs globally across your local coding agents):

```bash
npx skills add utkarsh1097/foureyes -g
```

<details>
<summary><strong>Alternative: Manual clone / symlink (no Node required)</strong></summary>

```bash
git clone https://github.com/utkarsh1097/foureyes.git ~/.local/share/foureyes

# Symlink into whichever coding agent(s) you use:
ln -s ~/.local/share/foureyes/skills/foureyes ~/.claude/skills/foureyes
ln -s ~/.local/share/foureyes/skills/foureyes ~/.codex/skills/foureyes
ln -s ~/.local/share/foureyes/skills/foureyes ~/.gemini/skills/foureyes
```
</details>

### 2. Create your personal GitHub App (2 browser clicks)

Run the built-in GitHub App Manifest setup directly (the script ships `chmod +x` with a `#!/usr/bin/env python3` shebang so agent harnesses can prefix-match `<script> <subcommand>` for granular auto-approval):

```bash
~/.agents/skills/foureyes/scripts/foureyes.py setup
```
*(If you installed via manual symlink, run `foureyes.py` from that path instead.)*

What `setup` does locally:
1. Opens your browser to GitHub's **New GitHub App** confirmation page with least-privilege permissions pre-filled (`pull_requests: write`, `contents: read`, `issues: read`, `metadata: read`, webhooks disabled, private visibility).
   - *Note:* GitHub requires every App name on `github.com` to be globally unique—pick any unused name (e.g., `foureyes-yourhandle` or `team-foureyes`).
2. Receives the one-time localhost callback, saves `private-key.pem` and `config.env` under `~/.config/foureyes/` with strict `0600` permissions, and gives you a 1-click **Install App on Repositories** button.

Verify your installation:

```bash
~/.agents/skills/foureyes/scripts/foureyes.py verify
~/.agents/skills/foureyes/scripts/foureyes.py verify owner/repo#42
```

---

## Running a Cross-Model PR Review & Fix Loop

1. **Author & open a PR** in your primary coding harness (e.g., Claude Code or Gemini).
2. **Independent Pass 1 review** — in a separate agent harness (or fresh session), prompt:
   > *"Review `owner/repo#42` using `foureyes` and post the review."*
   - `foureyes` spawns a clean subagent (zero authoring bias), checks repo rules (`REVIEW.md`, `CLAUDE.md`, `AGENTS.md`), inspects existing threads + diff via the App token, pins the 40-char `head` SHA, and posts an attributed `REQUEST_CHANGES` / `APPROVE` / `COMMENT` review as `<your-app>[bot]`.
3. **Iterate & fix** — back in your coder harness, address the inline `[bot]` findings, add regression tests, and push.
4. **Targeted Pass 2 verification** — ask the reviewer session to re-verify `owner/repo#42`. It audits the incremental `prev..HEAD` diff, confirms fixes, and submits `APPROVE`. *(After 2 passes or a major rewrite, `SKILL.md` automatically resets to a fresh subagent reading `foureyes.py threads` first so context never rots.)*

---

## CLI Reference

`foureyes.py` is executable directly (`#!/usr/bin/env python3`, mode `0755`). Invoking the literal script path + subcommand (without `python3` or `$VAR` wrappers) lets coding agents like Antigravity, Claude Code, and Codex prefix-generalize command approvals per subcommand (`foureyes.py verify`, `foureyes.py diff`, `foureyes.py review`, etc.):

```bash
# Create your personal GitHub App via local Manifest callback
~/.agents/skills/foureyes/scripts/foureyes.py setup [--name my-reviewer] [--org my-org]

# Check App identity, installations, and optional PR head SHA
~/.agents/skills/foureyes/scripts/foureyes.py verify [owner/repo[#42]]

# Fetch PR metadata, unified diff, or grouped inline review threads (JSON)
~/.agents/skills/foureyes/scripts/foureyes.py get owner/repo 42
~/.agents/skills/foureyes/scripts/foureyes.py diff owner/repo 42
~/.agents/skills/foureyes/scripts/foureyes.py threads owner/repo 42

# Submit a review (APPROVE | REQUEST_CHANGES | COMMENT) with mandatory model attribution
~/.agents/skills/foureyes/scripts/foureyes.py review owner/repo 42 review.json \
  --model "Claude Opus 4.6" --effort high

# Reply to an inline thread or post a top-level PR comment
~/.agents/skills/foureyes/scripts/foureyes.py reply owner/repo 42 <comment_id> reply.md \
  --model "Claude Opus 4.6" --effort high
~/.agents/skills/foureyes/scripts/foureyes.py comment owner/repo 42 note.md \
  --model "Claude Opus 4.6"

# Dismiss a blocking REQUEST_CHANGES review previously posted by your App
~/.agents/skills/foureyes/scripts/foureyes.py dismiss owner/repo 42 <review_id> \
  --message "Resolved in follow-up commit"
```

---

## Security, Branch Protection & ToS Notes

- **Least-privilege permissions & `0600` local storage:** Your App only requests `pull_requests: write`, `contents: read`, `issues: read`, and `metadata: read` (it **cannot** push code, mutate workflows, or change repo settings). Credentials live outside repositories in `~/.config/foureyes/` (`0700` dir, `0600` files); pass `--strict-perms` to abort if permissions are ever widened.
- **GitHub Branch Protection & `CODEOWNERS`:**
  - Unlike `github-actions[bot]`, an `APPROVE` from a custom GitHub App with `pull_requests: write` **can count toward "Require approvals (1)"** on a PR you opened. Be mindful in shared team repos where human peer review is required by policy (org admins control App installation approval).
  - Conversely, a GitHub App `[bot]` cannot be listed in `CODEOWNERS`, so it will not satisfy *"Require review from Code Owners."*
  - If your App posts `REQUEST_CHANGES` on a protected branch, merge is blocked until the same App posts `APPROVE` or you run `foureyes.py dismiss`.
- **Interactive local use vs. headless CI (Model Provider ToS):** `foureyes` is designed for **human-triggered, interactive local reviews** inside your terminal. Do not wire personal consumer OAuth subscriptions (e.g., Claude Pro/Max or ChatGPT Plus/Pro) into unattended webhook/CI daemons—use commercial API keys for headless team CI automation.

---

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

[MIT](./LICENSE)
