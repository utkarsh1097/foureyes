<p align="center">
  <img src="assets/bot-avatar.png" width="96" alt="foureyes reviewer bot icon" />
</p>

# `foureyes` — Independent GitHub App PR Reviewer for Local Coding Agents

**Write with one subscription, review with another—enforcing the Four-Eyes Principle on pull requests from any local coding agent.**

`foureyes` is a portable, zero-dependency Agent Skill (`SKILL.md` + Python stdlib/`openssl` CLI) for **Claude Code**, **Codex**, **Gemini CLI / Antigravity**, and **Cursor**. Instead of posting AI reviews under your personal GitHub account via `gh pr review`, `foureyes` posts through a **user-owned GitHub App (`<app>[bot]`)**—drawing a hard line between **you + your coder harness** (the author) and **the reviewer seat** (`<app>[bot]`).

---

## Why `foureyes`?

- **Write with one subscription, review with another:** Author a PR in one harness (e.g., Claude Code) and review it from a second vendor's harness (e.g., Codex or Gemini)—or vice versa. You get genuine cross-model scrutiny, and reviews run on idle allowance from your second subscription instead of consuming your active coding quota. *(If you only carry one subscription, `foureyes` falls back cleanly to a fresh, unanchored subagent session of the same model.)*
- **Shift deep reviews onto included seat usage:** Full local-harness reviews (with repo execution, test reproduction, and multi-pass verification) use capacity already included in Pro, Max, Plus, and Team plans rather than per-review SaaS fees or per-token API bills. *(Savings apply to plans with included usage; usage-billed plans such as current [Claude Enterprise](https://claude.com/pricing) bill tokens at API rates.)*
- **Real `APPROVE` and `REQUEST_CHANGES` on your own PRs:** GitHub blocks `gh pr review --approve` and `--request-changes` under your personal account (`Pull request authors can't approve their own pull requests` / HTTP 422). A dedicated GitHub App is a distinct actor on GitHub with real review states.
- **Clean PR timelines with mandatory model attribution:** AI feedback never masquerades as your personal comments. Every review, reply, and comment automatically ends with an attribution footer:
  > `_Reviewed by: Claude Opus 5.5 (effort: high)_`
- **Zero dependencies, 100% user-owned keys:** Single Python script (Python 3.9+ on macOS, Python 3.11+ tested on Linux/macOS CI) using only the standard library + `openssl`. No `pip install`, no Docker container, no hosted backend, and no shared keys.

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
mkdir -p ~/.claude/skills ~/.codex/skills ~/.gemini/skills

# Symlink into whichever coding agent(s) you use:
ln -s ~/.local/share/foureyes/skills/foureyes ~/.claude/skills/foureyes
ln -s ~/.local/share/foureyes/skills/foureyes ~/.codex/skills/foureyes
ln -s ~/.local/share/foureyes/skills/foureyes ~/.gemini/skills/foureyes
```
</details>

### 2. Create (or connect) your GitHub App

Run the interactive setup directly:

```bash
~/.agents/skills/foureyes/scripts/foureyes.py setup
```
*(If you installed via manual symlink, run `foureyes.py` from that path instead.)*

`setup` prompts you to choose between:
1. **Create a new GitHub App (2 browser clicks, default):**
   - Opens GitHub's **New GitHub App** confirmation page via a local capability URL with least-privilege permissions pre-filled (`pull_requests: write`, `contents: read`, `issues: read`, `metadata: read`, webhooks disabled).
   - GitHub requires every App name on `github.com` to be globally unique—pick any unused name.
   - Saves `private-key.pem` and `config.env` under `~/.config/foureyes/` with strict `0600` permissions and gives you a 1-click **Install App on Repositories** button.
   - *Optional bot icon:* Upload [`assets/bot-avatar.png`](./assets/bot-avatar.png) under your GitHub App's **Settings -> Display information -> Upload a logo** (GitHub's App Manifest API doesn't upload logos automatically) so `<app>[bot]` reviews stand out visually from personal comments.
2. **Connect an existing GitHub App on a new device (`--existing`):**
   - GitHub supports up to 25 per-device private keys on a single App (`https://github.com/settings/apps/<your-app>` -> **Generate a private key**).
   - Select option `[2]` interactively, or pass flags directly:
     ```bash
     ~/.agents/skills/foureyes/scripts/foureyes.py setup --existing \
       --app-id <client-id-or-app-id> --key ~/Downloads/your-app.private-key.pem
     ```
   - `foureyes` verifies the key against `GET /app`, stores a `0600` copy in `~/.config/foureyes/`, lists active installations, and reminds you to delete the unguarded copy in `~/Downloads`.

#### Using `foureyes` across multiple GitHub organizations
- **Default (`private` App):** By GitHub policy, a private GitHub App can only be installed on the single account (your personal account, or `--org <org>`) that owns it. You can maintain separate per-org private Apps in `~/.config/foureyes/` via `--org <org> --config ~/.config/foureyes/<org>.env` (each `<org>.env` automatically stores its own `<org>.private-key.pem`).
- **Single App across personal repos + multiple orgs (`--public`):** Pass `--public` when running `setup` (or switch your App to *Public* in GitHub App settings). One config will then dynamically resolve installations across your personal account and any organization where you install it via `GET /repos/{owner}/{repo}/installation`. *(Note: making a GitHub App public means other GitHub users could install the App metadata on their own repos, though only you hold `private-key.pem` and can mint tokens or post as the bot.)*

Verify your installation:

```bash
~/.agents/skills/foureyes/scripts/foureyes.py verify
~/.agents/skills/foureyes/scripts/foureyes.py verify owner/repo#42
```

---

## Running a Cross-Model PR Review & Fix Loop

1. **Author & open a PR** in your primary coding harness (e.g., Claude Code or Gemini).
2. **Independent Pass 1 review** — in a second agent harness (or fresh session), prompt:
   > *"Review `owner/repo#42` using `foureyes` and post the review."*
   - `foureyes` spawns a clean subagent (zero authoring bias), reads repository guidelines (`REVIEW.md`, `CLAUDE.md`, `AGENTS.md`) from the trusted **base branch**, fetches existing threads (with GraphQL `is_resolved` / `is_outdated` state) and the diff via the App token, verifies the 40-char `head` SHA has not moved, and posts an attributed `REQUEST_CHANGES` / `APPROVE` / `COMMENT` review as `<your-app>[bot]`.
3. **Iterate & fix** — back in your coder harness, address the inline `[bot]` findings, add regression tests, and push.
4. **Targeted Pass 2 verification** — ask the reviewer session to re-verify `owner/repo#42`. It audits the incremental `prev..HEAD` diff, confirms fixes, and submits `APPROVE`. *(After 2 passes or a major rewrite, `SKILL.md` resets to a fresh subagent reading `foureyes.py threads` first so context stays sharp.)*

> **Live example:** See [utkarsh1097/foureyes-demo#1](https://github.com/utkarsh1097/foureyes-demo/pull/1) for an end-to-end PR loop (`REQUEST_CHANGES` -> inline thread & `edit` -> fix commit -> `dismiss` -> `APPROVE`) posted by a `foureyes` GitHub App.

---

## CLI Reference & Harness Auto-Approval

`foureyes.py` is directly executable (`#!/usr/bin/env python3`, mode `0755`). Invoking the literal script path + subcommand lets harnesses like Antigravity, Claude Code, and Codex prefix-match per subcommand—**grant auto-approval only to default read-only commands (`verify`, `get`, `diff`, `threads`)**, avoid auto-approving commands that pass `--config` (place `--config <path>` before the subcommand when switching org profiles so it stays outside default prefix rules), and keep mutating commands (`review`, `reply`, `comment`, `edit`, `dismiss`, `setup`) user-approved:

```bash
# Create a new GitHub App (add --public for multi-org use) or connect an existing App on a new device
~/.agents/skills/foureyes/scripts/foureyes.py setup [--name my-reviewer] [--org my-org] [--public]
~/.agents/skills/foureyes/scripts/foureyes.py setup --existing --app-id <id> --key <path-to.pem>

# Read-only inspection (safe to auto-approve in your agent harness)
~/.agents/skills/foureyes/scripts/foureyes.py verify [owner/repo[#42]]
~/.agents/skills/foureyes/scripts/foureyes.py get owner/repo 42
~/.agents/skills/foureyes/scripts/foureyes.py diff owner/repo 42
~/.agents/skills/foureyes/scripts/foureyes.py threads owner/repo 42

# Write operations (keep gated by user confirmation)
~/.agents/skills/foureyes/scripts/foureyes.py review owner/repo 42 review.json \
  --model "Claude Opus 5.5" --effort high
~/.agents/skills/foureyes/scripts/foureyes.py reply owner/repo 42 <comment_id> reply.md \
  --model "Claude Opus 5.5" --effort high
~/.agents/skills/foureyes/scripts/foureyes.py comment owner/repo 42 note.md \
  --model "Claude Opus 5.5"

# Edit a prior bot comment (pass --kind issue for top-level PR comments)
~/.agents/skills/foureyes/scripts/foureyes.py edit owner/repo <comment_id> updated.md \
  --model "Claude Opus 5.5" --effort high

# Dismiss a prior CHANGES_REQUESTED review authored by this App
~/.agents/skills/foureyes/scripts/foureyes.py dismiss owner/repo 42 <review_id> \
  --message "Resolved in follow-up commit"
```

---

## Security, Branch Protection & Provider Terms

- **Least-privilege permissions & prompt-injection guardrails:** Your App requests only `pull_requests: write`, `contents: read`, `issues: read`, and `metadata: read` (it **cannot** push code, mutate workflows, or change repo settings). Credentials live outside repositories in `~/.config/foureyes/` (`0700` dir, `0600` files); pass `--strict-perms` to abort if permissions are ever widened. `SKILL.md` treats PR diffs/comments/head files strictly as untrusted data, reads review rules from the base branch, and requires explicit user consent before posting `APPROVE`.
- **GitHub Branch Protection & `CODEOWNERS`:**
  - Submitting `APPROVE` or `REQUEST_CHANGES` as `<app>[bot]` gives explicit review state tracking on PRs (including your own).
  - Because `foureyes` requests only **`contents: read`** (least privilege), GitHub does **not** count its `APPROVE` toward branch-protection *"Require approving reviews"* (`reviewDecision` remains `REVIEW_REQUIRED` until a reviewer with repository write access approves), and a `[bot]` cannot be listed in `CODEOWNERS`. Teams get clear `APPROVED` / `CHANGES_REQUESTED` states without risking accidental bypass of human peer-review gates. *(Whether `dismiss` is permitted on a protected branch depends on that branch's dismissal-actor restrictions.)*
- **Interactive local use vs. CI/CD subscriptions:** `foureyes` is designed for **human-triggered, interactive local reviews** inside your terminal. If you consider running agent subscriptions in headless CI, check your provider's specific rules:
  - **OpenAI:** Recommends [API keys for CI/CD and headless jobs](https://learn.chatgpt.com/docs/auth) rather than interactive subscription sign-in.
  - **Anthropic:** Supports personal/team subscription tokens (`claude setup-token`) in [Claude Code GitHub Actions](https://code.claude.com/docs/en/github-actions), while recommending API keys for secrets shared across repositories or org-wide automation.

---

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

[MIT](./LICENSE)
