# Rowtrap for coding agents

Coding agents write N+1 queries that pass every test. This page connects Rowtrap to your agent, so it sees the problem and fixes it before it tells you the work is done.

There are two parts. Use either one, or both:

- **The skill** teaches the agent when to run Rowtrap, how to read the result and how to fix it. It works in Claude Code, Cursor (Grok Build), Codex CLI and Gemini CLI.
- **The hook** runs Rowtrap by itself when the agent finishes, whether or not the agent remembered to. It works in Claude Code and Cursor.

**Local agent runs are free.** They need no licence key.

## Before you start

You need `rowtrap` on your `PATH`, plus `git`, `jq` and a local PostgreSQL that your tests use.

**Mac with Apple Silicon:** install the prebuilt binary. No Rust or cmake needed.

```bash
sudo mkdir -p /usr/local/bin && curl -fsSL https://github.com/rossbuckley/rowtrap/releases/download/v1.4.0/rowtrap-macos-arm64.tar.gz | sudo tar -xz -C /usr/local/bin
```

Before you run it, you can check that it was built by this repository's public workflow (needs the [GitHub CLI](https://cli.github.com), signed in):

```bash
gh attestation verify /usr/local/bin/rowtrap --repo rossbuckley/rowtrap
```

Use `curl` as shown, not a browser: macOS blocks unnotarised programs that a browser downloaded.

**Intel Mac, or building from source** (needs Rust, a C toolchain and cmake):

```bash
cargo install --locked --git https://github.com/rossbuckley/rowtrap --tag v1.4.0 rowtrap-cli
```

**x86-64 Linux:** [download the static binary](https://github.com/rossbuckley/rowtrap/releases/latest). Check who built it before you unpack it:

```bash
gh attestation verify rowtrap-linux-x86_64.tar.gz --repo rossbuckley/rowtrap
```

## 1. Install the skill

Run this in your project's root folder. It installs the skill for Claude Code and Cursor:

```bash
for d in .claude .cursor; do mkdir -p "$d/skills/rowtrap-gate" && curl -fsSL https://raw.githubusercontent.com/rossbuckley/rowtrap/main/skills/rowtrap-gate/SKILL.md -o "$d/skills/rowtrap-gate/SKILL.md"; done
```

Codex CLI and Gemini CLI both read `.agents/skills`:

```bash
mkdir -p .agents/skills/rowtrap-gate && curl -fsSL https://raw.githubusercontent.com/rossbuckley/rowtrap/main/skills/rowtrap-gate/SKILL.md -o .agents/skills/rowtrap-gate/SKILL.md
```

A skill is a set of instructions your agent will follow, so [read it](../skills/rowtrap-gate/SKILL.md) first. To fix the version, replace `main` in the URL with a commit SHA.

## 2. Install the hook

Download [the script](../scripts/agent-hook.sh) into your project:

```bash
mkdir -p scripts && curl -fsSL https://raw.githubusercontent.com/rossbuckley/rowtrap/main/scripts/agent-hook.sh -o scripts/agent-hook.sh && chmod +x scripts/agent-hook.sh
```

Then add **one** of the two configurations below. Replace `pytest -q` with your test command, and `DATABASE_URL` with your test database. If you already have the file, merge the `hooks` section into it.

### Claude Code

`.claude/settings.json`:

```json
{
  "env": {
    "DATABASE_URL": "postgresql://postgres:postgres@127.0.0.1:5432/app_test"
  },
  "hooks": {
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "\"$CLAUDE_PROJECT_DIR\"/scripts/agent-hook.sh pytest -q",
            "timeout": 600
          }
        ]
      }
    ]
  }
}
```

When Rowtrap finds a problem, the hook exits `2` and Claude keeps working with the findings. **It does this once per turn.** When Claude stops again, `stop_hook_active` is `true` and the hook lets it finish, so it can never trap Claude in a loop. The skill is what makes Claude re-run Rowtrap until it is clean.

### Cursor

`.cursor/hooks.json`:

```json
{
  "version": 1,
  "hooks": {
    "stop": [
      {
        "command": "env DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:5432/app_test scripts/agent-hook.sh pytest -q",
        "timeout": 600,
        "loop_limit": 5,
        "failClosed": true
      }
    ]
  }
}
```

A Cursor `stop` hook can't refuse to stop. It returns a `followup_message`, which Cursor sends to the agent as the next message. Rowtrap does that at most 5 times, which is Cursor's own default. Cursor counts them per conversation, so in a long one, start a new conversation if the hook goes quiet. `failClosed` covers a hook that crashes or times out. If the check could not run at all, for example because `rowtrap` is missing, the script says so in a follow-up instead of staying silent.

**Using both tools in one project?** Add only the Claude Code configuration. Cursor loads hooks from `.claude/settings.json` by default, so with both files your tests would run twice at the same time.

### Django, or any app that reads `DB_PORT`

Pass Rowtrap's port to the app:

```json
{ "command": "\"$CLAUDE_PROJECT_DIR\"/scripts/agent-hook.sh sh -c 'DB_PORT=$ROWTRAP_PORT python manage.py test'" }
```

## What the hook does

| Situation | Result |
|---|---|
| No database code changed, for example only `README.md` | Finishes at once. Doesn't run your tests |
| Database code changed, no problem found | Finishes |
| N+1, unbounded `SELECT` or migration lock | Sends the findings to the agent |
| The baseline file has uncommitted changes, is not in git, or is missing from the `ROWTRAP_BASELINE` path | Doesn't run your tests. Tells the agent to undo its change, or to ask you to commit the file |
| No query went through Rowtrap | Tells the agent that this is not a pass, and how to fix it |
| The tests fail, or `rowtrap`, `jq` or the test command is missing | Says that nothing was checked. Never reports a pass |

"Changed" means uncommitted files, new files, and commits you haven't pushed. A file counts as database code if it is a SQL or schema file, or a source file whose name or content looks like a model, query, resolver, route or migration.

The test command runs from the repository root. In a monorepo, change folder first: `sh -c 'cd services/api && pytest -q'`.

| Variable | Default | Purpose |
|---|---|---|
| `ROWTRAP_UPSTREAM` | `127.0.0.1:5432`, Rowtrap's own default | PostgreSQL `host:port` your tests use |
| `ROWTRAP_BLOCK_UNSAFE_DDL` | off | `1` also checks for dangerous migration locks. Use it only when the command runs migrations on a database that already has the old schema |
| `ROWTRAP_BASELINE` | `.rowtrap-baseline.json` in the repository root, if it exists | File of known problems to ignore: an absolute path, or one from the repository root |

## In a project with existing problems

Record them once in a [baseline](../README.md#already-have-problems), and the agent only hears about new ones. Do this yourself, not through the agent:

```bash
rowtrap ci-gate --write-baseline .rowtrap-baseline.json -- pytest -q
git add .rowtrap-baseline.json && git commit -m "Add Rowtrap baseline"
```

The hook picks up `.rowtrap-baseline.json` by itself. For another path, set `ROWTRAP_BASELINE`. Baselines need rowtrap v1.2.0 or later. With an older version, the hook says so and doesn't report a pass.

**The file must be committed.** The easiest way for an agent to silence a new N+1 is to add it to the baseline, so the hook refuses a baseline that differs from your last commit, even if it is the only file that changed.

**The hook can't tell who made a commit.** If your agent is allowed to commit, it could commit a changed baseline too. Review every change to the file in your pull requests, for example by adding it to `CODEOWNERS`.

## Try it by hand

```bash
echo '{"hook_event_name":"Stop","stop_hook_active":false}' | scripts/agent-hook.sh pytest -q; echo "exit $?"
```

`0` means clean or nothing to check, `2` means a problem was found, and `1` means the check could not run.

## Good to know

- **The hook runs your tests** each time the agent finishes a turn that touched database code. Point it at the tests that matter if the full suite is slow.
- **It is a safety net, not a guarantee.** An agent can edit its own hooks. Keep the [GitHub Action](../README.md#quick-start) in CI to enforce the result.
- **Privacy.** Rowtrap makes no outbound requests. The findings contain table and column names and the shape of the SQL, with values hidden, and they go to your agent, which sends them to its model provider. The hook discards your tests' output, and deletes its report when it ends.
- **Limits.** The [README](../README.md#limits) lists what Rowtrap doesn't catch.
- The hook formats follow the official docs for [Claude Code](https://code.claude.com/docs/en/hooks) and [Cursor](https://cursor.com/docs/hooks), checked in December 2026.
