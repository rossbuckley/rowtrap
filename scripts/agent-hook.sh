#!/usr/bin/env bash
# Runs `stride ci-gate` when a coding agent finishes a turn, and sends any finding back to it.
#
#   agent-hook.sh <test command...>        for example: agent-hook.sh pytest -q
#
# Works as a Claude Code `Stop` hook and as a Cursor `stop` hook. Setup: docs/AGENTS.md.
# Optional environment variables:
#   STRIDE_UPSTREAM            PostgreSQL host:port the tests use, if not stride's own default
#   STRIDE_BLOCK_UNSAFE_DDL=1  also check migration locks, when the command runs migrations
#
# Needs stride, git, jq and bash 3.2+. The test command runs from the repository root, exactly as
# given, never through `eval`.
set -u

INSTALL="https://github.com/rossbuckley/stride#run-it-locally-or-in-other-ci"

# Files worth a run: SQL and schema files, plus source files that look like database code by name
# or by content.
SQL_FILES='\.(sql|prisma|graphql|gql)$'
CODE_FILES='\.(py|rb|erb|js|jsx|mjs|cjs|ts|tsx|go|rs|java|kt|scala|php|cs|ex|exs)$'
DB_NAMES='(^|/)[^/]*(migrat|alembic|schema|model|entit|repositor|resolver|quer|serializer|controller|view|route|endpoint|handler|dao)[^/]*(/|\.[a-z]+$)'
DB_CONTENT='select[[:space:]].*from|insert[[:space:]]+into|delete[[:space:]]+from|\.objects\.|session\.(query|execute|scalar|get)|\.(query|execute|findmany|findall|findunique)\(|sqlalchemy|sqlmodel|django\.db|activerecord|applicationrecord|psycopg|asyncpg|knex|prisma|drizzle|typeorm|sequelize|gorm|sqlx|pgx|diesel|hibernate|entitymanager|ecto\.|createquerybuilder'

agent=claude
followups=0

# --- answers to the agent --------------------------------------------------------------------

allow() {
  # Cursor counts "no output" as a hook failure when failClosed is set.
  if [ "$agent" = cursor ]; then echo '{}'; fi
  exit 0
}

# The agent has something to fix: keep it working.
block() {
  if [ "$agent" = cursor ]; then
    jq -cn --arg message "$1" '{followup_message: $message}'
    exit 0
  fi
  printf '%s\n' "$1" >&2
  exit 2
}

# The check could not run. Never report that as a pass, and never loop on it: Claude Code shows
# exit 1 to the user and lets the turn end; Cursor gets the message once.
cannot_check() {
  printf 'STRIDE did not check this change. %s\n' "$1" >&2
  if [ "$agent" != cursor ]; then exit 1; fi
  if [ "$followups" -gt 0 ]; then allow; fi
  # Built without jq, which may be what is missing. No message here contains quotes or backslashes.
  printf '{"followup_message":"STRIDE did not check this change. %s Tell the user, and do not claim the change was checked."}\n' "$1"
  exit 0
}

# --- what changed ----------------------------------------------------------------------------

changed_files() {
  if git rev-parse -q --verify HEAD >/dev/null 2>&1; then
    git diff --name-only -z --no-ext-diff HEAD --
    # Commits the agent made but did not push.
    git diff --name-only -z --no-ext-diff '@{upstream}...HEAD' -- 2>/dev/null
    git ls-files -z --others --exclude-standard
  else
    git ls-files -z --cached --others --exclude-standard
  fi
}

matches() { printf '%s' "$1" | LC_ALL=C grep -qiE -e "$2"; }

database_code_changed() {
  local file
  while IFS= read -r -d '' file; do
    if matches "$file" "$SQL_FILES"; then return 0; fi
    if ! matches "$file" "$CODE_FILES"; then continue; fi
    if matches "$file" "$DB_NAMES"; then return 0; fi
    if [ -f "./$file" ] && LC_ALL=C grep -qiE -e "$DB_CONTENT" -- "./$file"; then return 0; fi
  done < <(changed_files)
  return 1
}

# --- main ------------------------------------------------------------------------------------

# Both agents send their input at once. Started any other way, there may be nothing to read, ever.
first=
if [ ! -t 0 ]; then IFS= read -r -t 2 -n 1 -d '' first; fi
if [ -z "$first" ]; then
  cannot_check "agent-hook.sh is started by Claude Code or Cursor, and got no hook input. To check by hand, run: stride ci-gate -- your test command"
fi
input="$first$(cat)"

# Cursor's payload has `loop_count`; Claude Code's has `stop_hook_active`.
if [[ "$input" =~ \"loop_count\"[[:space:]]*:[[:space:]]*([0-9]{1,6}) ]]; then
  agent=cursor
  followups="${BASH_REMATCH[1]}"
fi

# 5 is Cursor's documented default loop_limit. Enforce it here too, because Cursor sets no limit
# when it loads this hook from .claude/settings.json.
if [ "$followups" -ge 5 ]; then
  echo "STRIDE did not check this change: 5 follow-ups already sent in this conversation." >&2
  allow
fi

if command -v jq >/dev/null 2>&1; then
  if ! printf '%s' "$input" | jq -e 'type == "object"' >/dev/null 2>&1; then
    cannot_check "The hook input is not a JSON object."
  fi
  if [ "$agent" = cursor ]; then
    # An aborted or failed turn has nothing finished to check.
    if [ "$(printf '%s' "$input" | jq -r '.status // "completed"')" != completed ]; then allow; fi
  elif printf '%s' "$input" | jq -e '.stop_hook_active == true' >/dev/null 2>&1; then
    # Claude is already continuing because of a Stop hook. Blocking again could trap it.
    allow
  fi
fi

# Both agents start the hook inside the project, or inside the worktree the agent moved to.
# Without git there is no way to tell what changed, so check every time.
if top="$(git rev-parse --show-toplevel 2>/dev/null)"; then
  cd "$top" 2>/dev/null || cannot_check "Cannot open the repository root."
  if ! database_code_changed; then allow; fi
fi

command -v jq >/dev/null 2>&1 ||
  cannot_check "jq is not installed. Install it with 'brew install jq' or 'sudo apt-get install jq'."
command -v stride >/dev/null 2>&1 ||
  cannot_check "The stride command was not found. Install it from $INSTALL and make sure it is on the PATH."
[ "$#" -gt 0 ] ||
  cannot_check "No test command is configured. Add it after the script name in the hook, for example: agent-hook.sh pytest -q"

work="$(mktemp -d "${TMPDIR:-/tmp}/stride-agent.XXXXXX")" || cannot_check "Cannot create a temporary folder."
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
report="$work/report.json"

flags=(ci-gate --json-out "$report")
if [ -n "${STRIDE_UPSTREAM:-}" ]; then flags+=(--upstream "$STRIDE_UPSTREAM"); fi
if [ "${STRIDE_BLOCK_UNSAFE_DDL:-}" = 1 ]; then flags+=(--block-unsafe-ddl); fi

# Test output is discarded: it can hold anything, and the report has all the agent needs.
stride "${flags[@]}" -- "$@" </dev/null >/dev/null 2>&1
code=$?

if ! jq -e '.exit_code' "$report" >/dev/null 2>&1; then
  if [ "$code" -eq 3 ]; then
    cannot_check "STRIDE rejected the licence key. Local runs need none: unset STRIDE_LICENSE_KEY."
  fi
  cannot_check "stride exited $code without a report. Run stride ci-gate by hand to see why."
fi

tests="$(jq -r '.test_exit_code' "$report")"
if [ "$tests" != 0 ]; then
  cannot_check "The test command failed (exit $tests). Fix the tests, then re-run stride ci-gate with your test command (do not invoke agent-hook.sh directly)."
fi
if [ "$(jq -r '.tap_bypassed' "$report")" = true ]; then
  block "STRIDE saw 0 queries, so nothing was checked. This is not a pass. Export DATABASE_URL in the hook's environment, or pass DB_PORT=\$STRIDE_PORT to the app, then re-run stride ci-gate with your test command (do not invoke agent-hook.sh directly)."
fi
case "$(jq -r '.exit_code' "$report")" in
  0) allow ;;
  2) ;;
  *) cannot_check "stride exited $code. Run it by hand to see why." ;;
esac

block "$(jq -r '
  def clean: tostring | gsub("[[:cntrl:]]+"; " ") | if length > 600 then .[0:600] + "..." else . end;
  def more($n; $what): if $n > 5 then "  ...and \($n - 5) more \($what)" else empty end;
  .violating_chain_ranks as $bad
  | [.audit.chains[] | select(.rank as $r | $bad | index($r))] as $chains
  | "STRIDE: \(.verdict | clean). Fix the cause in the code, then re-run stride ci-gate with your test command (do not invoke agent-hook.sh directly) until it exits 0.",
    ($chains[:5][]
      | "- N+1 \(.join_key | clean): 1 parent query led to \(.observed_child_queries) child queries.",
        "    parent: \(.parent_sql | clean)",
        "    child:  \(.child_sql_example | clean)",
        "    fix: eager-load the relation, or fetch the children in one query."),
    more($chains | length; "N+1 chains"),
    (.safety.unbounded_selects[:5][]
      | "- Unbounded SELECT returned \(.max_rows) rows: \(.sql | clean)",
        "    fix: add a LIMIT and paginate, or stream with a cursor."),
    more(.safety.unbounded_selects_total; "unbounded SELECTs"),
    (.safety.unsafe_ddl[:5][]
      | "- Migration lock: \(.sql | clean)",
        "    risk: \(.lock_risk | clean)",
        "    fix: \(.fix | clean)"),
    more(.safety.unsafe_ddl_total; "migration statements"),
    "Do not raise limits, allow zero queries, or remove tests to make this pass."
' "$report")"
