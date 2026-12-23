#!/usr/bin/env bash
# Runs `rowtrap ci-gate` when a coding agent finishes a turn, and sends any finding back to it.
#
#   agent-hook.sh <test command...>        for example: agent-hook.sh pytest -q
#
# Works as a Claude Code `Stop` hook and as a Cursor `stop` hook. Setup: docs/AGENTS.md.
# Optional environment variables:
#   ROWTRAP_UPSTREAM           PostgreSQL host:port the tests use, if not rowtrap's own default
#   ROWTRAP_BLOCK_UNSAFE_DDL=1 also check migration locks, when the command runs migrations
#   ROWTRAP_BASELINE           file of known findings to ignore, absolute or from the repository
#                              root. If not set, .rowtrap-baseline.json in the root is used if it
#                              exists. Either one must be committed, so the agent can't edit it.
#
# Needs rowtrap, git, jq and bash 3.2+. The test command runs from the repository root, exactly as
# given, never through `eval`.
set -u

# Rowtrap was called STRIDE before v1.4.0. The old settings and file name still work.
ROWTRAP_UPSTREAM="${ROWTRAP_UPSTREAM:-${STRIDE_UPSTREAM:-}}"
ROWTRAP_BLOCK_UNSAFE_DDL="${ROWTRAP_BLOCK_UNSAFE_DDL:-${STRIDE_BLOCK_UNSAFE_DDL:-}}"
ROWTRAP_BASELINE="${ROWTRAP_BASELINE:-${STRIDE_BASELINE:-}}"

INSTALL="https://github.com/rossbuckley/rowtrap#run-it-locally-or-in-other-ci"

# Files worth a run: SQL and schema files, plus source files that look like database code by name
# or by content.
SQL_FILES='\.(sql|prisma|graphql|gql)$'
CODE_FILES='\.(py|rb|erb|js|jsx|mjs|cjs|ts|tsx|go|rs|java|kt|scala|php|cs|ex|exs)$'
DB_NAMES='(^|/)[^/]*(migrat|alembic|schema|model|entit|repositor|resolver|quer|serializer|controller|view|route|endpoint|handler|dao)[^/]*(/|\.[a-z]+$)'
DB_CONTENT='select[[:space:]].*from|insert[[:space:]]+into|delete[[:space:]]+from|\.objects\.|session\.(query|execute|scalar|get)|\.(query|execute|findmany|findall|findunique)\(|sqlalchemy|sqlmodel|django\.db|activerecord|applicationrecord|psycopg|asyncpg|knex|prisma|drizzle|typeorm|sequelize|gorm|sqlx|pgx|diesel|hibernate|entitymanager|ecto\.|createquerybuilder'

agent=claude
followups=0
top=
baseline=
rerun="re-run rowtrap ci-gate with your test command (do not invoke agent-hook.sh directly)"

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
  printf 'Rowtrap did not check this change. %s\n' "$1" >&2
  if [ "$agent" != cursor ]; then exit 1; fi
  if [ "$followups" -gt 0 ]; then allow; fi
  local message="Rowtrap did not check this change. $1 Tell the user, and do not claim the change was checked."
  # Without jq, the message is one of the fixed ones below. None has double quotes or backslashes.
  jq -cn --arg message "$message" '{followup_message: $message}' 2>/dev/null ||
    printf '{"followup_message":"%s"}\n' "$message"
  exit 0
}

need_jq() {
  command -v jq >/dev/null 2>&1 ||
    cannot_check "jq is not installed. Install it with 'brew install jq' or 'sudo apt-get install jq'."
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

# --- the baseline ----------------------------------------------------------------------------

# Is this file exactly what the last commit has? `git status` alone doesn't show files that are
# ignored, or hidden with `git update-index`, so compare the content as well.
committed() {
  local folder="${1%/*}/" name="${1##*/}" want status
  if [ ! -f "$1" ]; then return 1; fi
  want="$(git -C "$folder" rev-parse -q --verify "HEAD:./$name" 2>/dev/null)" || return 1
  status="$(git -C "$folder" --literal-pathspecs status --porcelain -- "$name" 2>/dev/null)" || return 1
  if [ -n "$status" ]; then return 1; fi
  # Git may convert line endings on checkout. Accept the file with or without that.
  [ "$(git -C "$folder" hash-object -- "$name" 2>/dev/null)" = "$want" ] ||
    [ "$(git -C "$folder" hash-object --no-filters -- "$name" 2>/dev/null)" = "$want" ]
}

# Sets `baseline` if there is one. An agent must not decide which findings are known, so a file that
# is missing or not committed stops the check here. It is never used, and never left out silently.
find_baseline() {
  if [ -n "${ROWTRAP_BASELINE:-}" ]; then
    case "$ROWTRAP_BASELINE" in
      /*) baseline="$ROWTRAP_BASELINE" ;;
      *) baseline="$PWD/$ROWTRAP_BASELINE" ;;
    esac
    if [ ! -e "$baseline" ]; then
      need_jq
      block "Rowtrap did not run: ROWTRAP_BASELINE is set, but there is no file at $baseline. If you moved or deleted it, put it back. If you did not, ask the user to correct ROWTRAP_BASELINE. Do not create the file yourself or run \`--write-baseline\`."
    fi
  elif [ -n "$top" ] && { [ -e .rowtrap-baseline.json ] || [ -L .rowtrap-baseline.json ]; }; then
    baseline="$PWD/.rowtrap-baseline.json"
  elif [ -n "$top" ] && { [ -e .stride-baseline.json ] || [ -L .stride-baseline.json ]; }; then
    baseline="$PWD/.stride-baseline.json"
  else
    return
  fi
  if ! committed "$baseline"; then
    need_jq
    block "Rowtrap did not run: the baseline file $baseline has changes that are not committed to git, or is not in git at all. Do not edit the baseline or run \`--write-baseline\` to silence a finding. If you changed or created this file, undo that, fix the query in the application code, then $rerun. If you did not, leave the file alone and ask the user to review and commit it."
  fi
}

# --- main ------------------------------------------------------------------------------------

# Both agents send their input at once. Started any other way, there may be nothing to read, ever.
first=
if [ ! -t 0 ]; then IFS= read -r -t 2 -n 1 -d '' first; fi
if [ -z "$first" ]; then
  cannot_check "agent-hook.sh is started by Claude Code or Cursor, and got no hook input. To check by hand, run: rowtrap ci-gate -- your test command"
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
  echo "Rowtrap did not check this change: 5 follow-ups already sent in this conversation." >&2
  allow
fi

if command -v jq >/dev/null 2>&1; then
  # Compare the output: `jq -e` in jq 1.6 also succeeds when there is no JSON at all.
  if [ "$(printf '%s' "$input" | jq -rs 'map(type) | join(" ")' 2>/dev/null)" != object ]; then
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
fi
# Before looking at what changed: the baseline may be the only file the agent edited.
find_baseline
if [ -n "$top" ] && ! database_code_changed; then allow; fi

need_jq
command -v rowtrap >/dev/null 2>&1 ||
  cannot_check "The rowtrap command was not found. Install it from $INSTALL and make sure it is on the PATH."
[ "$#" -gt 0 ] ||
  cannot_check "No test command is configured. Add it after the script name in the hook, for example: agent-hook.sh pytest -q"

work="$(mktemp -d "${TMPDIR:-/tmp}/rowtrap-agent.XXXXXX")" || cannot_check "Cannot create a temporary folder."
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
report="$work/report.json"

flags=(ci-gate --json-out "$report")
if [ -n "${ROWTRAP_UPSTREAM:-}" ]; then flags+=(--upstream "$ROWTRAP_UPSTREAM"); fi
if [ "${ROWTRAP_BLOCK_UNSAFE_DDL:-}" = 1 ]; then flags+=(--block-unsafe-ddl); fi
if [ -n "$baseline" ]; then
  flags+=(--baseline "$baseline")
  quoted="$(jq -rn --arg path "$baseline" '$path | if test("^[A-Za-z0-9_./-]+$") then . else @sh end')"
  rerun="re-run rowtrap ci-gate --baseline $quoted with your test command (do not invoke agent-hook.sh directly)"
fi

# Test output is discarded: it can hold anything, and the report has all the agent needs.
rowtrap "${flags[@]}" -- "$@" </dev/null >/dev/null 2>&1
code=$?

if ! jq -e '.exit_code' "$report" >/dev/null 2>&1; then
  if [ "$code" -eq 3 ]; then
    cannot_check "Rowtrap rejected the licence key. Local runs need none: unset ROWTRAP_LICENSE_KEY (and STRIDE_LICENSE_KEY)."
  fi
  if [ -n "$baseline" ]; then
    if ! rowtrap ci-gate --help 2>/dev/null </dev/null | grep -q -e '--baseline'; then
      cannot_check "This version of rowtrap does not support baselines. Update it to v1.2.0 or later: $INSTALL"
    fi
    if [ "$code" -eq 4 ]; then
      cannot_check "rowtrap exited 4 without a report. The baseline file $baseline may be invalid, or DATABASE_URL may not name one server (then set ROWTRAP_UPSTREAM). Run rowtrap ci-gate by hand to see why."
    fi
  fi
  cannot_check "rowtrap exited $code without a report. Run rowtrap ci-gate by hand to see why."
fi

tests="$(jq -r '.test_exit_code' "$report")"
if [ "$tests" != 0 ]; then
  cannot_check "The test command failed (exit $tests). Fix the tests, then $rerun."
fi
if [ "$(jq -r '.tap_bypassed' "$report")" = true ]; then
  block "Rowtrap saw 0 queries, so nothing was checked. This is not a pass. Export DATABASE_URL in the hook's environment, or pass DB_PORT=\$ROWTRAP_PORT to the app, then $rerun."
fi
case "$(jq -r '.exit_code' "$report")" in
  0) allow ;;
  2) ;;
  *) cannot_check "rowtrap exited $code. Run it by hand to see why." ;;
esac

block "$(jq -r --arg rerun "$rerun" '
  def clean: tostring | gsub("[[:cntrl:]]+"; " ") | if length > 600 then .[0:600] + "..." else . end;
  def more($n; $what): if $n > 5 then "  ...and \($n - 5) more \($what)" else empty end;
  .violating_chain_ranks as $bad
  | [.audit.chains[] | select(.rank as $r | $bad | index($r))] as $chains
  | "Rowtrap: \(.verdict | clean). Fix the cause in the code, then \($rerun) until it exits 0.",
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
    "Do not edit the baseline, run `--write-baseline`, raise limits, allow zero queries, or remove tests to make this pass."
' "$report")"
