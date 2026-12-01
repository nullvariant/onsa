#!/usr/bin/env bash
# check-onsa-references.sh REPOSITORY EXPECTED_SHA [ROOT]
#
# Fails when a file of the repository at ROOT (default: the current directory) refers to the
# onsa repository REPOSITORY (owner/name, compared ignoring case) by anything but a full commit
# SHA with the version in a trailing comment. A tag or a branch can be moved; a SHA cannot.
#
# Two kinds of file are read, and the rules for them are not the same.
#
#   .github/workflows/*.y*ml and every action.y*ml of the repository (a composite action
#     anywhere, found with git ls-files, or with find outside a git work tree): every line
#     that names REPOSITORY must read `[uses:] <REPOSITORY>/<path>@<40 hex> # v<x.y.z>`. Comment
#     lines are not read.
#   .pre-commit-config.yaml: here the name is not a reference to be pinned on its own line, the
#     entry is. A `- repo:` line (or a one-line flow entry `- {repo: ..., rev: ...}`) that names
#     REPOSITORY opens the onsa entry; the `rev` lines inside it, which do not name REPOSITORY,
#     must read `rev: <40 hex> # frozen: v<x.y.z>` (quotes around the SHA are allowed, none around
#     the key, no space before the colon) and equal EXPECTED_SHA, and the entry needs one. The
#     entry ends at the next list item at its depth or a shallower one, whatever that item
#     starts with. Comment lines are not read.
#
# This check catches the common mistakes: a tag, a branch, a missing rev, a mistyped or another
# SHA. It reads the text of each line and does not parse YAML (no YAML parser is assumed to be
# installed), and it does not try to stop a deliberate evasion by YAML spelling (an alias, an
# anchor, a tag on a key, a quoted key, a name written with escapes such as `\x61`, a flow mapping
# that spans lines): those are not judged. What it does fail on, beyond the rules above: in a
# workflow or an action, any line that names REPOSITORY without the pinned form (so a `uses:` over
# several lines is caught too); in .pre-commit-config.yaml, a line that names REPOSITORY and is
# neither a `- repo:` line nor a one-line flow entry (a `repo:` that follows its `rev:`, say),
# because which rev belongs to it cannot be told from the lines, and a merge key (`<<:`) inside
# the onsa entry.
#
# EXPECTED_SHA is the onsa commit the running workflow was pinned to (job.workflow_sha). Every
# reference to onsa's secret-scan.yml must carry that same SHA. That catches a mistyped SHA;
# it does not defend against a caller that pins a commit of its choosing.
set -euo pipefail

# shellcheck source=scan-support.sh
# The directory of this script, with builtins only (a scan with no dirname still reaches its checks).
script_source=${BASH_SOURCE[0]}
case "$script_source" in
  */*) script_directory="$(cd "${script_source%/*}" && pwd)" ;;
  *) script_directory="$(pwd)" ;;
esac
source "${script_directory}/scan-support.sh"

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  echo "usage: check-onsa-references.sh REPOSITORY EXPECTED_SHA [ROOT]" >&2
  exit "$EXIT_REFUSED"
fi
onsa_repository=$1
expected_onsa_sha=$2
root=${3:-.}

if ! printf '%s' "$onsa_repository" | grep -qE '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
  print_error "not an owner/name repository: '$(escape_for_log "$onsa_repository")'"
  exit "$EXIT_REFUSED"
fi
if ! printf '%s' "$expected_onsa_sha" | grep -qE '^[0-9a-f]{40}$'; then
  print_error "not a full commit SHA: '$(escape_for_log "$expected_onsa_sha")'"
  exit "$EXIT_REFUSED"
fi

# The repository name as a regular expression: dots are literal.
onsa_repository_pattern="$(printf '%s' "$onsa_repository" | sed 's/[.]/[.]/g')"
version_comment_pattern='v[0-9]+[.][0-9]+[.][0-9]+[^[:space:]]*'
pinned_reference_pattern="^[[:space:]-]*(uses:[[:space:]]*)?[\"']?${onsa_repository_pattern}/[^@[:space:]\"']+@([0-9a-f]{40})[\"']?[[:space:]]+#[[:space:]]*${version_comment_pattern}[[:space:]]*\$"
frozen_comment_pattern="#[[:space:]]*frozen:[[:space:]]*${version_comment_pattern}[[:space:]]*\$"
block_rev_pattern="^[[:space:]]*rev:[[:space:]]*[\"']?[0-9a-f]{40}[\"']?[[:space:]]+${frozen_comment_pattern}"
flow_entry_pattern="^[[:space:]]*-[[:space:]]*\{.*repo:.*\}"
flow_rev_pattern="rev:[[:space:]]*[\"']?[0-9a-f]{40}[\"']?.*\}[[:space:]]+${frozen_comment_pattern}"
block_repo_pattern='^[[:space:]]*-[[:space:]]*repo:'
block_rev_key_pattern='^[[:space:]]*(rev|"rev"|'"'"'rev'"'"')[[:space:]]*:'
list_item_pattern='^[[:space:]]*-([[:space:]]|$)'
merge_key_pattern='^[[:space:]]*<<[[:space:]]*:'
comment_pattern='^[[:space:]]*#'

work_directory="$(mktemp -d)"
trap 'rm -rf "$work_directory"' EXIT
violations=0

make_work_file() {
  mktemp "${work_directory}/file.XXXXXX"
}

report_violation() {
  local file=$1 line_number=$2 message=$3
  print_error "$(escape_for_log "$file"):${line_number}: ${message}"
  violations=$((violations + 1))
}

check_workflow_file() {
  local file=$1 line_number text found_sha mentions_file
  mentions_file="$(make_work_file)"
  grep_into_file "$mentions_file" -inE "$onsa_repository_pattern" "$file" || { print_error "cannot read $(escape_for_log "$file")"; exit "$EXIT_REFUSED"; }
  while IFS= read -r numbered_line; do
    line_number="${numbered_line%%:*}"
    text="${numbered_line#*:}"
    if grep_text "$text" -E "$comment_pattern"; then
      continue
    fi
    if ! grep_text "$text" -E "$pinned_reference_pattern"; then
      report_violation "$file" "$line_number" "a reference to ${onsa_repository} must be '@<40-hex-sha> # v<version>'"
      continue
    fi
    found_sha="$(printf '%s\n' "$text" | sed -E 's/^.*@([0-9a-f]{40}).*$/\1/')"
    case "$text" in
      *"/.github/workflows/secret-scan.yml@"*)
        if [ "$found_sha" != "$expected_onsa_sha" ]; then
          report_violation "$file" "$line_number" "secret-scan.yml is pinned to ${found_sha} but this run uses ${expected_onsa_sha}"
        fi
        ;;
    esac
  done < "$mentions_file"
}

# check_rev_sha FILE LINE_NUMBER LINE: a rev line (block style) or a flow-style entry.
check_rev_sha() {
  local file=$1 line_number=$2 line=$3 found_sha
  found_sha="$(printf '%s\n' "$line" | grep -oE '[0-9a-f]{40}')"
  if [ "$found_sha" != "$expected_onsa_sha" ]; then
    report_violation "$file" "$line_number" "rev is ${found_sha} but this run uses ${expected_onsa_sha}"
  fi
}

# check_pre_commit_config FILE: the entries of a pre-commit config that name the onsa repository.
# An entry opens with a `- repo:` line (or is a one-line flow entry) and goes on until the next list
# item at the same depth or a shallower one, whatever that item starts with. Inside the onsa entry
# the `rev` key is any line that spells it as YAML allows (`rev:`, `rev :`, `"rev":`, `'rev' :`), and
# each such line must be the pinned form; the entry needs one. A merge key (`<<:`) inside it hides
# where the rev comes from, so it fails too.
check_pre_commit_config() {
  local file=$1 line number=0 in_onsa_repository=0 rev_seen=0 onsa_repository_line=0
  local onsa_entry_indent=0 leading indent
  while IFS= read -r line || [ -n "$line" ]; do
    number=$((number + 1))
    leading="${line%%[![:space:]]*}"
    indent=${#leading}
    # A list item at the depth of the onsa entry or a shallower one ends that entry.
    if [ "$in_onsa_repository" -eq 1 ] && [ "$indent" -le "$onsa_entry_indent" ] && grep_text "$line" -E "$list_item_pattern"; then
      if [ "$rev_seen" -eq 0 ]; then
        report_violation "$file" "$onsa_repository_line" "the onsa repository has no rev"
      fi
      in_onsa_repository=0
      rev_seen=0
    fi
    if grep_text "$line" -E "$flow_entry_pattern"; then
      if grep_text "$line" -iE "$onsa_repository_pattern"; then
        if grep_text "$line" -E "$flow_rev_pattern"; then
          check_rev_sha "$file" "$number" "$line"
        else
          report_violation "$file" "$number" "rev must be \"<40-hex-sha>\" in the entry, followed by \"# frozen: v<version>\" after its closing brace"
        fi
      fi
    elif grep_text "$line" -E "$block_repo_pattern"; then
      in_onsa_repository=0
      rev_seen=0
      if grep_text "$line" -iE "$onsa_repository_pattern"; then
        in_onsa_repository=1
        onsa_repository_line=$number
        onsa_entry_indent=$indent
      fi
    elif [ "$in_onsa_repository" -eq 1 ] && grep_text "$line" -E "$block_rev_key_pattern"; then
      rev_seen=1
      if grep_text "$line" -E "$block_rev_pattern"; then
        check_rev_sha "$file" "$number" "$line"
      else
        report_violation "$file" "$number" "rev must be \"<40-hex-sha> # frozen: v<version>\", spelled as \`rev: ...\`"
      fi
    elif [ "$in_onsa_repository" -eq 1 ] && grep_text "$line" -E "$merge_key_pattern"; then
      report_violation "$file" "$number" "a merge key in the onsa entry hides where its rev comes from"
    elif grep_text "$line" -iE "$onsa_repository_pattern" && ! grep_text "$line" -E "$comment_pattern"; then
      # The name is on a line that opens no entry (`rev:` before `repo:`, a `repo:` that is not
      # the first key of its entry): which rev belongs to it cannot be told from the lines.
      report_violation "$file" "$number" "a line that names ${onsa_repository} must be a '- repo:' line or a one-line flow entry, so that its rev can be found"
    fi
  done < "$file"
  if [ "$in_onsa_repository" -eq 1 ] && [ "$rev_seen" -eq 0 ]; then
    report_violation "$file" "$onsa_repository_line" "the onsa repository has no rev"
  fi
}

# list_files_to_check OUTPUT_FILE: the workflows, and every composite action of the repository.
list_files_to_check() {
  local output_file=$1
  (
    cd "$root"
    if [ -d .github/workflows ]; then
      find .github/workflows -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) -print
    fi
    if git rev-parse --is-inside-work-tree > /dev/null 2>&1; then
      git ls-files 'action.yml' 'action.yaml' '*/action.yml' '*/action.yaml'
    else
      find . -path ./.git -prune -o -type f \( -name 'action.yml' -o -name 'action.yaml' \) -print | sed 's#^\./##'
    fi
  ) | sort -u > "$output_file"
}

files_file="$(make_work_file)"
list_files_to_check "$files_file" || { print_error "cannot list the files of ${root}"; exit "$EXIT_REFUSED"; }
while IFS= read -r file; do
  [ -n "$file" ] || continue
  check_workflow_file "${root}/${file}"
done < "$files_file"

if [ -f "${root}/.pre-commit-config.yaml" ]; then
  check_pre_commit_config "${root}/.pre-commit-config.yaml"
fi

if [ "$violations" -gt 0 ]; then
  print_error "${violations} reference(s) to ${onsa_repository} are not pinned as required"
  exit "$EXIT_FINDINGS"
fi

echo "Every reference to ${onsa_repository} is pinned by full commit SHA"
