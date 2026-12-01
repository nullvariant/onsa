#!/usr/bin/env bash
# Secret scan shared by the CI workflow (secret-scan.yml), the pre-push hook and the audit.
# One file on purpose: every function here serves one run of one scan, they share its state
# (the work directory, the registered texts, the flags), and a reader follows a scan top to bottom.
#
#   scan.sh ci-push --before SHA --after SHA --ref REF --default-branch NAME
#   scan.sh ci-pull-request --base SHA --head SHA --head-ref NAME
#   scan.sh pre-push            (reads the PRE_COMMIT_* variables that pre-commit sets)
#   scan.sh audit               (every commit of every ref)
#
# The rules are onsa's canonical configs/gitleaks/.gitleaks.toml, taken from the checkout
# this script lives in, never from the repository being scanned. Exit status: 0 clean,
# 1 a secret was found, 2 the scan refused to run or to pass: a missing or wrong tool, a
# range that cannot be resolved, a suppression file, content it cannot read, gitleaks unable
# to read git's output, any command that failed unexpectedly. A refusal is never a pass.
#
# What a plain `gitleaks git` run misses, and what this script does about it:
#   - Content git does not show in a diff (a `-diff` or `binary` attribute, a NUL byte,
#     a merge-only change): the git log gitleaks reads is run with --text and -m.
#   - Output shaped by a user's or repository's git settings or variables (colour,
#     `log.showRoot`, renames, notes, signatures, replace refs, grafts, config files): every
#     GIT_* variable is dropped and the settings that shape the output are pinned.
#   - Text outside any diff (commit messages, raw commit headers with author and
#     committer, changed file names, annotated tag objects, ref names): scanned on stdin.
#   - Commits gitleaks silently drops: every content-adding commit of a range is also scanned
#     alone, a range of more of them than the limit of limits.env is refused (the audit skips
#     the pass instead), and a scan that read 0 commits while content was added is refused.
#   - Suppression: `gitleaks:allow` comments are ignored (--ignore-gitleaks-allow), and a
#     `.gitleaksignore` file is refused, because gitleaks reads one from the scanned
#     repository's root (and, on stdin, from its working directory) and
#     --gitleaks-ignore-path cannot switch that off. gitleaks runs in an empty directory.
#   - UTF-16 and UTF-32 files (decoded and scanned). Archives and the pointers of Git LFS
#     (refused: their content is not in the diff, so it is not scanned).
#   - A gitleaks other than the pinned version, and any gitleaks warning that is not known
#     to be benign for it.
set -euo pipefail
set -o errtrace
# Bash older than 4.4 (macOS ships 3.2) has no inherit_errexit; command substitutions there
# do not stop the script on their own, which is why none is used inside a condition.
shopt -s inherit_errexit 2> /dev/null || true

# gitleaks reports internal errors with exit status 1 too, so findings get their own code.
readonly EXIT_GITLEAKS_FINDINGS=77
# Options for the `git log -p` gitleaks runs. --no-color / --root / --no-notes /
# --no-show-signature keep the output parseable whatever the user's git config says;
# --text and -m reveal `-diff` files, NUL files and merge-only content; --no-textconv stops a
# textconv driver of the repository from rewriting the diff. There is no --no-ext-diff: an
# external diff driver set with gitattributes needs --ext-diff for git log (git v2.50.1
# Documentation/diff-options.adoc), which neither gitleaks nor this scan passes (tests with
# diff.external and with a diff=<driver> attribute keep it so).
readonly GIT_LOG_OPTIONS='--no-color --root --no-notes --no-show-signature --text -m --no-textconv'
# The version lines a Git LFS pointer file can start with: git-lfs accepts exactly these three
# (git-lfs v3.8.1 lfs/pointer.go `v1Aliases`: the alpha, the pre-release and the public launch).
# Its decoder reads the blob only when it is under 1024 bytes (lfs/scanner.go BlobSizeCutoff) and
# trims white space as Go's bytes.TrimSpace does, Unicode white space included, before it reads the
# version line. LFS_POINTER_HEX_PREFIXES holds the hex of each, built once by prepare_lfs_pointer_prefixes.
readonly LFS_POINTER_VERSIONS='http://git-media.io/v/2
https://hawser.github.com/spec/v1
https://git-lfs.github.com/spec/v1'

# The directory of this script, with builtins only (a scan with no dirname still reaches its checks).
script_source=${BASH_SOURCE[0]}
case "$script_source" in
  */*) script_directory="$(cd "${script_source%/*}" && pwd)" ;;
  *) script_directory="$(pwd)" ;;
esac
# shellcheck source=scan-support.sh
source "${script_directory}/scan-support.sh"
onsa_root="$(cd "${script_directory}/../.." && pwd)"
readonly canonical_config="${onsa_root}/configs/gitleaks/.gitleaks.toml"

has_findings=0
# The patterns of the warnings of gitleaks that are benign, prepared once by main.
benign_warnings_file=""
work_directory=""
repository_root=""

# --- failure and output ----------------------------------------------------------------

refuse_scan() {
  print_error "$1"
  exit "$EXIT_REFUSED"
}

# Any command that fails and is not looked at ends the scan as a refusal, never as findings.
refuse_after_unexpected_failure() {
  print_error "the scan stopped at an unexpected failure (line $1 of ${BASH_SOURCE[0]##*/})"
  exit "$EXIT_REFUSED"
}
trap 'refuse_after_unexpected_failure "$LINENO"' ERR

report_finding() {
  print_error "$1"
  has_findings=1
}

clean_up() {
  if [ -n "$work_directory" ]; then
    rm -rf "$work_directory"
  fi
}
trap clean_up EXIT

# prepare_lfs_pointer_prefixes: LFS_POINTER_HEX_PREFIXES, once, after the programs it needs were
# found (main calls it after require_tools).
prepare_lfs_pointer_prefixes() {
  LFS_POINTER_HEX_PREFIXES="$(
    while IFS= read -r version; do
      printf 'version %s' "$version" | od -An -v -tx1 | tr -d ' \n'
      echo
    done <<< "$LFS_POINTER_VERSIONS"
  )"
  readonly LFS_POINTER_HEX_PREFIXES
  if [ "$(printf '%s\n' "$LFS_POINTER_HEX_PREFIXES" | awk '/^[0-9a-f]+$/ { count++ } END { print count + 0 }')" -ne 3 ]; then
    refuse_scan "cannot build the hex of the three Git LFS pointer versions"
  fi
}

# make_work_file: a new empty file in the work directory, its path on stdout. Every file has its
# own name, so a function that runs twice cannot overwrite what the first run prepared.
make_work_file() {
  mktemp "${work_directory}/file.XXXXXX" || refuse_scan "cannot create a temporary file"
}

# print_untrusted_output FILE: output of gitleaks may hold text from the scanned repository
# (author, file names, messages). On a runner it is printed between stop-commands markers, so
# it cannot write workflow commands.
print_untrusted_output() {
  local file=$1 token
  [ -s "$file" ] || return 0
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    printf '::stop-commands::%s\n' "$token"
    cat "$file"
    printf '::%s::\n' "$token"
  else
    cat "$file"
  fi
}

# --- environment -----------------------------------------------------------------------

pin_git_environment() {
  local name
  # Every GIT_* variable goes: each one can change what git shows (GIT_GRAFT_FILE hides the
  # parents of commits, GIT_EXTERNAL_DIFF and GIT_DIFF_OPTS rewrite diffs, GIT_DIR and
  # GIT_WORK_TREE choose another repository), and none is needed.
  for name in $(compgen -e); do
    case "$name" in
      GIT_*) unset "$name" ;;
    esac
  done
  # No user or system config file: only the repository's own config remains, and the settings
  # below override it.
  export GIT_CONFIG_GLOBAL=/dev/null
  export GIT_CONFIG_NOSYSTEM=1
  local settings=(
    color.ui=never
    color.diff=never
    core.quotePath=false
    log.showRoot=true
    log.decorate=no
    log.abbrevCommit=false
    i18n.logOutputEncoding=UTF-8
    diff.noprefix=false
    diff.mnemonicPrefix=false
    diff.relative=false
    diff.renames=false
    diff.srcPrefix=a/
    diff.dstPrefix=b/
    diff.suppressBlankEmpty=false
    format.pretty=medium
  )
  local index=0 setting
  for setting in "${settings[@]}"; do
    export "GIT_CONFIG_KEY_${index}=${setting%%=*}"
    export "GIT_CONFIG_VALUE_${index}=${setting#*=}"
    index=$((index + 1))
  done
  export GIT_CONFIG_COUNT="$index"
  # A replace ref could swap a leaking commit for an innocent one.
  export GIT_NO_REPLACE_OBJECTS=1
}

require_tools() {
  local tool
  # Every program the scan (and check-gitleaks-config-conformance.sh, which pre-push runs) starts;
  # the README lists the same ones, and a test holds the two lists together.
  for tool in git gitleaks perl env awk sed grep cmp od iconv tr sort wc cat rm mkdir mktemp; do
    command -v "$tool" > /dev/null 2>&1 || refuse_scan "${tool} is not installed (the secret scan needs it)"
  done
  # Either one hashes a file for the message of a config that is not a verbatim copy.
  command -v sha256sum > /dev/null 2>&1 || command -v shasum > /dev/null 2>&1 || refuse_scan "neither sha256sum nor shasum is installed (the secret scan needs one of them)"
  [ -f "$canonical_config" ] || refuse_scan "onsa's gitleaks config is missing at ${canonical_config}"
  local pinned installed
  pinned="$(read_pin GITLEAKS_VERSION)"
  [ -n "$pinned" ] || refuse_scan "no GITLEAKS_VERSION in gitleaks-pin.env"
  installed="$(gitleaks version 2> /dev/null)" || refuse_scan "'gitleaks version' failed"
  installed="${installed#v}"
  if ! printf '%s' "$installed" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$'; then
    refuse_scan "cannot tell the gitleaks version from its output"
  fi
  if [ "$installed" != "$pinned" ]; then
    refuse_scan "gitleaks ${installed} is on PATH but the secret scan is pinned to ${pinned} (install ${pinned})"
  fi
}

# --- git helpers -----------------------------------------------------------------------

# git_or_refuse ARGS...: runs git in the scanned repository; a failure refuses the scan, so a
# git error can never end as an empty result that passes. Never use it inside a condition
# (`[ "$(git_or_refuse ...)" = x ]`): the refusal would end only the command substitution.
git_or_refuse() {
  git -C "$repository_root" "$@" < /dev/null || refuse_scan "git $(escape_for_log "$*") failed"
}

is_commit() {
  git -C "$repository_root" rev-parse --verify --quiet "${1}^{commit}" > /dev/null 2>&1
}

# is_zero_sha VALUE: VALUE is all zeros (git's null object name), with no program that could fail.
is_zero_sha() {
  case "$1" in
    '' | *[!0]*) return 1 ;;
    *) return 0 ;;
  esac
}

# A SHA-256 repository has object names that this scan's checks (40 hex digits) do not fit.
require_sha1_object_format() {
  local config_file matches_file
  config_file="$(make_work_file)"
  matches_file="$(make_work_file)"
  git_or_refuse config --local --list > "$config_file"
  grep_into_file "$matches_file" -iE '^extensions\.objectformat=sha256$' "$config_file" || refuse_scan "cannot read the config of the repository"
  if [ -s "$matches_file" ]; then
    refuse_scan "the repository uses the SHA-256 object format, which this scan does not support (its object format is not checked here)"
  fi
}

# A blob or tree has no log to scan, so a ref pointing at one would pass unscanned.
require_commit_tip() {
  local tip=$1 final_type
  if is_commit "$tip"; then
    return 0
  fi
  if ! final_type="$(git -C "$repository_root" cat-file -t "${tip}^{}" 2> /dev/null)"; then
    refuse_scan "the object $(escape_for_log "$tip") is not in the repository (is the history fetched?)"
  fi
  refuse_scan "$(escape_for_log "$tip") is a ${final_type}, not a commit or a tag of a commit"
}

# gitleaks passes an unresolvable range as success, so every range is counted first.
count_range() {
  local count
  count="$(git -C "$repository_root" rev-list --count "$@" 2> /dev/null)" || refuse_scan "cannot resolve the range: $(escape_for_log "$*")"
  [ -n "$count" ] || refuse_scan "cannot resolve the range: $(escape_for_log "$*")"
  printf '%s' "$count"
}

# The list_* functions write a list to OUTPUT_FILE, their first argument, one entry per line.

# list_commits OUTPUT_FILE REV_ARGS...: the commits of a range.
list_commits() {
  local output_file=$1
  shift
  git_or_refuse rev-list "$@" > "$output_file"
}

# list_content_adding_commits OUTPUT_FILE REV_ARGS...: the commits of a range that add content
# (a line or a binary file). Empty commits, deletions and mode changes do not.
list_content_adding_commits() {
  local output_file=$1 numstat_file
  shift
  numstat_file="$(make_work_file)"
  git_or_refuse log -m --root --no-show-signature --text --no-textconv \
    --numstat --diff-filter=d --format=%H "$@" > "$numstat_file"
  awk -F'\t' '
    length($0) == 40 && $0 ~ /^[0-9a-f]+$/ { current = $0; next }
    NF >= 3 && $1 != "0" && !seen[current]++ { print current }
  ' "$numstat_file" > "$output_file"
}

# list_tree_paths OUTPUT_FILE TIP: every path of TIP's tree.
list_tree_paths() {
  local output_file=$1 raw_file
  raw_file="$(make_work_file)"
  git_or_refuse ls-tree -r --name-only -z "${2}^{tree}" > "$raw_file"
  tr '\0' '\n' < "$raw_file" > "$output_file"
}

# list_tracked_paths OUTPUT_FILE: every path of the index.
list_tracked_paths() {
  local output_file=$1 raw_file
  raw_file="$(make_work_file)"
  git_or_refuse ls-files -z > "$raw_file"
  tr '\0' '\n' < "$raw_file" > "$output_file"
}

# list_changed_blobs OUTPUT_FILE REV_ARGS...: the blobs the commits of a range add or change,
# including a change of type (a symlink that becomes a regular file), as they were left.
# A submodule is a commit, not a blob, and is left out.
list_changed_blobs() {
  local output_file=$1 raw_file
  shift
  raw_file="$(make_work_file)"
  git_or_refuse log -m --root --no-renames --raw --no-abbrev --diff-filter=AMT --format= "$@" > "$raw_file"
  # A raw line has five fields before the path (`:modes shas status`); a submodule is no blob.
  awk 'NF >= 5 && $2 != "160000" { print $4 }' "$raw_file" | sort -u > "$output_file"
}

# --- refusals that depend on the repository --------------------------------------------

# A `.gitleaksignore` suppresses findings by fingerprint, and gitleaks reads the one in the
# scanned repository's root whatever --gitleaks-ignore-path says.
require_no_suppression_files() {
  local pattern='(^|/)\.gitleaksignore$' paths_file matches_file tip
  matches_file="$(make_work_file)"
  paths_file="$(make_work_file)"
  if [ -e "${repository_root}/.gitleaksignore" ] || [ -L "${repository_root}/.gitleaksignore" ]; then
    refuse_scan ".gitleaksignore exists in the repository root: it suppresses findings, so the scan refuses to run. Delete it."
  fi
  list_tracked_paths "$paths_file"
  grep_into_file "$matches_file" -iE "$pattern" "$paths_file" || refuse_scan "cannot search the tracked paths"
  if [ -s "$matches_file" ]; then
    refuse_scan "a .gitleaksignore is tracked ('$(escape_for_log "$(sed -n '1p' "$matches_file")")'): it suppresses findings, so the scan refuses to run. Delete it."
  fi
  for tip in "$@"; do
    list_tree_paths "$paths_file" "$tip"
    grep_into_file "$matches_file" -iE "$pattern" "$paths_file" || refuse_scan "cannot search the paths of $(escape_for_log "$tip")"
    if [ -s "$matches_file" ]; then
      refuse_scan "a .gitleaksignore is tracked at $(escape_for_log "$tip") ('$(escape_for_log "$(sed -n '1p' "$matches_file")")'): it suppresses findings, so the scan refuses to run."
    fi
  done
}

# Git LFS keeps file content outside the repository: what a scan can read is a pointer. Files
# routed there by an attribute of the scanned tip are refused here; pointers themselves, whatever
# routed them, are refused by require_no_unscannable_blobs.
require_no_lfs_attributes() {
  local tip paths_file attributes_path attributes_paths_file attributes_file lfs_lines_file
  paths_file="$(make_work_file)"
  attributes_paths_file="$(make_work_file)"
  attributes_file="$(make_work_file)"
  lfs_lines_file="$(make_work_file)"
  for tip in "$@"; do
    list_tree_paths "$paths_file" "$tip"
    grep_into_file "$attributes_paths_file" -E '(^|/)\.gitattributes$' "$paths_file" || refuse_scan "cannot search the paths of $(escape_for_log "$tip")"
    while IFS= read -r attributes_path; do
      [ -n "$attributes_path" ] || continue
      git_or_refuse show "${tip}:${attributes_path}" > "$attributes_file"
      grep_into_file "$lfs_lines_file" -E 'filter=lfs' "$attributes_file" || refuse_scan "cannot read $(escape_for_log "$attributes_path")"
      if [ -s "$lfs_lines_file" ]; then
        refuse_scan "$(escape_for_log "$attributes_path") routes files through Git LFS: their content is not in the repository and cannot be scanned"
      fi
    done < "$attributes_paths_file"
  done
}

# --- gitleaks --------------------------------------------------------------------------

# run_gitleaks verbose|quiet STDERR_FILE ARGS...: sets run_has_findings to 1 when gitleaks reports
# findings. gitleaks runs in an empty directory (its stdin scan reads a .gitleaksignore of the
# working directory) and, but for a stdin scan, with nothing to read on stdin.
run_has_findings=0
run_gitleaks() {
  local verbosity=$1 stderr_file=$2
  shift 2
  local stdout_file code=0 empty_directory="${work_directory}/empty"
  stdout_file="$(make_work_file)"
  if [ "$1" = stdin ]; then
    (cd "$empty_directory" && gitleaks "$@" --no-banner --no-color --redact --ignore-gitleaks-allow \
      --exit-code "$EXIT_GITLEAKS_FINDINGS" \
      --gitleaks-ignore-path "$empty_directory" \
      --config "$canonical_config") > "$stdout_file" 2> "$stderr_file" || code=$?
  else
    (cd "$empty_directory" && gitleaks "$@" --no-banner --no-color --redact --ignore-gitleaks-allow \
      --exit-code "$EXIT_GITLEAKS_FINDINGS" \
      --gitleaks-ignore-path "$empty_directory" \
      --config "$canonical_config") < /dev/null > "$stdout_file" 2> "$stderr_file" || code=$?
  fi
  if [ "$verbosity" = verbose ]; then
    print_untrusted_output "$stdout_file"
    print_untrusted_output "$stderr_file" >&2
  fi
  case "$code" in
    0) run_has_findings=0 ;;
    "$EXIT_GITLEAKS_FINDINGS") run_has_findings=1 ;;
    *) refuse_scan "gitleaks failed with status ${code}" ;;
  esac
}

# require_trustworthy_run STDERR_FILE LABEL: gitleaks reports success on output it cannot parse
# and on content it skipped; its log shows both. Any error line is refused, and so is any
# warning but the benign ones listed in benign-gitleaks-warnings.txt.
require_trustworthy_run() {
  local stderr_file=$1 label=$2 line matches_file messages_file
  matches_file="$(make_work_file)"
  messages_file="$(make_work_file)"
  grep_into_file "$matches_file" -E '^[^ ]+ +ERR ' "$stderr_file" || refuse_scan "cannot read the log of gitleaks"
  if [ -s "$matches_file" ]; then
    line="$(sed -n '1p' "$matches_file")"
    refuse_scan "gitleaks logged an error while scanning ${label}, so the scan cannot be trusted: $(escape_for_log "$line")"
  fi
  sed -n 's/^[^ ][^ ]* *WRN  *//p' "$stderr_file" > "$messages_file"
  grep_into_file "$matches_file" -vxE -f "$benign_warnings_file" "$messages_file" || refuse_scan "cannot read the log of gitleaks"
  if [ -s "$matches_file" ]; then
    line="$(sed -n '1p' "$matches_file")"
    refuse_scan "gitleaks logged a warning that is not known to be benign while scanning ${label}, so content may have been skipped: $(escape_for_log "$line")"
  fi
}

# scan_git_log verbose|quiet CONTENT_ADDING_COUNT REV_ARGS...: scans the diffs of the commits REV_ARGS names,
# and refuses when gitleaks did not read them (it reports success on output it cannot parse).
# CONTENT_ADDING_COUNT is how many of those commits add content (a line or a binary file): gitleaks counts
# a commit as scanned only then, so 0 scanned with CONTENT_ADDING_COUNT above 0 is a failed read.
scan_git_log() {
  local verbosity=$1 content_adding_count=$2 arg stderr_file scanned
  shift 2
  for arg in "$@"; do
    case "$arg" in
      *[[:space:]]*) refuse_scan "a range argument contains whitespace and cannot be passed to gitleaks: '$(escape_for_log "$arg")'" ;;
    esac
  done
  stderr_file="$(make_work_file)"
  if [ "$verbosity" = verbose ]; then
    run_gitleaks verbose "$stderr_file" git --verbose --log-opts "$* ${GIT_LOG_OPTIONS}" "$repository_root"
  else
    run_gitleaks quiet "$stderr_file" git --log-opts "$* ${GIT_LOG_OPTIONS}" "$repository_root"
  fi
  require_trustworthy_run "$stderr_file" "the commits of $(escape_for_log "$*")"
  scanned="$(sed -n 's/.* \([0-9][0-9]*\) commits scanned.*/\1/p' "$stderr_file" | sed -n '$p')"
  [ -n "$scanned" ] || refuse_scan "cannot read how many commits gitleaks scanned, so the scan cannot be trusted"
  if [ "$scanned" -eq 0 ] && [ "$content_adding_count" -gt 0 ]; then
    refuse_scan "gitleaks scanned 0 commits although '$(escape_for_log "$*")' adds content: it could not read git's output (check git settings, warnings and file names)"
  fi
}

# run_text_scan LABEL FILE: scans one prepared text file on stdin and sets run_has_findings. A
# non-empty file must show up as scanned bytes.
run_text_scan() {
  local label=$1 file=$2 stderr_file bytes
  stderr_file="$(make_work_file)"
  run_gitleaks quiet "$stderr_file" stdin < "$file"
  require_trustworthy_run "$stderr_file" "$label"
  bytes="$(sed -n 's/.*scanned ~\([0-9][0-9]*\) bytes.*/\1/p' "$stderr_file" | sed -n '1p')"
  if [ -z "$bytes" ] || [ "$bytes" -eq 0 ]; then
    refuse_scan "gitleaks scanned no bytes of ${label}, so the scan cannot be trusted"
  fi
}

# The texts outside the diffs (commit objects, file names, decoded files, tag objects, ref names)
# are registered as they are prepared and scanned together, in one gitleaks run at the end by
# scan_registered_texts. Only when that run reports findings is each text scanned alone, to name
# where the finding is. A function named register_* scans nothing: a text that is prepared but
# not registered is never scanned.
registered_labels=()
registered_files=()
registered_commit_lists=()

# register_text LABEL FILE [COMMIT_LIST_FILE]: COMMIT_LIST_FILE lists the commits whose objects
# FILE holds, so that a finding can be traced to a commit.
register_text() {
  registered_labels+=("$1")
  registered_files+=("$2")
  registered_commit_lists+=("${3:-}")
}

# report_commits_with_findings COMMIT_LIST_FILE: scans each commit object alone and names the
# commits that hold a finding.
report_commits_with_findings() {
  local sha commit_object_file
  commit_object_file="$(make_work_file)"
  while IFS= read -r sha; do
    git_or_refuse cat-file commit "$sha" > "$commit_object_file"
    run_text_scan "commit ${sha:0:12} (message or header)" "$commit_object_file"
    if [ "$run_has_findings" -eq 1 ]; then
      report_finding "commit ${sha:0:12} (message or header): suspected secret"
    fi
  done < "$1"
}

scan_registered_texts() {
  local combined_file index file reported=0
  combined_file="$(make_work_file)"
  for file in ${registered_files[@]+"${registered_files[@]}"}; do
    if [ -s "$file" ]; then
      cat "$file" >> "$combined_file"
      printf '\n\n' >> "$combined_file"
    fi
  done
  [ -s "$combined_file" ] || return 0
  run_text_scan "the texts outside the diffs" "$combined_file"
  [ "$run_has_findings" -eq 1 ] || return 0
  has_findings=1
  for ((index = 0; index < ${#registered_files[@]}; index++)); do
    [ -s "${registered_files[$index]}" ] || continue
    run_text_scan "${registered_labels[$index]}" "${registered_files[$index]}"
    if [ "$run_has_findings" -eq 1 ]; then
      report_finding "${registered_labels[$index]}: suspected secret"
      reported=1
      if [ -n "${registered_commit_lists[$index]}" ]; then
        report_commits_with_findings "${registered_commit_lists[$index]}"
      fi
    fi
  done
  if [ "$reported" -eq 0 ]; then
    report_finding "the texts outside the diffs: suspected secret"
  fi
}

# A file whose name ends in a backslash makes gitleaks skip that file's content (git quotes
# the name and gitleaks misreads the header), so such a name cannot be scanned.
require_file_names_gitleaks_can_read() {
  local matches_file
  matches_file="$(make_work_file)"
  grep_into_file "$matches_file" -E '\\$' "$1" || refuse_scan "cannot search the changed file names"
  if [ -s "$matches_file" ]; then
    refuse_scan "a changed file name ends with a backslash: gitleaks cannot scan that file's content, so rename it"
  fi
}

# --- the range of a scan ---------------------------------------------------------------

# What a range of more content-adding commits than the limit of limits.env does. A push, a pull
# request and pre-push are gates and refuse it: the per-commit pass cannot run, and the range
# could not be verified. The audit is not a gate and skips the pass with a warning.
per_commit_overflow=refuse

# The range prepare_range prepared, for scan_range and the checks between the two.
range_args=()
range_count=0
range_content_adding_count=0
range_commits_file=""
range_content_adding_commits_file=""
range_commit_objects_file=""

# read_limit: PER_COMMIT_PASS_MAX_CONTENT_COMMITS of limits.env, which must be a number.
read_limit() {
  local limit
  limit="$(read_setting "${script_directory}/limits.env" PER_COMMIT_PASS_MAX_CONTENT_COMMITS)"
  if ! printf '%s' "$limit" | grep -qE '^[0-9]+$'; then
    refuse_scan "the limit PER_COMMIT_PASS_MAX_CONTENT_COMMITS of limits.env is not a number ('$(escape_for_log "$limit")'), so the limit cannot be applied"
  fi
  printf '%s' "$limit"
}

# prepare_range REV_ARGS...: counts the range, applies the limit (a gate refuses a range of too
# many content-adding commits before anything else is read), and writes the raw commit objects
# once, for the checks and the scan that follow.
prepare_range() {
  local limit sha
  range_args=("$@")
  range_commits_file="$(make_work_file)"
  range_content_adding_commits_file="$(make_work_file)"
  range_commit_objects_file="$(make_work_file)"
  range_count="$(count_range "$@")"
  printf 'Scan range: %s (%s commits)\n' "$*" "$range_count"
  range_content_adding_count=0
  if [ "$range_count" -eq 0 ]; then
    return 0
  fi
  list_commits "$range_commits_file" "$@"
  list_content_adding_commits "$range_content_adding_commits_file" "$@"
  range_content_adding_count="$(wc -l < "$range_content_adding_commits_file" | tr -d ' ')"
  limit="$(read_limit)"
  if [ "$range_content_adding_count" -gt "$limit" ] && [ "$per_commit_overflow" = refuse ]; then
    refuse_scan "${range_content_adding_count} commits of '$(escape_for_log "$*")' add content, more than the limit of ${limit} (limits.env): the check of each commit alone cannot run within a CI job's budget, and nothing may bypass it, so this cannot be verified. Squash the content-adding commits down to at most ${limit}, or split the work into pull requests of at most ${limit} content-adding commits merged in order (when they are squash-merged, put each next one on the new default branch with `git rebase --onto <default branch> <tip of the previous pull request>`; a direct push in batches works only where direct pushes to the default branch are allowed)."
  fi
  while IFS= read -r sha; do
    git_or_refuse cat-file commit "$sha" >> "$range_commit_objects_file"
    printf '\n\n' >> "$range_commit_objects_file"
  done < "$range_commits_file"
}

# register_texts_outside_the_diffs: registers the commit objects and the changed file names of
# the prepared range.
register_texts_outside_the_diffs() {
  local names_file raw_file
  names_file="$(make_work_file)"
  raw_file="$(make_work_file)"
  git_or_refuse log -z -m --root --no-renames --no-show-signature --name-only --format= "${range_args[@]}" > "$raw_file"
  tr '\0' '\n' < "$raw_file" | awk 'NF && !seen[$0]++' > "$names_file"
  require_file_names_gitleaks_can_read "$names_file"
  register_text "the commit objects of $(escape_for_log "${range_args[*]}")" "$range_commit_objects_file" "$range_commits_file"
  register_text "changed file names" "$names_file"
}

# The first 1024 bytes of every blob that git cat-file --batch prints on its stdin, as hex: git-lfs
# reads that much of a pointer (see LFS_POINTER_VERSIONS), and a tar archive's magic number is at
# byte 257. One `<blob> <hex>` line per blob. Perl reads the binary stream and throws away the
# rest of each blob; any object that is not a blob, or is missing, ends it with a failure.
readonly BLOB_PREFIX_READER='
use strict;
use warnings;
binmode(STDIN);
binmode(STDOUT);
while (my $header = <STDIN>) {
  chomp $header;
  my ($sha, $type, $size) = split / /, $header;
  die "no blob: $header\n" unless defined $size && $type eq "blob";
  my $wanted = $size < 1024 ? $size : 1024;
  my $prefix = "";
  (read(STDIN, $prefix, $wanted) // -1) == $wanted or die "short read of $sha\n";
  my $left = $size - $wanted;
  while ($left > 0) {
    my $read = read(STDIN, my $discarded, $left > 65536 ? 65536 : $left);
    die "short read of $sha\n" unless $read;
    $left -= $read;
  }
  my $line_feed = "";
  (read(STDIN, $line_feed, 1) // 0) == 1 && $line_feed eq "\n" or die "no line feed after $sha\n";
  print "$sha ", unpack("H*", $prefix), "\n";
}
'

# read_blob_prefixes_hex BLOBS_FILE OUTPUT_FILE: a line `<blob> <hex>` for every blob named in
# BLOBS_FILE, from one git process and one perl process whatever the number of blobs. A git or a
# perl that fails (an unreadable or missing object) is a refusal.
read_blob_prefixes_hex() {
  local blobs_file=$1 output_file=$2
  local expected actual
  # env -u: PERL5OPT and the like load code or change the encoding of what perl reads and prints.
  git -C "$repository_root" cat-file --batch < "$blobs_file" \
    | env -u PERL5OPT -u PERL5LIB -u PERLLIB -u PERL5DB -u PERLIO -u PERL_UNICODE perl -e "$BLOB_PREFIX_READER" > "$output_file" \
    || refuse_scan "git cannot read the changed blobs of the range (an object is unreadable or missing)"
  # One output line for every blob: a perl that stopped early or printed too much is a refusal.
  expected="$(wc -l < "$blobs_file" | tr -d ' ')"
  actual="$(wc -l < "$output_file" | tr -d ' ')"
  [ "$expected" = "$actual" ] || refuse_scan "read ${actual} of the ${expected} changed blobs of the range"
}

# skip_white_space_hex PREFIX_HEX: sets white_space_skipped to PREFIX_HEX without the leading white
# space of Go's unicode.IsSpace, which bytes.TrimSpace removes (git-lfs v3.8.1 lfs/pointer.go): the
# ASCII spaces, U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F, U+3000
# (as UTF-8). It starts no process.
white_space_skipped=""
skip_white_space_hex() {
  local rest=$1
  while true; do
    case "$rest" in
      20* | 09* | 0a* | 0b* | 0c* | 0d*) rest=${rest:2} ;;
      c285* | c2a0*) rest=${rest:4} ;;
      e19a80* | e2808[0-9a]* | e280a8* | e280a9* | e280af* | e2819f* | e38080*) rest=${rest:6} ;;
      *) break ;;
    esac
  done
  white_space_skipped=$rest
}

# has_archive_magic_hex PREFIX_HEX: whether the first bytes are the header of one of the listed
# archive or compressed file formats. Where a format opens with a few ASCII letters, the bytes
# that follow them are part of the test, so that a text that merely starts with the letters is not
# taken for one. A form outside the headers listed here is not recognised, and the file is not
# refused: cab and xar are narrower than the programs that read them on purpose, to avoid
# refusing a text (the sources were read, and are named so the tests can be checked against them).
#   zip, gzip, xz, 7z, rar, zstd, ar, lzma, lz4, compress, rpm, tar: their magic numbers.
#   bzip2   `BZh`, a level digit 1-9, then the block magic 0x314159265359 or, for an empty file,
#           the end-of-stream magic 0x177245385090 (bzip2 1.0.8 decompress.c).
#   lzip    `LZIP`, version 0 or 1, and a dictionary size byte whose low 5 bits are 12 to 29
#           (libarchive archive_read_support_filter_xz.c lzip_has_member; the lzip manual 1.26
#           describes version 1 and the same size byte).
#   lzop    the 9 bytes 0x89 `LZO` 0x00 0x0d 0x0a 0x1a 0x0a (lzop 1.04 src/lzop.c lzop_magic).
#   cab     narrower. `MSCF` and one of: four zero reserved bytes (libarchive
#           archive_read_support_format_cab.c), zeros at bytes 12-15 (the same, for cabinets that
#           set the others), or the cabinet version 1.3 at bytes 24-25. libmspack mspack/cabd.c
#           reads a cabinet of any version (it only warns) and does not look at the reserved
#           bytes, so a cabinet with neither zeros nor version 1.3 is not recognised here.
#   xar     narrower. `xar!`, then a header size of at most 255 that is at least 28 and a multiple
#           of 4. mackyle/xar lib/archive.c accepts any 16-bit size of at least 28 and ignores the
#           version; libarchive archive_read_support_format_xar.c wants 28 and version 1. A size
#           of 256 or more, or one that is no multiple of 4, is not recognised here.
#   squashfs  `hsqs` (little endian) or `sqsh` (big endian), and a major version 1 to 4 at bytes
#           28-29 of the superblock, where squashfs-tools reads it for versions 1 to 3 (its
#           squashfs_compat.h struct squashfs_super_block_3, unsquash-1.c to unsquash-4.c) and
#           Linux v6.12 fs/squashfs/squashfs_fs.h for version 4. Only the magic of its
#           "streamed" form (`HSQS`, `SQSH`, with the superblock at the end) is not recognised.
has_archive_magic_hex() {
  local prefix=$1 xar_size
  case "$prefix" in
    504b0304* | 504b0506* | 504b0708* | 1f8b* | fd377a585a00* | 377abcaf271c* | 526172211a07* | 28b52ffd*) return 0 ;;
    5[0-9a-f]2a4d18* | 213c617263683e0a* | 5d0000* | 04224d18* | 1f9d* | edabeedb*) return 0 ;;
    425a683[1-9]314159265359* | 425a683[1-9]177245385090*) return 0 ;;
    4c5a49500[01][02468ace][c-f]* | 4c5a49500[01][13579bdf][0-9a-d]*) return 0 ;;
    894c5a4f000d0a1a0a*) return 0 ;;
    7861722100[0-9a-f][0-9a-f]*)
      xar_size=$((16#${prefix:10:2}))
      if [ "$xar_size" -ge 28 ] && [ $((xar_size % 4)) -eq 0 ]; then
        return 0
      fi
      ;;
    4d534346*)
      if [ "${prefix:8:8}" = 00000000 ] || [ "${prefix:24:8}" = 00000000 ] || [ "${prefix:48:4}" = 0301 ]; then
        return 0
      fi
      ;;
    68737173*)
      case "${prefix:56:4}" in
        0[1-4]00) return 0 ;;
      esac
      ;;
    73717368*)
      case "${prefix:56:4}" in
        000[1-4]) return 0 ;;
      esac
      ;;
  esac
  [ "${prefix:514:10}" = 7573746172 ]
}

# classify_blob_prefix PREFIX_HEX: sets blob_kind to what kind of content a blob starts with:
#   utf32, utf16   a byte order mark
#   lfs-pointer    a Git LFS pointer file: git-lfs ignores white space before the version line
#                  (lfs/pointer.go trims it) and accepts the three versions of LFS_POINTER_VERSIONS
#   archive        the header of an archive or a compressed file, at the start of the blob
#                  (has_archive_magic_hex). Only the formats listed there are recognised: a
#                  format without a magic number (brotli), an archive that does not start the
#                  blob and a stream inside another file (a PDF's) are not, and are not scanned.
#   text           anything else
# It starts no process: it runs once for every changed blob.
blob_kind=""
classify_blob_prefix() {
  local prefix=$1 pointer_hex
  case "$prefix" in
    fffe0000* | 0000feff*)
      blob_kind=utf32
      return 0
      ;;
    fffe* | feff*)
      blob_kind=utf16
      return 0
      ;;
  esac
  skip_white_space_hex "$prefix"
  while IFS= read -r pointer_hex; do
    case "$white_space_skipped" in
      "${pointer_hex}0a"* | "${pointer_hex}0d"*)
        blob_kind=lfs-pointer
        return 0
        ;;
    esac
  done <<< "$LFS_POINTER_HEX_PREFIXES"
  if has_archive_magic_hex "$prefix"; then
    blob_kind=archive
  else
    blob_kind=text
  fi
}

# classify_changed_blobs OUTPUT_FILE: a line `<blob> <kind>` for every blob the prepared range adds or changes.
classify_changed_blobs() {
  local output_file=$1 blobs_file prefixes_file blob prefix
  blobs_file="$(make_work_file)"
  prefixes_file="$(make_work_file)"
  list_changed_blobs "$blobs_file" "${range_args[@]}"
  read_blob_prefixes_hex "$blobs_file" "$prefixes_file"
  : > "$output_file"
  while IFS=' ' read -r blob prefix; do
    classify_blob_prefix "$prefix"
    printf '%s %s\n' "$blob" "$blob_kind" >> "$output_file"
  done < "$prefixes_file"
}

# require_no_unscannable_blobs KINDS_FILE: an archive or a compressed file, whose content a diff
# does not show, and a Git LFS pointer, whose content lives outside the repository. Neither is
# scanned, so neither is let through. What classify_blob_prefix does not recognise (brotli, an
# archive that does not start the blob, a stream inside another file) is not scanned either.
require_no_unscannable_blobs() {
  local blob kind
  while read -r blob kind; do
    case "$kind" in
      archive)
        refuse_scan "an archive or compressed file was added or changed (blob ${blob:0:12}; find it with: git log --all --find-object=${blob}). An archive's content is not scanned, so the scan refuses it."
        ;;
      lfs-pointer)
        refuse_scan "a Git LFS pointer file was added or changed (blob ${blob:0:12}; find it with: git log --all --find-object=${blob}). The content it points to is not in the repository and cannot be scanned, so the scan refuses it."
        ;;
    esac
  done < "$1"
}

# register_decoded_files KINDS_FILE: UTF-16 and UTF-32 files (a byte order mark), which gitleaks
# cannot read as the bytes git shows, decoded to UTF-8.
register_decoded_files() {
  local blob kind encoding decoded_file blob_file
  decoded_file="$(make_work_file)"
  blob_file="$(make_work_file)"
  while read -r blob kind; do
    case "$kind" in
      utf16) encoding=UTF-16 ;;
      utf32) encoding=UTF-32 ;;
      *) continue ;;
    esac
    git_or_refuse cat-file blob "$blob" > "$blob_file"
    iconv -f "$encoding" -t UTF-8 < "$blob_file" >> "$decoded_file" \
      || refuse_scan "cannot decode the ${encoding} file in blob ${blob:0:12}"
    printf '\n\n' >> "$decoded_file"
  done < "$1"
  register_text "UTF-16 and UTF-32 files, decoded" "$decoded_file"
}

# register_tag_objects TIP...: the annotated tag objects each TIP peels through (message,
# tagger). The path of the file that holds them is left in tag_objects_file.
tag_objects_file=""
register_tag_objects() {
  local tip current depth object_type one_tag_file
  tag_objects_file="$(make_work_file)"
  one_tag_file="$(make_work_file)"
  for tip in "$@"; do
    current=$tip
    depth=0
    while true; do
      object_type="$(git_or_refuse cat-file -t "$current")"
      [ "$object_type" = tag ] || break
      if [ "$depth" -ge 20 ]; then
        refuse_scan "annotated tags are nested more than 20 deep: the rest cannot be scanned"
      fi
      git_or_refuse cat-file tag "$current" > "$one_tag_file"
      cat "$one_tag_file" >> "$tag_objects_file"
      printf '\n\n' >> "$tag_objects_file"
      current="$(awk '/^object / { print $2; exit }' "$one_tag_file")"
      [ -n "$current" ] || refuse_scan "cannot read the object a tag points to"
      depth=$((depth + 1))
    done
  done
  register_text "annotated tag objects" "$tag_objects_file"
}

# register_pushed_tag_objects TIP REF: the tag objects of a pushed tip: the pushed object, and the
# object the tag ref names (an annotated tag pushed may arrive as the tag object or as the commit
# it points to). A pushed tag ref that does not resolve is a refusal.
register_pushed_tag_objects() {
  local tip=$1 pushed_ref=$2 ref_object
  case "$pushed_ref" in
    refs/tags/*)
      ref_object="$(git_or_refuse rev-parse --verify "$pushed_ref")"
      if [ "$ref_object" != "$tip" ]; then
        register_tag_objects "$tip" "$ref_object"
        return 0
      fi
      ;;
  esac
  register_tag_objects "$tip"
}

# register_ref_names NAME...: registers ref names, to be scanned with the other texts.
register_ref_names() {
  local names_file name
  names_file="$(make_work_file)"
  for name in "$@"; do
    printf '%s\n' "$name" >> "$names_file"
  done
  register_text "ref names" "$names_file"
}

# require_no_ci_skip_directives FILE...: GitHub starts no workflow run for a push whose commit
# message carries one of these directives, so the CI stage of this scan would not run.
require_no_ci_skip_directives() {
  local directive pattern file matches_file directives_file
  matches_file="$(make_work_file)"
  directives_file="$(make_work_file)"
  read_list_file "${script_directory}/ci-skip-directives.txt" "$directives_file"
  while IFS= read -r directive; do
    pattern="$(printf '%s' "$directive" | sed -e 's/[][\.*^$+?(){}|\\/]/\\&/g' -e 's/[[:space:]][[:space:]]*/[[:space:]]*/g')"
    for file in "$@"; do
      grep_into_file "$matches_file" -iE "$pattern" "$file" || refuse_scan "cannot search the messages for the directive '${directive}'"
      if [ -s "$matches_file" ]; then
        refuse_scan "a pushed commit or tag message carries the directive '${directive}': GitHub would start no workflow run for the push, so the CI stage of the secret scan would not run. Remove it from the message."
      fi
    done
  done < "$directives_file"
}

# scan_range: scans the prepared range: registers the texts outside the diffs, refuses what
# cannot be scanned, decodes what must be, scans the diffs of the range and then each
# content-adding commit alone.
scan_range() {
  local limit sha range_has_findings kinds_file
  if [ "$range_count" -eq 0 ]; then
    return 0
  fi
  register_texts_outside_the_diffs
  kinds_file="$(make_work_file)"
  classify_changed_blobs "$kinds_file"
  require_no_unscannable_blobs "$kinds_file"
  register_decoded_files "$kinds_file"
  scan_git_log verbose "$range_content_adding_count" "${range_args[@]}"
  range_has_findings=$run_has_findings
  if [ "$range_has_findings" -eq 1 ]; then
    has_findings=1
  fi
  if [ "$range_content_adding_count" -le 1 ]; then
    return 0
  fi
  limit="$(read_limit)"
  if [ "$range_content_adding_count" -gt "$limit" ]; then
    print_warning "the per-commit pass is skipped for ${range_content_adding_count} content-adding commits (limit ${limit}, see limits.env): each of them was read in the range scan only"
    return 0
  fi
  while IFS= read -r sha; do
    scan_git_log quiet 1 "${sha}^!"
    if [ "$run_has_findings" -eq 1 ]; then
      if [ "$range_has_findings" -eq 0 ]; then
        report_finding "commit ${sha:0:12}: suspected secret (missed by the range scan)"
      fi
      has_findings=1
    fi
  done < "$range_content_adding_commits_file"
}

# --- modes -----------------------------------------------------------------------------

print_usage() {
  cat >&2 << 'E'
usage: scan.sh ci-push --before SHA --after SHA --ref REF --default-branch NAME
       scan.sh ci-pull-request --base SHA --head SHA --head-ref NAME
       scan.sh pre-push
       scan.sh audit
E
  exit "$EXIT_REFUSED"
}

# parse_options "NAME NAME ..." ARGS...: sets option_<name> (dashes as underscores) for each
# --<name> VALUE; every NAME starts empty. Anything else prints the usage.
parse_options() {
  local expected_names=$1 name
  shift
  for name in $expected_names; do
    printf -v "option_${name//-/_}" '%s' ''
  done
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --*)
        name="${1#--}"
        case " $expected_names " in
          *" $name "*) ;;
          *) print_usage ;;
        esac
        [ "$#" -ge 2 ] || print_usage
        printf -v "option_${name//-/_}" '%s' "$2"
        shift 2
        ;;
      *) print_usage ;;
    esac
  done
}

mode_ci_push() {
  parse_options "before after ref default-branch" "$@"
  [ -n "$option_after" ] && [ -n "$option_ref" ] && [ -n "$option_default_branch" ] || print_usage
  require_commit_tip "$option_after"
  local rev_args
  if [ "$option_ref" = "refs/heads/${option_default_branch}" ]; then
    if [ -z "$option_before" ]; then
      refuse_scan "the push event has no 'before' commit, so the range of a push to the default branch is unknown"
    elif is_zero_sha "$option_before"; then
      echo "A new default branch: scanning the whole history reachable from the pushed commit."
      rev_args=("$option_after")
    elif is_commit "$option_before"; then
      rev_args=("$option_after" --not "$option_before")
    else
      refuse_scan "the 'before' commit $(escape_for_log "$option_before") of a push to the default branch is not in the repository (a force push replaced it), so the commits pushed cannot be told apart"
    fi
  else
    local tracking_ref="refs/remotes/origin/${option_default_branch}"
    is_commit "$tracking_ref" \
      || refuse_scan "$(escape_for_log "$tracking_ref") does not exist, so the commits not on the default branch cannot be told apart (fetch all refs)"
    rev_args=("$option_after" --not "$tracking_ref")
  fi
  require_no_suppression_files "$option_after"
  require_no_lfs_attributes "$option_after"
  prepare_range "${rev_args[@]}"
  scan_range
  register_pushed_tag_objects "$option_after" "$option_ref"
  register_ref_names "$option_ref"
}

mode_ci_pull_request() {
  parse_options "base head head-ref" "$@"
  [ -n "$option_base" ] && [ -n "$option_head" ] || print_usage
  require_commit_tip "$option_head"
  is_commit "$option_base" || refuse_scan "the base commit $(escape_for_log "$option_base") is not in the repository (is the history fetched?)"
  require_no_suppression_files "$option_head"
  require_no_lfs_attributes "$option_head"
  prepare_range "$option_head" --not "$option_base"
  scan_range
  register_ref_names "$option_head_ref"
}

# pre-commit exposes only the first ref of a push, as PRE_COMMIT_FROM_REF..PRE_COMMIT_TO_REF
# (remote tip to local tip), and PRE_COMMIT_REMOTE_NAME. A new branch has no remote tip, and
# pre-commit then sets no FROM_REF: the range is the commits the remote does not have. Pushing a
# root commit sets neither refs: the local branch is the tip. CI covers every ref of a push.
mode_pre_push() {
  local to_ref="${PRE_COMMIT_TO_REF:-${PRE_COMMIT_LOCAL_BRANCH:-}}" from_ref="${PRE_COMMIT_FROM_REF:-}"
  local remote_name="${PRE_COMMIT_REMOTE_NAME:-}"
  [ -n "$to_ref" ] || refuse_scan "PRE_COMMIT_TO_REF is not set: pre-push runs as a pre-commit hook, which sets it (to scan a whole repository, run scan.sh audit)"
  [ -n "$remote_name" ] || refuse_scan "PRE_COMMIT_REMOTE_NAME is not set: pre-push runs as a pre-commit hook, which sets it"
  require_commit_tip "$to_ref"
  local rev_args
  if [ -n "$from_ref" ]; then
    is_commit "$from_ref" || refuse_scan "PRE_COMMIT_FROM_REF $(escape_for_log "$from_ref") is not a commit"
    rev_args=("$to_ref" --not "$from_ref")
  else
    rev_args=("$to_ref" --not "--remotes=${remote_name}")
  fi
  local copy_file conformance_output tip_commit tip_commit_file tip_in_range_file
  copy_file="$(make_work_file)"
  tip_commit_file="$(make_work_file)"
  tip_in_range_file="$(make_work_file)"
  if ! git -C "$repository_root" show "${to_ref}:.gitleaks.toml" > "$copy_file" 2> /dev/null; then
    refuse_scan ".gitleaks.toml is not in the commit being pushed ($(escape_for_log "$to_ref")): copy onsa's configs/gitleaks/.gitleaks.toml to the repository root"
  fi
  if ! conformance_output="$("$BASH" "${script_directory}/check-gitleaks-config-conformance.sh" "$copy_file" "$canonical_config" "this onsa checkout" 2>&1)"; then
    refuse_scan "the .gitleaks.toml of the commit being pushed does not conform: ${conformance_output}"
  fi
  require_no_suppression_files "$to_ref"
  require_no_lfs_attributes "$to_ref"
  # The limit is applied and the commit objects are written once, then the directives are refused
  # before anything is scanned: a push that carries one starts no CI run.
  prepare_range "${rev_args[@]}"
  # The tip's message is checked too, though the range may exclude it (a range that starts at the
  # tip); a tip inside the range is already in the commit objects written by prepare_range.
  tip_commit="$(git_or_refuse rev-parse --verify "${to_ref}^{commit}")"
  grep_into_file "$tip_in_range_file" -x "$tip_commit" "$range_commits_file" || refuse_scan "cannot search the commits of the range"
  if [ -s "$tip_in_range_file" ]; then
    : > "$tip_commit_file"
  else
    git_or_refuse cat-file commit "$tip_commit" > "$tip_commit_file"
  fi
  register_tag_objects "$to_ref"
  require_no_ci_skip_directives "$range_commit_objects_file" "$tip_commit_file" "$tag_objects_file"
  scan_range
  register_ref_names "${PRE_COMMIT_LOCAL_BRANCH:-}" "${PRE_COMMIT_REMOTE_BRANCH:-}"
}

# audit: every commit of every ref, and every tag object and ref name. The same protections as
# a push scan, over a whole history. It never skips the texts and decoding of a push scan.
mode_audit() {
  parse_options "" "$@"
  local branch_tips_file raw_file ref_names_file ref_name tag_tip
  local branch_tips=() branch_tip ref_names=() tag_tips=()
  branch_tips_file="$(make_work_file)"
  raw_file="$(make_work_file)"
  ref_names_file="$(make_work_file)"
  git_or_refuse for-each-ref --format='%(objectname)' refs/heads refs/remotes > "$raw_file"
  sort -u "$raw_file" > "$branch_tips_file"
  while IFS= read -r branch_tip; do
    branch_tips+=("$branch_tip")
  done < "$branch_tips_file"
  # The tip of every branch is checked as a push's tip is: a suppression file or an LFS route on
  # any branch is refused, though only the checked-out one could suppress a finding.
  require_no_suppression_files ${branch_tips[@]+"${branch_tips[@]}"}
  require_no_lfs_attributes ${branch_tips[@]+"${branch_tips[@]}"}
  git_or_refuse for-each-ref --format='%(refname)' > "$ref_names_file"
  while IFS= read -r ref_name; do
    ref_names+=("$ref_name")
    case "$ref_name" in
      refs/tags/*)
        tag_tip="$(git_or_refuse rev-parse --verify "$ref_name")"
        tag_tips+=("$tag_tip")
        ;;
    esac
  done < "$ref_names_file"
  prepare_range --all
  scan_range
  if [ "${#tag_tips[@]}" -gt 0 ]; then
    register_tag_objects "${tag_tips[@]}"
  fi
  register_ref_names ${ref_names[@]+"${ref_names[@]}"}
}

main() {
  [ "$#" -ge 1 ] || print_usage
  local mode=$1
  shift
  case "$mode" in
    ci-push | ci-pull-request | pre-push | audit) ;;
    *) print_usage ;;
  esac
  # The environment is pinned first: a GIT_DIR or GIT_WORK_TREE a hook handed over would
  # otherwise decide which repository the scan finds. A hook runs at the top of the work tree.
  pin_git_environment
  require_tools
  prepare_lfs_pointer_prefixes
  work_directory="$(mktemp -d)"
  mkdir "${work_directory}/empty"
  # The pinned environment reads no global config, so a repository that another user owns is
  # refused by git (safe.directory). git's stderr is kept apart from the path it prints, and it is
  # part of the refusal.
  local top_level_error_file
  top_level_error_file="$(make_work_file)"
  repository_root="$(git rev-parse --show-toplevel 2> "$top_level_error_file")" \
    || refuse_scan "not inside a git repository, or git refuses it: $(escape_for_log "$(cat "$top_level_error_file")")"
  require_sha1_object_format
  benign_warnings_file="$(make_work_file)"
  read_list_file "${script_directory}/benign-gitleaks-warnings.txt" "$benign_warnings_file"
  readonly benign_warnings_file
  if [ "$mode" = audit ]; then
    per_commit_overflow=skip
  fi
  case "$mode" in
    ci-push) mode_ci_push "$@" ;;
    ci-pull-request) mode_ci_pull_request "$@" ;;
    pre-push) mode_pre_push "$@" ;;
    audit) mode_audit "$@" ;;
  esac
  scan_registered_texts
  if [ "$has_findings" -ne 0 ]; then
    echo "Secret scan failed: suspected secrets were found (values are redacted)." >&2
    exit "$EXIT_FINDINGS"
  fi
  echo "Secret scan passed."
}

main "$@"
