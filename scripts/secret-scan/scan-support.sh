#!/usr/bin/env bash
# Functions the secret-scan scripts share (settings, hashing, log output). Sourced, never run.

support_source=${BASH_SOURCE[0]}
case "$support_source" in
  */*) support_directory="$(cd "${support_source%/*}" && pwd)" ;;
  *) support_directory="$(pwd)" ;;
esac
# The exit statuses, written once for every script of onsa that checks something.
# shellcheck source=../ci/exit-statuses.sh
source "${support_directory}/../ci/exit-statuses.sh"

# read_setting FILE KEY: the value of KEY in a KEY=VALUE file (the declarative data next to
# the scripts: gitleaks-pin.env, limits.env). Prints nothing when the key is absent.
read_setting() {
  sed -n "s/^${2}=//p" "$1"
}

# read_pin KEY: a value of gitleaks-pin.env, the one file that names the gitleaks version.
read_pin() {
  read_setting "${support_directory}/gitleaks-pin.env" "$1"
}

# compute_sha256 FILE: Linux has sha256sum, macOS has shasum.
compute_sha256() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# escape_for_log TEXT: TEXT made safe to print. A name, a ref or a path comes from the scanned
# repository; a newline or a leading `::` in it could otherwise write a workflow command.
escape_for_log() {
  printf '%s' "$1" | tr -d '\r\n' | sed 's/::/: :/g'
}

# print_error MESSAGE: an error annotation on a runner, a plain line elsewhere.
print_error() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    printf '::error::%s\n' "$1" >&2
  else
    printf 'error: %s\n' "$1" >&2
  fi
}

# print_warning MESSAGE: something the reader must see although nothing failed. A warning
# annotation and a line in the step summary on a runner, a plain `warning:` line elsewhere.
print_warning() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    printf '::warning::%s\n' "$1"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
      printf '%s\n\n' "$1" >> "$GITHUB_STEP_SUMMARY"
    fi
  else
    printf 'warning: %s\n' "$1"
  fi
}

# grep_text TEXT GREP_ARGS...: whether TEXT has a line that grep matches with GREP_ARGS (the
# pattern included): status 0 for a match, 1 for none. A grep that fails (status 2) ends the script
# as a refusal, where `grep -q` in a condition would read the failure as "no match".
grep_text() {
  local text=$1 status=0
  shift
  grep -q "$@" <<< "$text" || status=$?
  case "$status" in
    0) return 0 ;;
    1) return 1 ;;
    *)
      print_error "grep failed (status ${status}) on a pattern that must be searched for"
      exit "$EXIT_REFUSED"
      ;;
  esac
}

# grep_into_file OUTPUT_FILE GREP_ARGS...: grep with its matches in OUTPUT_FILE. No match is not
# an error (status 1); an unreadable file or a bad pattern (status 2) returns a failure, which
# `grep ... || true` would hide, and so does an output file that cannot be written (the
# redirection of grep would end with status 1, the status of "no match").
grep_into_file() {
  local output_file=$1 status=0
  shift
  : > "$output_file" || return 2
  grep "$@" > "$output_file" || status=$?
  [ "$status" -le 1 ]
}

# read_list_file FILE OUTPUT_FILE: the lines of a list file (ci-skip-directives.txt,
# benign-gitleaks-warnings.txt) without its comments and empty lines, one entry per line.
read_list_file() {
  local file=$1 output_file=$2
  sed -e '/^#/d' -e '/^$/d' "$file" > "$output_file"
}
