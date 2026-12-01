#!/usr/bin/env bash
# check-python-config-conformance.sh PYPROJECT EXPECTED_DIRECTORY
#
# Fails unless PYPROJECT carries every key of ruff.expected.toml and mypy.expected.toml in
# EXPECTED_DIRECTORY (onsa's configs/python at the pinned commit). Both are checked, so both
# failures are reported.
set -euo pipefail

# shellcheck source=exit-statuses.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/exit-statuses.sh"

if [ "$#" -ne 2 ]; then
  echo "usage: check-python-config-conformance.sh PYPROJECT EXPECTED_DIRECTORY" >&2
  exit "$EXIT_REFUSED"
fi
pyproject=$1
expected_directory=$2
script_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# onsa's own inputs first: an expected file that cannot be read is not the checked repository's
# fault, whatever its pyproject says.
for tool in ruff mypy; do
  if [ ! -r "${expected_directory}/${tool}.expected.toml" ]; then
    echo "::error::cannot read the expected ${tool} config ${expected_directory}/${tool}.expected.toml"
    exit "$EXIT_REFUSED"
  fi
done

if [ ! -f "$pyproject" ]; then
  echo "::error::pyproject.toml not found"
  exit "$EXIT_FINDINGS"
fi

# A tool that finds a difference makes the status 1; one that cannot run (an expected file that
# is missing or unreadable, no python3) makes it 2, which outranks 1.
exit_code=0
for tool in ruff mypy; do
  echo "--- Checking ${tool} config ---"
  tool_status=0
  python3 "${script_directory}/check-toml-conformance.py" \
    "${expected_directory}/${tool}.expected.toml" "$pyproject" "$tool" || tool_status=$?
  case "$tool_status" in
    0) ;;
    "$EXIT_FINDINGS") [ "$exit_code" -eq "$EXIT_REFUSED" ] || exit_code=$EXIT_FINDINGS ;;
    *) exit_code=$EXIT_REFUSED ;;
  esac
done
exit "$exit_code"
