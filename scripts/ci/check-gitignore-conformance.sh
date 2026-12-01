#!/usr/bin/env bash
# check-gitignore-conformance.sh BASELINE GITIGNORE
#
# Fails unless every line of onsa's security baseline (BASELINE, comments and blank lines
# aside) is a line of GITIGNORE. Run by ci.yml's gitignore-conformance job, against the baseline of
# the pinned onsa commit.
set -euo pipefail

# shellcheck source=exit-statuses.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/exit-statuses.sh"

if [ "$#" -ne 2 ]; then
  echo "usage: check-gitignore-conformance.sh BASELINE GITIGNORE" >&2
  exit "$EXIT_REFUSED"
fi
baseline=$1
gitignore=$2

# onsa's own input first: a baseline that cannot be read is not the checked repository's fault.
if [ ! -r "$baseline" ]; then
  echo "::error::Baseline template not found or not readable at $baseline"
  exit "$EXIT_REFUSED"
fi

if [ ! -f "$gitignore" ]; then
  echo "::error::.gitignore not found"
  exit "$EXIT_FINDINGS"
fi

missing=0
while IFS= read -r line; do
  case "$line" in
    "" | \#*) continue ;;
  esac
  if ! grep -qFx -- "$line" "$gitignore"; then
    echo "::error::Missing baseline entry: $line"
    missing=$((missing + 1))
  fi
done < "$baseline"

if [ "$missing" -gt 0 ]; then
  echo "::error::$missing baseline entries missing from .gitignore"
  exit "$EXIT_FINDINGS"
fi

echo "All baseline entries present in .gitignore"
