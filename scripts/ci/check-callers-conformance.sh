#!/usr/bin/env bash
# check-callers-conformance.sh TEMPLATES WORKFLOWS
#
# Fails unless WORKFLOWS (a repository's .github/workflows) holds a copy of every caller template
# of onsa (TEMPLATES/<name>-caller.yml, copied to WORKFLOWS/<name>.yml) that differs from it in the
# pinned commit and version only. Run by secret-scan.yml, which every repository calls: a check
# that onsa starts to distribute is reported as missing in each repository that takes the new
# version, instead of waiting for someone to notice.
set -euo pipefail

# shellcheck source=exit-statuses.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/exit-statuses.sh"

if [ "$#" -ne 2 ]; then
  echo "usage: check-callers-conformance.sh TEMPLATES WORKFLOWS" >&2
  exit "$EXIT_REFUSED"
fi
templates=$1
workflows=$2

# check-onsa-references.sh checks the pin itself.
mask_pin() {
  sed -E 's/@[0-9a-f]{40} # v.*$/@PIN/' "$1"
}

checked=0
failed=0
for template in "$templates"/*-caller.yml; do
  if [ ! -r "$template" ]; then
    echo "::error::No readable caller template in $templates"
    exit "$EXIT_REFUSED"
  fi
  name="$(basename "$template" -caller.yml).yml"
  checked=$((checked + 1))
  if [ ! -f "$workflows/$name" ]; then
    echo "::error::$workflows/$name is missing: copy onsa's configs/workflows/$(basename "$template") and pin it"
    failed=$((failed + 1))
  elif [ "$(mask_pin "$template")" != "$(mask_pin "$workflows/$name")" ]; then
    echo "::error::$workflows/$name differs from onsa's configs/workflows/$(basename "$template") in more than the pin"
    failed=$((failed + 1))
  fi
done

if [ "$failed" -gt 0 ]; then
  exit "$EXIT_FINDINGS"
fi
echo "All $checked callers of onsa's workflows are in place"
