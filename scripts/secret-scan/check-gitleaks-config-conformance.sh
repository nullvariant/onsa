#!/usr/bin/env bash
# check-gitleaks-config-conformance.sh COPY CANONICAL LABEL
#
# Fails unless the file COPY is a verbatim, byte-identical copy of CANONICAL, onsa's
# configs/gitleaks/.gitleaks.toml. LABEL says where CANONICAL comes from (an onsa commit).
# On a mismatch it prints the SHA-256 of both files and never their contents.
# The one implementation CI (secret-scan.yml) and the pre-push hook (scan.sh) share.
set -euo pipefail

# shellcheck source=scan-support.sh
# The directory of this script, with builtins only (a scan with no dirname still reaches its checks).
script_source=${BASH_SOURCE[0]}
case "$script_source" in
  */*) script_directory="$(cd "${script_source%/*}" && pwd)" ;;
  *) script_directory="$(pwd)" ;;
esac
source "${script_directory}/scan-support.sh"

if [ "$#" -ne 3 ]; then
  echo "usage: check-gitleaks-config-conformance.sh COPY CANONICAL LABEL" >&2
  exit "$EXIT_REFUSED"
fi
copy_path=$1
canonical_path=$2
canonical_label=$(escape_for_log "$3")

if [ ! -f "$canonical_path" ]; then
  print_error "onsa's configs/gitleaks/.gitleaks.toml is not available at '${canonical_label}'"
  exit "$EXIT_REFUSED"
fi

if [ ! -f "$copy_path" ]; then
  print_error ".gitleaks.toml not found in the repository root. Copy configs/gitleaks/.gitleaks.toml from onsa at ${canonical_label}"
  exit "$EXIT_FINDINGS"
fi

if ! cmp -s "$canonical_path" "$copy_path"; then
  print_error ".gitleaks.toml is not a verbatim copy of onsa's configs/gitleaks/.gitleaks.toml at ${canonical_label} (sha256 of the repository's file: $(compute_sha256 "$copy_path"), of onsa's: $(compute_sha256 "$canonical_path")). Re-copy the file byte for byte."
  exit "$EXIT_FINDINGS"
fi

echo ".gitleaks.toml is identical to onsa's at ${canonical_label}"
