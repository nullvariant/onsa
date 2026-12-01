#!/usr/bin/env bash
# Installs the pinned gitleaks release on a GitHub Actions runner: downloads the linux x64
# archive named in gitleaks-pin.env, verifies its SHA-256, and puts the binary on PATH.
# The single install implementation for every workflow of onsa and of its consumers.
set -euo pipefail

# shellcheck source=scan-support.sh
# The directory of this script, with builtins only (a scan with no dirname still reaches its checks).
script_source=${BASH_SOURCE[0]}
case "$script_source" in
  */*) script_directory="$(cd "${script_source%/*}" && pwd)" ;;
  *) script_directory="$(pwd)" ;;
esac
source "${script_directory}/scan-support.sh"

: "${RUNNER_TEMP:?RUNNER_TEMP is not set (this script runs on a GitHub Actions runner)}"
: "${GITHUB_PATH:?GITHUB_PATH is not set (this script runs on a GitHub Actions runner)}"

version="$(read_pin GITLEAKS_VERSION)"
expected_sha256="$(read_pin GITLEAKS_LINUX_X64_SHA256)"

if ! printf '%s' "$version" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "::error::GITLEAKS_VERSION in gitleaks-pin.env is not a version: '${version}'"
  exit "$EXIT_REFUSED"
fi
if ! printf '%s' "$expected_sha256" | grep -qE '^[0-9a-f]{64}$'; then
  echo "::error::GITLEAKS_LINUX_X64_SHA256 in gitleaks-pin.env is not a SHA-256"
  exit "$EXIT_REFUSED"
fi

archive="gitleaks_${version}_linux_x64.tar.gz"
download_path="${RUNNER_TEMP}/${archive}"
curl -fsSL --retry 3 -o "$download_path" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${version}/${archive}"
if ! echo "${expected_sha256}  ${download_path}" | sha256sum -c - > /dev/null; then
  echo "::error::the SHA-256 of ${archive} differs from the one in gitleaks-pin.env: it is not installed"
  exit "$EXIT_REFUSED"
fi

install_directory="${RUNNER_TEMP}/gitleaks-bin"
mkdir -p "$install_directory"
tar -xzf "$download_path" -C "$install_directory" gitleaks
echo "$install_directory" >> "$GITHUB_PATH"
