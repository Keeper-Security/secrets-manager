#!/usr/bin/env bash
# Installs one exact PowerShell release into a directory. The runner image's own pwsh version
# changes without notice, and the PowerShell module tests need a known host version.
# The script checks each archive against a SHA-256 hash that this file pins.
# Usage: install-powershell.sh <version> <destination-directory>
set -euo pipefail

version="$1"
dest="$2"

case "${RUNNER_OS:-}-${RUNNER_ARCH:-}" in
  Linux-X64) asset="powershell-${version}-linux-x64.tar.gz" ;;
  macOS-ARM64) asset="powershell-${version}-osx-arm64.tar.gz" ;;
  macOS-X64) asset="powershell-${version}-osx-x64.tar.gz" ;;
  Windows-X64) asset="PowerShell-${version}-win-x64.zip" ;;
  *) echo "Unsupported runner: ${RUNNER_OS:-unset} ${RUNNER_ARCH:-unset}" >&2; exit 1 ;;
esac

# This list pins the SHA-256 hash of each archive that the workflow installs. To use a new
# PowerShell version, add the hashes of its archives here. Take each hash from the hashes.sha256
# file of the release, and compare it with the digest that GitHub shows for the same file.
case "${asset}" in
  powershell-7.6.11-linux-x64.tar.gz) expected="8c0150127a24e1d2058b725d205fde9c64217934f9ff7bb1b5e14ccc68a2d798" ;;
  powershell-7.6.11-osx-arm64.tar.gz) expected="6af1cfb0751ba648e58a200c25dd90aed7407b4ea07c6b22cb7791fe6ddb5b69" ;;
  powershell-7.6.11-osx-x64.tar.gz) expected="8d6eece785c833d39c28460c782dbf144b32036d408da5d9c763dca3b85d2a6c" ;;
  PowerShell-7.6.11-win-x64.zip) expected="6be9b24d7675e053209e4c7a388f01524d95c8eb083523b45ee40523d91a463a" ;;
  powershell-7.6.10-linux-x64.tar.gz) expected="e261cabc91c78a9afe8d1e5f24731ab0d38204735ab2ec94b0af55102652e10d" ;;
  powershell-7.6.10-osx-arm64.tar.gz) expected="fb6f1978c7d3266d4ced9391de6519d971ef92bd036e5b8be62f1ccdfbda9477" ;;
  powershell-7.6.10-osx-x64.tar.gz) expected="aa55bef6375e7b1a61e860866a38af5f2366ceb4189293e6b73b7777cb1d7793" ;;
  PowerShell-7.6.10-win-x64.zip) expected="7d871531806eb1646264e4bbabd9f0c30c23355591bc756bb9909448c29ae166" ;;
  powershell-7.5.13-linux-x64.tar.gz) expected="e9256bfc6ac98fcbec97270e8a986577a7346a587837cc80d30595eef3c2546b" ;;
  powershell-7.5.13-osx-arm64.tar.gz) expected="0d2f48707d18a388096bee8820967c2ef78156f4eb74700d8a77c50798b99e94" ;;
  powershell-7.5.13-osx-x64.tar.gz) expected="57b18193fb4038b115d2b0bfe284c275e471027cde1ad202e777febf2c7da58f" ;;
  PowerShell-7.5.13-win-x64.zip) expected="120b8f0b04f3b3f6e8c351ddbe568bf596cdca15eeb2ecb7e724060051a36d65" ;;
  *) echo "No pinned SHA-256 for ${asset}. Add it to the list in .github/scripts/install-powershell.sh." >&2; exit 1 ;;
esac

base="https://github.com/PowerShell/PowerShell/releases/download/v${version}"
work="$(mktemp -d)"
curl -fsSL --retry 3 -o "${work}/${asset}" "${base}/${asset}"

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "${work}/${asset}" | awk '{print tolower($1)}')"
else
  actual="$(shasum -a 256 "${work}/${asset}" | awk '{print tolower($1)}')"
fi
if [ "${expected}" != "${actual}" ]; then
  echo "SHA-256 check failed for ${asset}: expected '${expected}', got '${actual}'" >&2
  exit 1
fi
echo "SHA-256 check passed for ${asset}"

mkdir -p "${dest}"
case "${asset}" in
  *.zip) powershell.exe -NoProfile -Command "Expand-Archive -LiteralPath '$(cygpath -w "${work}/${asset}")' -DestinationPath '$(cygpath -w "${dest}")' -Force" ;;
  *) tar -xzf "${work}/${asset}" -C "${dest}"; chmod +x "${dest}/pwsh" ;;
esac
echo "Installed PowerShell ${version} in ${dest}"
