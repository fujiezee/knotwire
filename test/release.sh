#!/usr/bin/env bash
# Builds the release archives and checks them: test/release.sh
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
check() { if command -v sha256sum >/dev/null; then sha256sum -c "$@"; else shasum -a 256 -c "$@"; fi; }

for bad in 1.2.3 v1.2 'v1.2.3;x' v1.2.3-rc1; do
  if scripts/release.sh "$bad" "$work/bad" 2>/dev/null; then fail "accepted version $bad"; fi
done

scripts/release.sh v1.2.3 "$work/out" >/dev/null
if scripts/release.sh v1.2.3 "$work/out" 2>/dev/null; then fail "overwrote a release"; fi
cd "$work/out"
check SHA256SUMS
[[ $(wc -l < SHA256SUMS) -eq 4 ]] || fail "expected four archives"

sh -n install.sh || fail "install.sh is missing or damaged"

for f in *.tar.gz; do
  name=${f%.tar.gz}
  tar -xzf "$f"
  for want in knotwire knotwire-server README.md LICENSE THIRD_PARTY_LICENSES; do
    [[ -s $name/$want ]] || fail "$f has no $want"
  done
  if tar -tvzf "$f" | grep -vE '[[:space:]]0(/|[[:space:]]+)0[[:space:]]'; then fail "$f has files of another account"; fi
  if grep -aqF "$HOME/" "$name/knotwire" "$name/knotwire-server"; then fail "$f contains a home folder path"; fi
done

arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
native=knotwire_$(uname -s | tr '[:upper:]' '[:lower:]')_$arch
for p in knotwire knotwire-server; do
  [[ $("$native/$p" version) == v1.2.3 ]] || fail "$p reports $("$native/$p" version)"
done

echo x >> "$native.tar.gz"
if check SHA256SUMS >/dev/null 2>&1; then fail "a changed archive passed the check"; fi
echo PASS
