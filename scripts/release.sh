#!/usr/bin/env bash
# Builds the release archives: scripts/release.sh <version> <new folder>
set -euo pipefail
cd "$(dirname "$0")/.."

[[ $# == 2 && $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: $0 v<major>.<minor>.<patch> <new folder>" >&2; exit 2; }
version=$1
mkdir "$2" # fails if it exists, so old files never end up in a release
out=$(cd "$2" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export GO111MODULE=on CGO_ENABLED=0 COPYFILE_DISABLE=1
platforms="darwin/amd64 darwin/arm64 linux/amd64 linux/arm64"

# Files must not belong to the account that built them when root unpacks the archive.
if tar --version | grep -q GNU; then owner=(--owner=0 --group=0 --numeric-owner); else owner=(--uid 0 --gid 0 --numeric-owner --no-xattrs); fi

goroot=$(go env GOROOT)
{
  echo "Knotwire includes the software below."
  for f in "$goroot/LICENSE" "$goroot/../LICENSE"; do
    if [[ -f $f ]]; then printf '\n=== Go\n\n'; cat "$f"; break; fi
  done
  for p in $platforms; do
    GOOS=${p%/*} GOARCH=${p#*/} go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/...
  done | sort -u | while read -r module dir; do
    printf '\n=== %s\n\n' "$module"
    cat "$dir/LICENSE"
    if [[ -f $dir/PATENTS ]]; then echo; cat "$dir/PATENTS"; fi
  done
} > "$work/THIRD_PARTY_LICENSES"
grep -q '^=== Go$' "$work/THIRD_PARTY_LICENSES" || { echo "the Go license was not found" >&2; exit 1; }

for p in $platforms; do
  name=knotwire_${p%/*}_${p#*/}
  mkdir "$work/$name"
  GOOS=${p%/*} GOARCH=${p#*/} go build -trimpath \
    -ldflags "-s -w -X github.com/fujiezee/knotwire/internal/version.release=$version" \
    -o "$work/$name/" ./cmd/...
  cp README.md LICENSE "$work/THIRD_PARTY_LICENSES" "$work/$name/"
  tar -C "$work" "${owner[@]}" -czf "$out/$name.tar.gz" "$name"
done

cp scripts/install.sh "$out/"
cd "$out"
if command -v sha256sum >/dev/null; then sha256sum -- *.tar.gz; else shasum -a 256 -- *.tar.gz; fi > SHA256SUMS
cat SHA256SUMS
