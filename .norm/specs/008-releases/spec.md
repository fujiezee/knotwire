# 008: Releases

## Goal

People can install Knotwire without a Go toolchain, and can check what they downloaded.

## In scope

- `scripts/release.sh <version> <folder>` builds `knotwire_<os>_<arch>.tar.gz` for macOS and Linux
  on amd64 and arm64, plus `SHA256SUMS`. Each archive has both programs, the README, the license
  and the licenses of the included modules.
- `knotwire version` and `knotwire-server version`.
- A pushed tag `v<major>.<minor>.<patch>` on `main` runs the tests, builds the archives and
  creates a draft release with build provenance. The owner publishes the draft.
- Install instructions in the README.

## Out of scope

Apple signing and notarization, Homebrew, deb and rpm packages, automatic updates, Windows.

## Acceptance

1. All four archives build on macOS and Linux, and the programs report the version.
2. The programs from a Linux archive pass test/nat.sh.
3. A changed archive fails the checksum check.
4. A tag that is not on `main`, or is not a version, does not produce a release.
