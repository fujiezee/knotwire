#!/bin/sh
# Installs or updates Knotwire on macOS and Linux.
#
#   install.sh                       install the programs, or update what is installed
#   install.sh <join key>            also connect this device
#   install.sh server [<options>]    also set up a server; options as in: knotwire-server install
#
# It asks for the administrator's password through sudo when it needs it.
set -eu

fail() { echo "install: $*" >&2; exit 1; }

root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }

# The device file belongs to the person, also when the whole script runs with sudo.
person() {
	if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
		sudo -H -u "$SUDO_USER" "$@"
	else
		"$@"
	fi
}

# Everything is in a function, so a download of this script that stops halfway does nothing.
main() {
	from=${KNOTWIRE_DOWNLOAD:-https://github.com/fujiezee/knotwire/releases/latest/download}
	bin=/usr/local/bin
	mode=update
	case ${1:-} in
	'') ;;
	server) mode=server; shift ;;
	kw-*@*) mode=device ;;
	kw-*) fail "this join key has no address; use: knotwire join --server <address> <join key>" ;;
	*) fail "unknown argument $1; give a join key, or: server" ;;
	esac

	system=$(uname -s | tr '[:upper:]' '[:lower:]')
	machine=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
	case $system/$machine in
	darwin/amd64 | darwin/arm64)
		lib=/Library/PrivilegedHelperTools ;;
	linux/amd64 | linux/arm64)
		lib=/usr/local/lib/knotwire ;;
	*) fail "there is no program for $system on $machine" ;;
	esac
	[ "$(id -u)" = 0 ] || command -v sudo >/dev/null || fail "run this as root"

	name=knotwire_${system}_$machine
	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	echo "Downloading Knotwire"
	for f in "$name.tar.gz" SHA256SUMS; do
		curl -fsSL -o "$work/$f" "$from/$f" || fail "cannot download $from/$f"
	done
	want=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS")
	if command -v sha256sum >/dev/null; then got=$(sha256sum "$work/$name.tar.gz"); else got=$(shasum -a 256 "$work/$name.tar.gz"); fi
	[ -n "$want" ] && [ "${got%% *}" = "$want" ] || fail "the download does not match its checksum; nothing was installed"
	tar -xzf "$work/$name.tar.gz" -C "$work"
	root mkdir -p "$bin"
	root install -m 755 "$work/$name/knotwire" "$work/$name/knotwire-server" "$bin/"
	echo "Installed $("$bin/knotwire" version) in $bin"

	# Commands must not read the rest of this script, which may come through a pipe.
	case $mode in
	device)
		person "$bin/knotwire" join "$1" </dev/null
		root "$bin/knotwire" install </dev/null
		;;
	server) root "$bin/knotwire-server" install "$@" </dev/null ;;
	update)
		done=
		if [ -e "$lib/knotwire" ]; then root "$bin/knotwire" install </dev/null; done=1; fi
		if [ -e "$lib/knotwire-server" ]; then root "$bin/knotwire-server" install </dev/null; done=1; fi
		[ -n "$done" ] || echo "Next, run this again with a join key to connect this device, or with server to set up a server."
		;;
	esac
}

main "$@"
