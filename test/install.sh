#!/bin/bash
# Sets up a real server and a real device with scripts/install.sh, as on a new machine. Changes the
# system; meant for CI and spare machines. Usage: test/install.sh <folder from scripts/release.sh>
set -euo pipefail
release=$(cd "$1" && pwd)
work=$(mktemp -d)
state=$HOME/.knotwire/device.json
sudo=sudo
[ "$(id -u)" != 0 ] || sudo=
case $(uname) in
Darwin) lib=/Library/PrivilegedHelperTools data=$HOME/.knotwire-server ;;
*) lib=/usr/local/lib/knotwire data=/var/lib/knotwire-server ;;
esac
fail() {
	echo "FAIL: $*"
	if [ "$(uname)" = Darwin ]; then
		for s in knotwire knotwire-server; do $sudo launchctl print "system/io.github.fujiezee.$s" || true; done
		ls -l /var/log/knotwire* || true
		$sudo tail -n 30 /var/log/knotwire*.log || true
	else
		$sudo journalctl -u knotwire -u knotwire-server -n 40 --no-pager || true
	fi
	exit 1
}
wait_for() { # seconds, description, command...
	local end=$((SECONDS + $1)) what=$2
	shift 2
	until "$@" >/dev/null 2>&1; do
		[ $SECONDS -lt $end ] || fail "timeout: $what"
		sleep 0.5
	done
}
for p in "$lib/knotwire" "$lib/knotwire-server" "$state" "$data" /usr/local/bin/knotwire; do
	[ ! -e "$p" ] || { echo "Knotwire is already on this machine: $p"; exit 1; }
done
cleanup() {
	$sudo /usr/local/bin/knotwire uninstall || true
	$sudo /usr/local/bin/knotwire-server uninstall || true
	$sudo rm -f /usr/local/bin/knotwire /usr/local/bin/knotwire-server
	rm -rf "$work"
}
run() { KNOTWIRE_DOWNLOAD="file://$from" sh -s -- "$@" <"$release/install.sh"; }
server() { $sudo /usr/local/bin/knotwire-server "$@"; }

echo "== A changed download is refused"
cp -R "$release" "$work/changed"
for f in "$work"/changed/*.tar.gz; do echo x >>"$f"; done
from=$work/changed
if run server; then fail "installed a changed program"; fi
[ ! -e /usr/local/bin/knotwire ] || fail "left a program behind"
from=$release
if run nonsense; then fail "accepted an unknown argument"; fi
[ ! -e /usr/local/bin/knotwire ] || fail "left a program behind"

trap cleanup EXIT
echo "== Server"
run server --address 127.0.0.1 | tee "$work/server" || fail "the server was not installed"
grep -q "Password for the admin page" "$work/server" || fail "no password"
if [ "$(uname)" = Linux ]; then
	[ "$(ps -o user= -p "$(pgrep -f "^$lib/knotwire-server")")" = knotwire ] || fail "the server runs as another user"
	systemctl is-enabled knotwire-server
fi

echo "== Device, with the line that the server printed"
line=$(grep -o "sh -s -- 'kw-.*'" "$work/server") || fail "no line for a device"
key=${line#*\'} key=${key%\'}
run "$key" || fail "the device was not installed"
online() { /usr/local/bin/knotwire status | grep -q "this device" && server devices | grep -q "$(hostname | cut -d. -f1 | tr '[:upper:]' '[:lower:]' | cut -c1-8)"; }
wait_for 20 "the device" online
[ -O "$state" ] || fail "the device file belongs to someone else"

echo "== Files after commands with sudo"
server allow '*' '*' all >/dev/null
server add-account studio >/dev/null
[ -z "$($sudo find "$data" ! -user "$($sudo ls -ld "$data" | awk '{print $3}')")" ] || fail "files of another user"
server key 2>/dev/null | grep -qx 'kw-.*@127.0.0.1:8440' || fail "the key has no address"

echo "== Restarted after a crash"
for p in knotwire knotwire-server; do
	old=$(pgrep -f "^$lib/$p ")
	$sudo kill -9 "$old"
	wait_for 25 "$p to come back" bash -c "new=\$(pgrep -f '^$lib/$p ') && [ \"\$new\" != $old ]"
done

echo "== Update"
before=$(server devices | awk 'NR == 2 {print $1, $2}')
$sudo cp -p "$state" "$work/device.json"
run >"$work/update"
grep -q "server is running" "$work/update" || fail "the server was not updated"
if grep -q "kw-" "$work/update"; then fail "an update made a new key"; fi
$sudo cmp "$state" "$work/device.json" || fail "the device changed"
[ "$(server devices | awk 'NR == 2 {print $1, $2}')" = "$before" ] || fail "the network changed"
server key 2>/dev/null | grep -q '@127.0.0.1:8440$' || fail "the address is gone"

echo "== Uninstall"
server uninstall
$sudo /usr/local/bin/knotwire uninstall
if pgrep -f "^$lib/knotwire" || [ -e "$lib/knotwire" ] || [ -e "$lib/knotwire-server" ]; then fail "not removed"; fi
$sudo test -s "$data/network.json" || fail "the data is gone"
echo PASS
