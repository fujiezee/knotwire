#!/bin/bash
# Installs, kills and removes the real service. Uses sudo; meant for CI and spare machines.
# Usage: test/service.sh <folder with the built programs>
set -euo pipefail
bin=$(cd "$1" && pwd)
dir=$(mktemp -d)
state="$dir/a folder/device.json"
case $(uname) in
Darwin) program=/Library/PrivilegedHelperTools/knotwire definition=/Library/LaunchDaemons/io.github.fujiezee.knotwire.plist ;;
*) program=/usr/local/lib/knotwire/knotwire definition=/etc/systemd/system/knotwire.service ;;
esac
fail() {
	echo "FAIL: $*"
	sudo cat /var/log/knotwire.log 2>/dev/null || sudo journalctl -u knotwire -n 30 --no-pager || true
	exit 1
}
if [ -e "$definition" ]; then
	echo "Knotwire is already installed here"
	exit 1
fi
trap 'sudo "$bin/knotwire" uninstall >/dev/null 2>&1 || true; kill "$server" 2>/dev/null || true' EXIT

"$bin/knotwire-server" init --data "$dir/server"
"$bin/knotwire-server" serve --data "$dir/server" --listen 127.0.0.1:18440 &
server=$!
sleep 1
cp /etc/hosts "$dir/hosts"

echo "== Refused before joining"
if sudo "$bin/knotwire" install --state "$state"; then fail "installed without a network"; fi
[ ! -e "$definition" ] || fail "left a service behind"

"$bin/knotwire" join --state "$state" --server 127.0.0.1:18440 --name test \
	"$("$bin/knotwire-server" key --data "$dir/server")"

# A second member, which only has to appear by name.
"$bin/knotwire" join --state "$dir/other/device.json" --server 127.0.0.1:18440 --name kw-other \
	"$("$bin/knotwire-server" key --data "$dir/server")"

echo "== Install"
sudo "$bin/knotwire" install --state "$state"
pid=$(pgrep -f "^$program up") || fail "not running"
[ -z "$(find "$program" "$(dirname "$program")" -maxdepth 0 \( ! -user root -o -perm -002 \) ! -perm -1000)" ] ||
	fail "others can change the program"
[ "$(uname)" = Darwin ] || systemctl is-enabled knotwire || fail "not enabled at boot"

for _ in $(seq 10); do
	if grep -q "kw-other.knotwire.internal kw-other" /etc/hosts; then break; fi
	sleep 1
done
python3 -c 'import socket; print(socket.gethostbyname("kw-other"))' | grep "^10.77." || fail "the name does not resolve"

echo "== Restarted after a crash"
sudo kill -9 "$pid"
for _ in $(seq 25); do
	sleep 1
	new=$(pgrep -f "^$program up" || true)
	[ -z "$new" ] || break
done
[ -n "$new" ] && [ "$new" != "$pid" ] || fail "did not come back"

echo "== Install again"
sudo "$bin/knotwire" install --state "$state"

echo "== Uninstall"
sudo "$bin/knotwire" uninstall
if pgrep -f "^$program up" || [ -e "$program" ] || [ -e "$definition" ]; then fail "not removed"; fi
cmp /etc/hosts "$dir/hosts" || fail "the hosts file was not restored"
[ -s "$state" ] || fail "the device file is gone"
echo PASS
