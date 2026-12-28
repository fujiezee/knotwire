#!/bin/bash
# Tests NAT traversal on Linux with network namespaces. Needs root, iproute2, iptables, python3.
#
#   dev-a -- nat-a --+-- srv        Both devices sit behind their own router and even have the
#   dev-b -- nat-b --+               same private address, as in many homes.
set -euo pipefail

BIN=$(realpath "${1:?usage: test/nat.sh <folder with the binaries>}")
WORK=$(mktemp -d)
NS="kw-srv kw-nat-a kw-nat-b kw-dev-a kw-dev-b kw-lan"

cleanup() {
	pkill -f "$BIN/knotwire" || true
	pkill -f "$WORK" || true
	for n in $NS; do ip netns del "$n" 2>/dev/null || true; done
	rm -rf "$WORK" /etc/netns/kw-dev-a /etc/netns/kw-dev-b
}
trap cleanup EXIT

fail() {
	echo "FAIL: $*"
	tail -n 30 "$WORK"/*.log || true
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

for n in $NS; do
	ip netns add "$n"
	ip -n "$n" link set lo up
done
# Each device gets its own hosts file, so the machine's stays untouched.
for x in a b; do
	mkdir -p /etc/netns/kw-dev-$x
	echo "127.0.0.1 localhost" >/etc/netns/kw-dev-$x/hosts
done
ip -n kw-srv link add wan type bridge
ip -n kw-srv addr add 203.0.113.1/24 dev wan
ip -n kw-srv link set wan up
i=11
for x in a b; do
	ip link add wan netns kw-nat-$x type veth peer name port-$x netns kw-srv
	ip -n kw-srv link set port-$x master wan up
	ip -n kw-nat-$x addr add 203.0.113.$i/24 dev wan
	ip -n kw-nat-$x link set wan up
	ip link add lan netns kw-nat-$x type veth peer name eth0 netns kw-dev-$x
	ip -n kw-nat-$x addr add 192.168.10.1/24 dev lan
	ip -n kw-nat-$x link set lan up
	ip -n kw-dev-$x addr add 192.168.10.2/24 dev eth0
	ip -n kw-dev-$x link set eth0 up
	ip -n kw-dev-$x route add default via 192.168.10.1
	ip netns exec kw-nat-$x sysctl -qw net.ipv4.ip_forward=1
	i=$((i + 1))
done

# Extra arguments go to MASQUERADE. Unrequested packets from outside are dropped.
nat() {
	for x in a b; do
		local run="ip netns exec kw-nat-$x"
		$run iptables -F
		$run iptables -t nat -F
		$run iptables -t nat -A POSTROUTING -o wan -j MASQUERADE "$@"
		for chain in INPUT FORWARD; do
			$run iptables -A $chain -i wan -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
			$run iptables -A $chain -i wan -j DROP
		done
	done
}

# Blocks UDP between the two routers, but not to the server.
block() { ip netns exec kw-nat-a iptables -I FORWARD -p udp -d 203.0.113.12 -j DROP; }
unblock() { ip netns exec kw-nat-a iptables -D FORWARD -p udp -d 203.0.113.12 -j DROP; }

# A new port each time: the routers still remember the mappings of the last one.
port=47810
start() {
	port=$((port + 1))
	pkill -x knotwire || true
	for x in a b; do
		wait_for 10 "old tunnel to close" bash -c "! ip -n kw-dev-$x link show knotwire0"
		: >"$WORK/$x.log"
		ip netns exec kw-dev-$x "$BIN/knotwire" up --port $port --state "$WORK/$x/device.json" >"$WORK/$x.log" 2>&1 &
	done
}

path_is() { # the latest path of both devices
	for x in a b; do grep connected "$WORK/$x.log" | tail -n 1 | grep -q "$1" || return 1; done
}

nat
export HOME=$WORK
ip netns exec kw-srv "$BIN/knotwire-server" init --data "$WORK/server"
ip netns exec kw-srv "$BIN/knotwire-server" serve --data "$WORK/server" >"$WORK/server.log" 2>&1 &
sleep 1
for x in a b; do
	key=$("$BIN/knotwire-server" key --data "$WORK/server")
	ip netns exec kw-dev-$x "$BIN/knotwire" join --state "$WORK/$x/device.json" --server 203.0.113.1 --name $x "$key"
done
ping_b="ip netns exec kw-dev-a ping -c 1 -W 1 10.77.0.2"

echo "== Ordinary routers: direct"
start
wait_for 30 "ping" $ping_b
wait_for 30 "direct path" path_is "directly to 203.0.113"

echo "== Device names"
resolves() { ip netns exec kw-dev-a getent -s hosts:files hosts "$1" | grep -q "^10.77.0.2 "; }
wait_for 10 "the name" resolves b
resolves b.knotwire.internal || fail "the full name"
"$BIN/knotwire" names --state "$WORK/a/device.json" off
wait_for 10 "names to be off" bash -c '[ "$(cat /etc/netns/kw-dev-a/hosts)" = "127.0.0.1 localhost" ]'
"$BIN/knotwire" names --state "$WORK/a/device.json" on
wait_for 10 "names to be on" resolves b

echo "== Expired access"
python3 - "$WORK/server/network.json" <<'EOF'
import json, sys
p = sys.argv[1]
s = json.load(open(p))
[d] = [d for d in s["devices"] if d["name"] == "b"]
d["expires"] = "2020-01-01T00:00:00Z"
json.dump(s, open(p, "w"))
EOF
no_ping() { ! $ping_b; }
wait_for 15 "access to end" no_ping
grep -q "access has expired" "$WORK/b.log" || fail "the device does not say why"
"$BIN/knotwire-server" renew --data "$WORK/server" b >/dev/null
wait_for 30 "access to return" $ping_b

echo "== Symmetric routers: relay"
nat --random-fully
start
wait_for 30 "ping" $ping_b
sleep 15
path_is "through the relay" || fail "expected the relay"
$ping_b >/dev/null || fail "ping through the relay"

echo "== A download survives relay -> direct -> relay"
nat
block
start
wait_for 30 "ping" $ping_b
wait_for 20 "relay" path_is "through the relay"
mkdir "$WORK/www"
head -c 60000000 /dev/urandom >"$WORK/www/file"
ip netns exec kw-dev-b python3 -m http.server 80 --bind 10.77.0.2 --directory "$WORK/www" >/dev/null 2>&1 &
wait_for 10 "web server" ip netns exec kw-dev-a curl -sf -r 0-0 http://10.77.0.2/file
ip netns exec kw-dev-a curl -sf --limit-rate 1200k -o "$WORK/got" http://10.77.0.2/file &
download=$!
sleep 3
unblock
wait_for 30 "direct path" path_is "directly to 203.0.113"
kill -0 $download 2>/dev/null || fail "the download ended too early to test switching"
block
wait_for 30 "relay again" path_is "through the relay"
kill -0 $download 2>/dev/null || fail "the download ended too early to test switching"
wait $download || fail "download broke"
cmp "$WORK/got" "$WORK/www/file" || fail "download damaged"

echo "== Access rules"
rules() { "$BIN/knotwire-server" "$1" --data "$WORK/server" "${@:2}" >/dev/null; }
from_a() { ip netns exec kw-dev-a curl -sf -m 10 -o "$WORK/got" "http://10.77.0.2:$1/file"; }
open_a() { ip netns exec kw-dev-a curl -sfI -m 2 -o /dev/null "http://10.77.0.2:$1/file"; }
from_b() { ip netns exec kw-dev-b curl -sf -m 2 -o /dev/null http://10.77.0.1/; }
not() { ! "$@"; }
head -c 3000000 /dev/urandom >"$WORK/www/file"
ip netns exec kw-dev-b python3 -m http.server 81 --bind 10.77.0.2 --directory "$WORK/www" >/dev/null 2>&1 &
ip netns exec kw-dev-a python3 -m http.server 80 --bind 10.77.0.1 --directory "$WORK/www" >/dev/null 2>&1 &
wait_for 10 "port 81" from_a 81
wait_for 10 "access both ways" from_b
rules allow a b tcp/80
rules restrict on
wait_for 15 "port 81 to be blocked" not open_a 81
from_a 80 && cmp "$WORK/got" "$WORK/www/file" || fail "the rule does not let port 80 through"
$ping_b >/dev/null || fail "ping in the permitted direction"
if from_b; then fail "the rule works in both directions"; fi
if ip netns exec kw-dev-b ping -c 1 -W 2 10.77.0.1 >/dev/null; then fail "ping in the other direction"; fi
rules disallow 1
wait_for 15 "port 80 to be blocked" not open_a 80

echo "== A network behind a device"
# kw-lan is behind dev-b, has no route to the tunnel, and only answers its own network.
rules restrict off
ip link add lan2 netns kw-dev-b type veth peer name eth0 netns kw-lan
ip -n kw-dev-b addr add 192.168.50.1/24 dev lan2
ip -n kw-dev-b link set lan2 up
ip -n kw-lan addr add 192.168.50.10/24 dev eth0
ip -n kw-lan link set eth0 up
head -c 20000000 /dev/urandom >"$WORK/www/file"
ip netns exec kw-lan python3 -m http.server 80 --bind 192.168.50.10 --directory "$WORK/www" >/dev/null 2>&1 &
cat >"$WORK/udp.py" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if sys.argv[1] == "serve":
    s.bind(("192.168.50.10", 7))
    while True:
        b, a = s.recvfrom(9000)
        s.sendto(b, a)
s.settimeout(3)
b = bytes(range(250)) * int(sys.argv[2])
s.sendto(b, ("192.168.50.10", 7))
sys.exit(s.recv(9000) != b)
EOF
ip netns exec kw-lan python3 "$WORK/udp.py" serve &
lan() { ip netns exec kw-dev-a curl -sf -m "${1:-3}" -o "$WORK/got" http://192.168.50.10/file; }
# Asks only for the headers, so a slow machine does not look like a blocked connection.
lan_open() { ip netns exec kw-dev-a curl -sfI -m 3 -o /dev/null http://192.168.50.10/file; }
device() { "$BIN/knotwire" "$2" --state "$WORK/$1/device.json" "${@:3}" >/dev/null 2>&1 || true; }
approved() { "$BIN/knotwire-server" approve --data "$WORK/server" b 192.168.50.0/24; }
routed() { ip -n kw-dev-a route show 192.168.50.0/24 | grep -q knotwire0; }
wait_for 10 "web server on the local network" ip netns exec kw-dev-b curl -sf -r 0-0 http://192.168.50.10/file
device a accept-routes on
device b offer 192.168.50.0/24
wait_for 15 "the offer" approved
wait_for 15 "the route" routed
lan 30 && cmp "$WORK/got" "$WORK/www/file" || fail "download from the local network"
for n in 1 20; do # 20: larger than the MTU, so it travels in fragments
	ip netns exec kw-dev-a python3 "$WORK/udp.py" ask $n || fail "UDP with $((n * 250)) bytes"
done
lan_ping() { ip netns exec kw-dev-a ping -c 1 -W 2 "$1"; }
check() { ip netns exec kw-dev-a "$BIN/knotwire" check --state "$WORK/a/device.json" "$1" >"$WORK/check" 2>&1; }
explains() { ! check "$1" && grep -qE "$2" "$WORK/check" || { cat "$WORK/check"; fail "check $1 does not say: $2"; }; }
lan_ping 192.168.50.10 >/dev/null || fail "ping to the local network"
lan_ping 192.168.50.99 >/dev/null && fail "a missing machine answered a ping"
check 192.168.50.10:80 || { cat "$WORK/check"; fail "check of a working connection"; }
grep -q "through lan2 (192.168.50.1)" "$WORK/check" || fail "check does not name the interface"
explains 192.168.50.10:81 "^FAIL +b: .*refused"
explains 192.168.51.10:80 "^FAIL +network:"

key=$("$BIN/knotwire-server" key --data "$WORK/server")
mkdir -p "$WORK/c"
ip netns exec kw-dev-a "$BIN/knotwire" join --state "$WORK/c/device.json" --server 203.0.113.1:8440 --name c "$key" >/dev/null
"$BIN/knotwire-server" approve --data "$WORK/server" b 192.168.50.0/24 --for c | grep -qE "b +c +approved" || fail "the list of devices is not shown"
wait_for 15 "the network to close for a" not routed
ip -n kw-dev-a route add 192.168.50.0/24 dev knotwire0 # what a modified client could do
not lan_open || fail "the network is open to a device that is not on the list"
ip -n kw-dev-a route del 192.168.50.0/24 dev knotwire0
explains 192.168.50.10:80 "^FAIL +network: no network"
"$BIN/knotwire-server" approve --data "$WORK/server" b 192.168.50.0/24 --for c,a >/dev/null
wait_for 15 "the network to open for a" lan 10

rules allow a 192.168.50.10/32 udp/7
rules restrict on
wait_for 15 "the web server to be blocked" not lan_open
ip netns exec kw-dev-a python3 "$WORK/udp.py" ask 1 || fail "the rule does not let UDP through"
lan_ping 192.168.50.10 >/dev/null || fail "ping to an address with a rule"
lan_ping 192.168.50.1 >/dev/null && fail "ping to an address without a rule"
explains 192.168.50.10:80 "^FAIL +access rules:"
device a accept-routes off
wait_for 15 "the route to end" not routed
rules restrict off
explains 192.168.50.10:80 "accept-routes on"

echo "PASS"
