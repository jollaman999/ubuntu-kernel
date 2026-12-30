# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# T40 a gateway that answers later than ARP_PROBE_WINDOW is still learnt (P1)
# T41 a claim from a multicast sender address opens no verification (S6)
# T42 a namespace changing routes over and over: walks spaced out, new gateway still followed (S4)
# T42a a gateway that answered before its record was made
# Sourced by arp_project_tests.sh with ARPT=P. Uses its functions and namespaces.

# T40: at answers for 10.0.0.77 half a second after each request.
clearlog
reset_state
A=02:00:00:00:00:40; setmac $A
ip -n v route add 192.168.77.0/24 via 10.0.0.77
sleep 1
t40_learnt() { [ "$(prot 10.0.0.77)" = "$A" ] && [ "$(neighmac 10.0.0.77)" = "$A" ]; }
ip netns exec at python3 -I -c '
import os, signal, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
s = send.sock("eth0")
me = send.own_mac("eth0")
gw = send.ip("10.0.0.77")
s.settimeout(0.05)
end = time.time() + 60
def stop(*_):
    global end
    end = 0
signal.signal(signal.SIGTERM, stop)
send.ready()
n = 0
while time.time() < end:
    try:
        p = send.parse(s.recv(2048))
    except OSError:
        continue
    if not p or p["op"] != 1 or p["tpa"] != gw or p["sha"] == me:
        continue
    time.sleep(0.5)
    s.send(send.frame(p["sha"], me, 2, me, gw, p["sha"], p["spa"]))
    n += 1
print("answered late", n)
' > /tmp/t40.out &
AT=$!
answer_ready
ip -n v neigh del 10.0.0.77 dev eth0 2>/dev/null
ip netns exec v ping -c2 -W3 10.0.0.77 >/dev/null 2>&1
wait_for 30 t40_learnt
stop $AT
say "t40 $(cat /tmp/t40.out), protected '$(prot 10.0.0.77)', table '$(neighmac 10.0.0.77)'"
check 40 "gateway answering 500ms late is learnt and protected" \
	bash -c "[ '$(prot 10.0.0.77)' = '$A' ] && [ '$(neighmac 10.0.0.77)' = '$A' ]"
ip -n v route del 192.168.77.0/24 via 10.0.0.77

# T41: a direct veth pair, so no bridge drops the multicast link source.
clearlog
ip netns add sv
ip netns add sa
ip link add eth0 netns sv type veth peer name eth0 netns sa
ip -n sv link set lo up; ip -n sa link set lo up
ip -n sv link set eth0 up; ip -n sa link set eth0 up
ip -n sv addr add 10.9.0.2/24 dev eth0
ip -n sa addr add 10.9.0.1/24 dev eth0
ip -n sv route add default via 10.9.0.1
sleep 1
ip netns exec sv ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
sleep 0.5
SA=$(nsmac sa)
M=01:00:5e:00:00:41
ip netns exec sa python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
s = send.sock("eth0")
m = send.mac(sys.argv[1])
gw = send.ip("10.9.0.1")
s.settimeout(0.05)
send.ready()
end = time.time() + 4
n = 0
while time.time() < end:
    try:
        p = send.parse(s.recv(2048))
    except OSError:
        continue
    if not p or p["op"] != 1 or p["tpa"] != gw or p["dst"] != send.BCAST:
        continue
    s.send(send.frame(p["sha"], m, 2, m, gw, p["sha"], p["spa"]))
    n += 1
print("multicast answers", n)
' "$M" > /tmp/t41.out &
answer_ready
say "t41 before: $(ip -n sv neigh show 10.9.0.1 dev eth0)"
# sa first, or a request of its own puts the entry back before the ping
ip -n sa neigh flush dev eth0
ip -n sv neigh del 10.9.0.1 dev eth0
say "t41 after del rc=$?: $(ip -n sv neigh show 10.9.0.1 dev eth0)"
ip netns exec sv ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
say "t41 after ping: $(ip -n sv neigh show 10.9.0.1 dev eth0)"
wait
P41=$(awk '$2 == "10.9.0.1" {print $3}' $AP/protected_gw_hwaddr)
say "t41 $(cat /tmp/t41.out), protected '$P41'"
klog | grep arp_project | tail -4
check 41 "multicast sender answering the broadcast opens no verification" \
	bash -c "grep -q 'multicast answers [1-9]' /tmp/t41.out && ! klog | grep -q '$M is claiming the gateway' && [ '$P41' = '$SA' ]"
ip netns del sv
ip netns del sa

# T42: sw has 4000 routes, each its own fib_info; one route flaps over
# and over until it is stopped. ARP_GW_SYNC_GAP keeps the walks of sw about a second
# apart. A gateway added in the middle of the storm, with traffic to it from
# then on, is protected within 2 seconds. The storm notes when each of its
# changes was made: it counts as one only if no second between the gateway
# and the verdict went by without a change, and is run again otherwise.
t42_now() { local u; read -r u _ < /proc/uptime; echo "${u/./}"; }   # in 10 ms
t42_prot() { awk -v n="$SWNS" -v g="$1" '$4 == n && $2 == g {print $3}' $AP/protected_gw_hwaddr; }
t42_entry() { ip -n $SW neigh show "$1" dev eth0; }
t42_after() { [ "$(tail -n1 /tmp/t42.storm)" -gt "$1" ]; }
for i in $(seq 1 4000); do echo "route add 10.$((i / 250 + 100)).$((i % 250)).0/24 via 10.0.0.1 metric $i"; done > /tmp/t42.batch
clearlog
HELD=0
for k in 1 2 3; do
	SW=sw$k
	mkns $SW 10.0.0.42/24
	SWNS=$(ip netns exec $SW readlink /proc/self/ns/net | tr -dc 0-9)
	ip -n $SW -batch /tmp/t42.batch
	sleep 2
	B0=$(date +%s%N)
	for i in $(seq 1 100); do ip -n v link set lo up; done
	B1=$(date +%s%N)
	ip netns exec $SW bash -c '
		end=$((SECONDS + 300))
		while [ $SECONDS -lt $end ]; do
			ip route replace 10.99.0.0/24 via 10.0.0.1 metric 9 && read -r u _ < /proc/uptime && echo "${u/./}"
			ip route del 10.99.0.0/24 && read -r u _ < /proc/uptime && echo "${u/./}"
			sleep 0.02
		done' > /tmp/t42.storm &
	FL=$!
	# another namespace's own RTNL users during the storm
	T0=$(date +%s%N)
	for i in $(seq 1 100); do ip -n v link set lo up; done
	T1=$(date +%s%N)
	sleep 2
	ip -n $SW route add 192.168.42.0/24 via 10.0.0.254
	TA=$(t42_now)
	ip netns exec $SW ping -i 0.2 -w 2 10.0.0.254 >/dev/null 2>&1 &
	PG=$!
	SEEN=never
	while :; do
		P42=$(t42_prot 10.0.0.254)
		TR=$(t42_now)
		[ $SEEN = never ] && [ -n "$P42" ] && SEEN=$(((TR - TA) * 10))ms
		[ $((TR - TA)) -lt 200 ] || break
		sleep 0.1
	done
	wait_for 5 t42_after $TR
	stop $FL
	wait $PG
	awk -v a=$TA -v b=$TR '
		NR == 1 { f = $1 }
		NR > 1 && $1 >= a && p <= b { n++; if ($1 - p > g) g = $1 - p }
		{ p = $1 }
		END { print n + 0, g * 10, (NR && f <= a && p >= b && g < 100) ? 1 : 0 }' /tmp/t42.storm > /tmp/t42.held
	read -r CH GAP HELD < /tmp/t42.held
	say "t42 100 rtnl ops in v took $(( (B1 - B0) / 1000000 ))ms before the storm, $(( (T1 - T0) / 1000000 ))ms during it"
	say "t42 storm of $(wc -l < /tmp/t42.storm) changes, $CH from the new gateway to the verdict $(((TR - TA) * 10))ms later, at most ${GAP}ms apart; protected '$P42', first seen $SEEN after the route"
	[ $HELD = 1 ] && break
	say "t42 the storm did not last until the verdict, again"
	[ $k = 3 ] || ip netns del $SW
done
if [ $HELD = 1 ]; then
	check 42 "gateway added during a route storm protected within 2 seconds" test "$P42" = "$G2"
else
	no 42 "no route storm that lasted until the verdict in $k tries"
fi

# T42a the gateway answered before its record was made: the entry is failed
# with the record, whoever wrote it, and nothing is protected yet. The next
# packet asks again, and the answer to that is protected.
t42_settled() { [ -n "$(t42_prot 10.0.0.253)" ] || ! t42_entry 10.0.0.253 | grep -qE 'REACHABLE|STALE|DELAY|PROBE'; }
ip netns exec $SW ping -c1 -W1 10.0.0.253 >/dev/null 2>&1
E0=$(t42_entry 10.0.0.253)
ip -n $SW route add 192.168.43.0/24 via 10.0.0.253
wait_for 10 t42_settled
E1=$(t42_entry 10.0.0.253)
P1=$(t42_prot 10.0.0.253)
ip netns exec $SW ping -c1 -W1 10.0.0.253 >/dev/null 2>&1
R=$?
sleep 0.3
P2=$(t42_prot 10.0.0.253)
E2=$(t42_entry 10.0.0.253)
say "t42a before the route [$E0], with the record [$E1] protected '$P1'; after one ping rc=$R [$E2] protected '$P2'"
check 42a "a gateway that answered before its record was made is protected by the next packet" \
	bash -c "echo '$E0' | grep -q 'lladdr $G2 REACHABLE' && [ $R = 0 ] && [ '$P2' = '$G2' ] && echo '$E2' | grep -q 'lladdr $G2 '"
ip netns del $SW
