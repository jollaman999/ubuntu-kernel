# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Lock review (2026-12-29), F1: a packet judged before its gateway was
# guarded writes the table after the gateway's entry was settled.
# Sourced by arp_project_tests.sh with ARPT=Z.
#
# The window is between arp_gw_check() and the table update of one packet,
# a microsecond or so, so on an ordinary kernel these pass with or without
# the fix nearly every time (the old kernel left the claimant in 2 of 300).
# What they check there is that with somebody claiming the gateway as fast
# as it can, bringing a gateway under protection always leaves the table
# off the claimant, and that settling the entry twice throws out nothing
# it should not. With a delay put into the window (test_delay below, a
# patch that is not in the tree) T85 to T88 fail every time without the fix.
#
#   at  floods requests from the gateway's address with its own MAC
#   g1  in T88 floods requests of its own, as the gateway

Z_N=${Z_N:-5}

if ! { taskset -c 0 true && taskset -c 1 true; } 2>/dev/null; then
	say "T85 to T89 skipped: need CPU 0 and CPU 1"
	return 0
fi

# usage: ip netns exec NS python3 -I -c "$Z_FLOOD" SHA SPA TPA SECS DST &
# One request after another, sent to DST alone so that nobody else on the
# link spends time on them. Calls send.ready().
Z_FLOOD='
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
sha, spa, tpa = send.mac(sys.argv[1]), send.ip(sys.argv[2]), send.ip(sys.argv[3])
s = send.sock("eth0")
f = send.frame(send.mac(sys.argv[5]), sha, 1, sha, spa, b"\0" * 6, tpa)
send.ready()
end = time.time() + float(sys.argv[4])
while time.time() < end:
    s.send(f)
'
# Flood from CPU 0, everything else from CPU 1: the sender runs the receive
# path of v itself. The timer of the sync work would be taken over by CPU 0
# whenever CPU 1 is idle, and the work then waits for the receive path to be
# done instead of running beside it, so a loop keeps CPU 1 from idling.
z_flood() { # z_flood NS SHA SPA TPA
	ip netns exec "$1" taskset -c 0 python3 -I -c "$Z_FLOOD" "$2" "$3" "$4" 120 "$VMAC" &
	Z_PID=$!
	answer_ready
	nice -n 19 bash -c "while :; do :; done" &
	Z_SPIN=$!
	sleep 0.3
}
z_stop() { kill "$Z_PID" "$Z_SPIN" 2>/dev/null; wait "$Z_PID" "$Z_SPIN" 2>/dev/null; }
z_dropped() { ip netns exec v awk '/^TcpExt/ {if (!h) {split($0, k); h = 1} else for (i in k) if (k[i] == "ArpGwEntryDropped") print $i}' /proc/net/netstat; }

Z_AFF=$(taskset -pc $$ | sed 's/.*: //')
taskset -pc 1 $$ >/dev/null

# T85 the default route goes away, the claimant takes the entry, and the
# route comes back while the claimant keeps on.
clearlog
reset_state
resolve 10.0.0.1
sleep 0.3
P0=$(prot 10.0.0.1)
A=02:00:00:00:00:85; setmac $A
z_flood at $A 10.0.0.1 10.0.0.2
POIS=0; LEFT=0
for i in $(seq 1 $Z_N); do
	ip -n v route del default
	sleep 1.4
	[ "$(neighmac 10.0.0.1)" = "$A" ] && POIS=$((POIS + 1))
	ip -n v route add default via 10.0.0.1
	sleep 1.4
	[ "$(neighmac 10.0.0.1)" = "$A" ] && LEFT=$((LEFT + 1))
done
z_stop
P=$(prot 10.0.0.1)
say "T85 $Z_N times: on the claimant while routeless $POIS, still there once the route is back $LEFT, protected $P0 then $P"
check 85 "a claimant that never stops does not keep the entry when the route comes back" \
	bash -c "[ $POIS = $Z_N ] && [ $LEFT = 0 ] && [ '$P0' = '$G1' ] && [ '$P' = '$G1' ]"

# T86 gateways nobody has routed through before, one after another, each
# claimed all the while. Afterwards each is learnt as what it is.
clearlog
reset_state
GM=$(nsmac gm)
A=02:00:00:00:00:86; setmac $A
POIS=0; LEFT=0; LEARNT=0
for i in $(seq 1 $Z_N); do
	g=10.0.2.$((i + 20))
	ip -n v neigh del $g dev eth0 2>/dev/null
	z_flood at $A $g 10.0.0.2
	[ "$(neighmac $g)" = "$A" ] && POIS=$((POIS + 1))
	ip -n v route add 172.20.$i.0/24 via $g
	sleep 1.4
	[ "$(neighmac $g)" = "$A" ] && LEFT=$((LEFT + 1))
	z_stop
	ip netns exec v ping -c1 -W1 $g >/dev/null 2>&1
	[ "$(prot $g)" = "$GM" ] && [ "$(neighmac $g)" = "$GM" ] && LEARNT=$((LEARNT + 1))
done
for i in $(seq 1 $Z_N); do ip -n v route del 172.20.$i.0/24; done
say "T86 $Z_N new gateways: on the claimant before the route $POIS, still there after it $LEFT, learnt right $LEARNT"
check 86 "a new gateway's entry is not left on a claimant that never stops, and the gateway is learnt" \
	bash -c "[ $POIS = $Z_N ] && [ $LEFT = 0 ] && [ $LEARNT = $Z_N ]"

# T87 the same with arp_project_enable off and on again.
clearlog
reset_state
sleep 1
resolve 10.0.0.1
sleep 0.3
A=02:00:00:00:00:87; setmac $A
z_flood at $A 10.0.0.1 10.0.0.2
POIS=0; LEFT=0
for i in $(seq 1 $Z_N); do
	echo 0 > $AP/arp_project_enable
	sleep 0.5
	[ "$(neighmac 10.0.0.1)" = "$A" ] && POIS=$((POIS + 1))
	echo 1 > $AP/arp_project_enable
	sleep 1.6
	[ "$(neighmac 10.0.0.1)" = "$A" ] && LEFT=$((LEFT + 1))
done
z_stop
P=$(prot 10.0.0.1)
say "T87 $Z_N times: on the claimant while off $POIS, still there once on $LEFT, protected $P"
check 87 "a claimant that never stops does not keep the entry when arp_project_enable goes back on" \
	bash -c "[ $POIS = $Z_N ] && [ $LEFT = 0 ] && [ '$P' = '$G1' ]"

# T88 clear_gw_hwaddr while the gateway itself keeps asking for this host.
# Its requests passed as the protected address until then. The entry must
# not come back on that address with nothing protected: after a router
# swap that is the old router, and refreshing the entry would learn it.
# T88b takes the other path a request can write the table from, a proxied
# one. ignore_proxy_arp is off, so the answer is given.
z_clear() { # z_clear TPA
	KEPT=0; HAD=0
	for i in $(seq 1 $Z_N); do
		resolve 10.0.0.1
		z_flood g1 "$G1" 10.0.0.1 "$1"
		[ "$(prot 10.0.0.1)" = "$G1" ] && [ "$(neighmac 10.0.0.1)" = "$G1" ] && HAD=$((HAD + 1))
		echo 1 > $AP/clear_gw_hwaddr
		sleep 0.3
		[ -n "$(neighmac 10.0.0.1)" ] && [ -z "$(prot 10.0.0.1)" ] && KEPT=$((KEPT + 1))
		z_stop
	done
}
clearlog
reset_state
z_clear 10.0.0.2
say "T88 $Z_N times: protected and in the table before $HAD, in the table with nothing protected after the clear $KEPT"
check 88 "clear_gw_hwaddr leaves no entry behind while the gateway keeps asking" \
	bash -c "[ $HAD = $Z_N ] && [ $KEPT = 0 ]"

ip netns exec v sysctl -qw net.ipv4.ip_forward=1
ip -n v link add dm0 type veth peer name dm1
ip -n v link set dm1 up
ip -n v link set dm0 up
ip -n v addr add 10.9.0.1/24 dev dm0
ip netns exec v sysctl -qw net.ipv4.conf.eth0.proxy_arp=1
sleep 0.5
clearlog
z_clear 10.9.0.5
ip netns exec v sysctl -qw net.ipv4.conf.eth0.proxy_arp=0
ip netns exec v sysctl -qw net.ipv4.ip_forward=0
ip -n v link del dm0
say "T88b $Z_N times: before $HAD, after the clear $KEPT"
check 88b "the same with requests this host answers by proxy" \
	bash -c "[ $HAD = $Z_N ] && [ $KEPT = 0 ]"

# T89 control: what settling twice must leave alone. A route through a new
# gateway comes up while three other entries are there: the default
# gateway's, a neighbour's that is no gateway, and one set by hand for a
# gateway routed earlier that nothing is protected for.
clearlog
reset_state
sleep 1
resolve 10.0.0.1
NB=02:00:00:00:00:8a
ip -n v neigh replace 10.0.0.66 lladdr $NB dev eth0 nud stale
ip -n v neigh del 10.0.2.32 dev eth0 2>/dev/null
ip -n v route add 172.21.1.0/24 via 10.0.2.31
sleep 1.4
H=02:00:00:00:00:89
ip -n v neigh replace 10.0.2.31 lladdr $H dev eth0 nud stale
D0=$(z_dropped)
ip -n v route add 172.21.2.0/24 via 10.0.2.32
sleep 1.4
D1=$(z_dropped)
ip netns exec v ping -c1 -W1 10.0.2.32 >/dev/null 2>&1
R=$?
M1=$(neighmac 10.0.0.1); M2=$(neighmac 10.0.0.66); M3=$(neighmac 10.0.2.31)
say "T89 dropped $D0 then $D1, default gateway $M1, neighbour $M2, set by hand $M3, new gateway ping rc=$R protected $(prot 10.0.2.32)"
check 89 "control: a new gateway costs no other entry its place and is learnt" \
	bash -c "[ '$D0' = '$D1' ] && [ '$M1' = '$G1' ] && [ '$M2' = '$NB' ] && [ '$M3' = '$H' ] && [ $R = 0 ] && [ '$(prot 10.0.2.32)' = '$GM' ]"
ip -n v route del 172.21.1.0/24
ip -n v route del 172.21.2.0/24
ip -n v neigh del 10.0.2.31 dev eth0 2>/dev/null
ip -n v neigh del 10.0.0.66 dev eth0 2>/dev/null

taskset -pc "$Z_AFF" $$ >/dev/null
sleep 1
reset_state
resolve 10.0.0.1
say "after task Z protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
