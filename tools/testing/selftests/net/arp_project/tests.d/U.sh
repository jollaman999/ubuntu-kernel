# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task G2 (2026-12-14): after a rejoin, a broadcast answered by two
# stations must not hand the gateway to whichever answered last.
# Sourced by arp_project_tests.sh with ARPT=U.
#
#   gb  the gateway of the "other" network: 10.0.0.1 with its own MAC
#   at  an attacker on that network, answering the broadcast 50 ms after
#       gb and every probe at once
#
# On the kernel with the defect the verification starts over on the last
# claimant, the old address is gone, and the first verdict after the
# rejoin takes that claimant (MOVED, or RELEARNED with
# allow_gw_hwaddr_change). T55 is the control: gb alone is taken on both.

# Answer requests for 10.0.0.1 from at's eth0 for SECS seconds: a
# broadcast one after DELAY seconds, one addressed to at at once.
# usage: ip netns exec at python3 -I -c "$U_ANSWER" SECS DELAY &
# It calls send.ready(), so answer_ready works after it.
U_ANSWER='
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
secs, delay = float(sys.argv[1]), float(sys.argv[2])
s = send.sock("eth0")
me = send.own_mac("eth0")
gw = send.ip("10.0.0.1")
s.settimeout(0.005)
send.ready()
end = time.time() + secs
due = []
nb = nu = 0
while time.time() < end:
    now = time.time()
    for d in [d for d in due if d[0] <= now]:
        s.send(d[1])
        nb += 1
    due = [d for d in due if d[0] > now]
    try:
        p = send.parse(s.recv(2048))
    except OSError:
        continue
    if not p or p["op"] != 1 or p["tpa"] != gw or p["sha"] == me:
        continue
    f = send.frame(p["sha"], me, 2, me, gw, p["sha"], p["spa"])
    if p["dst"] == send.BCAST:
        due.append((time.time() + delay, f))
    elif p["dst"] == me:
        s.send(f)
        nu += 1
print("answered broadcast", nb, "unicast", nu)
'

# Leave the network and come back with the same address and default
# gateway, as tests.d/B.sh does.
u_leave() {
	ip -n v link set eth0 down
	ip -n v addr flush dev eth0
	sleep 1
}
u_rejoin() {
	ip -n v link set eth0 up
	ip -n v addr add 10.0.0.2/24 dev eth0
	ip -n v route add default via 10.0.0.1
	sleep 1
}

# Move v to the other network: g1 gone, gb at 10.0.0.1 instead.
u_move() {
	clearlog
	reset_state
	resolve 10.0.0.1
	sleep 0.3
	P0=$(prot 10.0.0.1)
	u_leave
	ip link set pg1 down
	mkns gb 10.0.0.1/24
	GB=$(nsmac gb)
	u_rejoin
}

# Back to g1, and v the way arp_project_tests.sh left it, with g1 protected.
u_restore() {
	ip netns del gb
	ip link set pg1 up
	ip -n v addr replace 10.0.2.200/24 dev eth0
	ip -n v route replace default via 10.0.0.1
	ip -n v route replace 192.168.50.0/24 via 10.0.0.254
	ip -n v nexthop replace id 10 via 10.0.0.253 dev eth0
	ip -n v route replace 192.168.60.0/24 nhid 10
	sleep 1
	reset_state
	resolve 10.0.0.1
	sleep 0.3
}

# T53 after the rejoin gb answers the broadcast first and the attacker
# 50 ms later, then answers its probes while the old address is silent.
# Two stations claimed the gateway, so the first verdict must not move
# the protected address to either: it stays on the old one.
u_move
A=02:00:00:00:00:53; setmac $A
ip netns exec at python3 -I -c "$U_ANSWER" 10 0.05 >/tmp/u53.out &
answer_ready
ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
sleep 6
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
wait
say "T53 old $P0, new gateway $GB, attacker $A $(cat /tmp/u53.out): protected $P table '$M'"
klog | grep arp_project | tail -6
check 53 "after a rejoin, a gateway claimed by two stations is not moved to the last one" \
	bash -c "[ '$P0' = '$G1' ] && [ '$P' = '$G1' ] && [ '$M' != '$A' ] && klog | grep -q 'more than one station claimed the gateway, last $A, protected address kept' && ! klog | grep -q 'now protecting $A'"

# T56 the attacker has gone quiet. The contested verdict did not use up
# the rejoin, so gb alone answering the next broadcast is taken.
clearlog
resolve 10.0.0.1
sleep 6
ip netns exec v ping -c1 -W2 10.0.0.1 >/dev/null 2>&1
R=$?
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
say "T56 attacker quiet, new gateway $GB: ping rc=$R, protected $P table '$M'"
klog | grep arp_project | tail -4
check 56 "once only the new gateway answers, the rejoin still takes it" \
	bash -c "[ $R = 0 ] && [ '$P' = '$GB' ] && [ '$M' = '$GB' ] && klog | grep -q 'gateway changed while its route was away, now protecting $GB'"
u_restore
say "after T53/T56 protected $(prot 10.0.0.1)"

# T54 the same race with allow_gw_hwaddr_change on: RELEARNED must not
# take the last claimant either.
u_move
echo 1 > $AP/allow_gw_hwaddr_change
A=02:00:00:00:00:54; setmac $A
ip netns exec at python3 -I -c "$U_ANSWER" 10 0.05 >/tmp/u54.out &
answer_ready
ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
sleep 6
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
wait
echo 0 > $AP/allow_gw_hwaddr_change
say "T54 change on, old $P0, new gateway $GB, attacker $A $(cat /tmp/u54.out): protected $P table '$M'"
klog | grep arp_project | tail -6
check 54 "with allow_gw_hwaddr_change, a gateway claimed by two stations is not relearned" \
	bash -c "[ '$P0' = '$G1' ] && [ '$P' = '$G1' ] && [ '$M' != '$A' ] && klog | grep -q 'more than one station claimed the gateway, last $A, protected address kept' && ! klog | grep -q 'now protecting $A'"
u_restore
say "after T54 protected $(prot 10.0.0.1)"

# T55 control (passes before the fix too): the same move with no
# attacker. gb alone answers and is taken on the first verdict.
u_move
ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
sleep 6
ip netns exec v ping -c1 -W2 10.0.0.1 >/dev/null 2>&1
R=$?
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
say "T55 control, old $P0, new gateway $GB: ping rc=$R, protected $P table '$M'"
klog | grep arp_project | tail -4
check 55 "control: with no second claimant the new gateway is taken after a rejoin" \
	bash -c "[ '$P0' = '$G1' ] && [ $R = 0 ] && [ '$P' = '$GB' ] && [ '$M' = '$GB' ] && klog | grep -q 'gateway changed while its route was away, now protecting $GB' && ! klog | grep -q 'more than one station claimed the gateway'"
u_restore
say "after task U protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
