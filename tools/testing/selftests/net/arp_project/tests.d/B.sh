# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task B: a gateway record that comes back after its route was away.
# Sourced by arp_project_tests.sh with ARPT=B.
#
#   gb  the gateway of the "other" network: 10.0.0.1 with its own MAC

# Leave the network: link down, addresses and routes go, so the records
# of v's gateways stop being routed. Then come back with the same
# address and the same default gateway.
leave() {
	ip -n v link set eth0 down
	ip -n v addr flush dev eth0
	sleep 1
}
rejoin() {
	ip -n v link set eth0 up
	ip -n v addr add 10.0.0.2/24 dev eth0
	ip -n v route add default via 10.0.0.1
	sleep 1
}

# Put v back the way arp_project_tests.sh left it, with g1 protected.
restore_v() {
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

# T20 the host moves to another network whose gateway has the same IP and
# another MAC. The old gateway is gone, the new one answers the broadcast
# and every probe. The new gateway must be taken and reachable, without
# allow_gw_hwaddr_change.
clearlog
reset_state
resolve 10.0.0.1
sleep 0.3
P0=$(prot 10.0.0.1)
leave
PU=$(prot 10.0.0.1)
ip link set pg1 down
mkns gb 10.0.0.1/24
GB=$(nsmac gb)
rejoin
ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
sleep 4
ip netns exec v ping -c1 -W2 10.0.0.1 >/dev/null 2>&1
R=$?
sleep 0.3
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
say "T20 old $P0 (unrouted '$PU'), new gateway $GB: ping rc=$R, protected $P table $M"
ip -n v neigh show 10.0.0.1 dev eth0
check 20 "gateway changed while the route was away is taken as the new gateway" \
	bash -c "[ '$P0' = '$G1' ] && [ -z '$PU' ] && [ $R = 0 ] && [ '$P' = '$GB' ] && [ '$M' = '$GB' ] && klog | grep -q 'gateway changed while its route was away, now protecting $GB' && ! klog | grep -q 'gateway looks replaced by $GB'"
klog | grep arp_project | tail -5
ip netns del gb
ip link set pg1 up
restore_v
say "after T20 protected $(prot 10.0.0.1)"

# T20a the same leave and rejoin, but the old gateway is still there and
# somebody else answers the broadcast as well. The old address answers
# its probes, so it stays protected and the claimant is blocked. The
# table keeps the old entry across the link going down, so it is deleted
# to have v ask the whole link.
clearlog
reset_state
echo 0 > $AP/allow_multi_gw_hwaddr
resolve 10.0.0.1
sleep 0.3
P0=$(prot 10.0.0.1)
leave
PU=$(prot 10.0.0.1)
rejoin
A=02:00:00:00:00:20; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/tmp/b20a.out &
answer_ready
resolve 10.0.0.1
wait
ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
R=$?
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
say "T20a old $P0 (unrouted '$PU'), claimant $A $(cat /tmp/b20a.out): ping rc=$R, protected $P table $M"
check 20a "after a rejoin, a live old gateway keeps its protected address" \
	bash -c "[ '$P0' = '$G1' ] && [ -z '$PU' ] && [ $R = 0 ] && [ '$P' = '$G1' ] && [ '$M' = '$G1' ] && klog | grep -q 'ARP spoofing attacker detected as $A' && ! klog | grep -q 'now protecting $A'"
klog | grep arp_project | tail -5
restore_v

# T20b the old gateway answers this host once after the rejoin, then goes
# silent and somebody else answers. The rejoin no longer counts: that is
# a replacement, refused with allow_gw_hwaddr_change off.
clearlog
reset_state
resolve 10.0.0.1
sleep 0.3
P0=$(prot 10.0.0.1)
leave
rejoin
resolve 10.0.0.1
sleep 0.3
P1=$(prot 10.0.0.1)
ip -n g1 link set eth0 arp off
A=02:00:00:00:00:21; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
P=$(prot 10.0.0.1)
say "T20b old $P0, after rejoin $P1, claimant $A: protected $P"
check 20b "once the old gateway answered after a rejoin, a silent one is not replaced" \
	bash -c "[ '$P0' = '$G1' ] && [ '$P1' = '$G1' ] && [ '$P' = '$G1' ] && klog | grep -q 'gateway looks replaced by $A, refused because allow_gw_hwaddr_change is off' && ! klog | grep -q 'now protecting $A'"
klog | grep arp_project | tail -5
ip -n g1 link set eth0 arp on
restore_v
say "after task B protected $(prot 10.0.0.1)"
