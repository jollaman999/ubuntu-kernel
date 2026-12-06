# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task D: an accepted further port replying unasked loses its place among
# the accepted ports, but the ARP entry holding it is not turned failed.
# Sourced by arp_project_tests.sh with ARPT=D.

# T22 Y answers v's broadcast and every probe and is accepted as another
# port (as in T8). The table is pointed at Y, then one reply nobody asked
# for is sent with Y as both the link source and the sender. Y must leave
# alt_gw_hwaddr while the entry stays valid and still holds Y.
clearlog
reset_state
resolve 10.0.0.1
Y=02:00:00:00:00:22; setmac $Y
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
ACC=$(grep -c "$Y" $AP/alt_gw_hwaddr)
ip -n v neigh replace 10.0.0.1 lladdr $Y dev eth0 nud reachable
B=$(ip -n v neigh show 10.0.0.1 dev eth0)
ip netns exec at $SEND send eth0 reply $Y 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
sleep 0.5
S=$(ip -n v neigh show 10.0.0.1 dev eth0)
GONE=$(grep -c "$Y" $AP/alt_gw_hwaddr)
say "T22 accepted $ACC, alt after $GONE, before [$B] after [$S]"
klog | grep arp_project | tail -5
check 22 "accepted port replying unasked leaves alt, the entry holding it stays valid" \
	bash -c "[ $ACC = 1 ] && [ $GONE = 0 ] && \
		klog | grep -q '$Y was a gateway port but answered unasked, dropped' && \
		echo '$S' | grep -q 'lladdr $Y' && \
		echo '$S' | grep -q -E 'REACHABLE|STALE|DELAY|PROBE' && \
		! klog | grep -q 'Deleting gateway from ARP table'"
ip -n v neigh del 10.0.0.1 dev eth0
reset_state
resolve 10.0.0.1
sleep 0.3
say "after task D protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
