# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task C. Sourced by arp_project_tests.sh with ARPT=C. Uses its functions and namespaces.
#
# T25  a permanent entry the administrator set for the gateway is not turned
#      failed by a packet off the link, on the EVICTED path (an accepted port
#      replying unasked) or on the ATTACKER path (a verdict with multi off).
#      T25b: an ordinary entry on the EVICTED path is kept too (task D: the
#      EVICTED path no longer touches the ARP table at all).
# T26  an address on the block list that is now protected is let through and
#      unblocked.

# T25 accepted port replies unasked while the table holds it as permanent
clearlog
reset_state
resolve 10.0.0.1
Y=02:00:00:00:00:25; setmac $Y
ip netns exec at $SEND answer eth0 10.0.0.1 60 10.0.0.2 >/dev/null &
AT=$!
answer_ready
resolve 10.0.0.1
wait_for 30 accepted $Y
stop $AT
sleep 0.5
ACC=$(grep -c "$Y" $AP/alt_gw_hwaddr)
ip -n v neigh replace 10.0.0.1 lladdr $Y dev eth0 nud permanent
B=$(ip -n v neigh show 10.0.0.1 dev eth0)
ip netns exec at $SEND send eth0 reply $Y 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
sleep 0.5
S=$(ip -n v neigh show 10.0.0.1 dev eth0)
say "accepted $ACC, before [$B] after [$S]"
check 25 "accepted port replying unasked leaves a permanent entry permanent" \
	bash -c "[ $ACC = 1 ] && klog | grep -q '$Y was a gateway port but answered unasked, dropped' && echo '$S' | grep -q 'lladdr $Y PERMANENT'"
klog | grep arp_project | tail -5
ip -n v neigh del 10.0.0.1 dev eth0
reset_state
resolve 10.0.0.1

# T25b the same with an ordinary entry, which is kept as well since task D
clearlog
Y=02:00:00:00:00:5b; setmac $Y
ip netns exec at $SEND answer eth0 10.0.0.1 60 10.0.0.2 >/dev/null &
AT=$!
answer_ready
resolve 10.0.0.1
wait_for 30 accepted $Y
stop $AT
sleep 0.5
ACC=$(grep -c "$Y" $AP/alt_gw_hwaddr)
# g1 first, or a request of its own moves the entry back to it
ip -n g1 neigh del 10.0.0.2 dev eth0 2>/dev/null
ip -n v neigh replace 10.0.0.1 lladdr $Y dev eth0 nud reachable
B=$(ip -n v neigh show 10.0.0.1 dev eth0)
ip netns exec at $SEND send eth0 reply $Y 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
sleep 0.5
S=$(ip -n v neigh show 10.0.0.1 dev eth0)
say "accepted $ACC, before [$B] after [$S]"
check 25b "accepted port replying unasked leaves an ordinary entry holding it" \
	bash -c "[ $ACC = 1 ] && echo '$S' | grep -q 'lladdr $Y' && ! echo '$S' | grep -q FAILED && ! klog | grep -q 'gateway from ARP table'"
klog | grep arp_project | tail -5
reset_state
resolve 10.0.0.1

# T25a a claimant judged an attacker while the table holds it as permanent
clearlog
echo 0 > $AP/allow_multi_gw_hwaddr
Z=02:00:00:00:00:a5; setmac $Z
ip netns exec at $SEND answer eth0 10.0.0.1 60 10.0.0.2 >/dev/null &
AT=$!
answer_ready
resolve 10.0.0.1
ip -n v neigh replace 10.0.0.1 lladdr $Z dev eth0 nud permanent
B=$(ip -n v neigh show 10.0.0.1 dev eth0)
wait_for 30 blocked $Z
stop $AT
sleep 0.5
S=$(ip -n v neigh show 10.0.0.1 dev eth0)
say "before verdict [$B] after [$S]"
check 25a "attacker verdict leaves a permanent entry permanent" \
	bash -c "klog | grep -q 'ARP spoofing attacker detected as $Z' && grep -q '$Z' $AP/detected_attacker_hwaddr && echo '$S' | grep -q 'lladdr $Z PERMANENT' && klog | grep -q 'holding $Z is static, left in place'"
klog | grep arp_project | tail -5
ip -n v neigh del 10.0.0.1 dev eth0
reset_state
resolve 10.0.0.1

# T26 X is protected for 10.0.0.254, the route goes, X is blocked through
# 10.0.0.1 while 10.0.0.254 is not consulted, the route comes back.
clearlog
reset_state
X=02:00:00:00:00:26; setmac $X
ip -n g2 link set eth0 arp off
echo 1 > $AP/clear_gw_hwaddr
ip netns exec at $SEND answer eth0 10.0.0.254 60 >/dev/null &
AT=$!
answer_ready
resolve 10.0.0.254
stop $AT
P1=$(prot 10.0.0.254)
resolve 10.0.0.1
ip -n v route del 192.168.50.0/24 via 10.0.0.254
sleep 1
echo 0 > $AP/allow_multi_gw_hwaddr
ip netns exec at $SEND answer eth0 10.0.0.1 60 10.0.0.2 >/dev/null &
AT=$!
answer_ready
resolve 10.0.0.1
wait_for 30 blocked $X
stop $AT
sleep 0.5
B1=$(grep -c "$X" $AP/detected_attacker_hwaddr)
ip -n v route add 192.168.50.0/24 via 10.0.0.254
sleep 1
P2=$(prot 10.0.0.254)
clearlog
ip netns exec at $SEND send eth0 request $X 10.0.0.254 00:00:00:00:00:00 10.0.0.2
sleep 0.5
B2=$(grep -c "$X" $AP/detected_attacker_hwaddr)
say "protected for .254 $P1, blocked $B1, route back protected $P2, blocked after its packet $B2"
check 26 "a blocked address that is protected again is let through and unblocked" \
	bash -c "[ '$P1' = '$X' ] && [ $B1 = 1 ] && [ '$P2' = '$X' ] && [ $B2 = 0 ] && ! klog | grep -q '$X was detected as an attacker' && klog | grep -q '$X is a protected gateway, unblocked'"
klog | grep arp_project | tail -5
ip -n g2 link set eth0 arp on
reset_state
resolve 10.0.0.254
resolve 10.0.0.1
say "after T26 protected .1 $(prot 10.0.0.1) .254 $(prot 10.0.0.254)"
clearlog
