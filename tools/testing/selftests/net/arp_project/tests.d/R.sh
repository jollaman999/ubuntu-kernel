# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Round 2 of the hunt (2026-12-06): reproduce S1, S2, S3 and B1.
# Each check states the behaviour the documentation promises, so on the
# kernel that has the defect it FAILs. Sourced by arp_project_tests.sh with ARPT=R.
ETHSRC="python3 -I $HERE/ethsrc.py"

# g1 refreshing its own entry for v sends ARP from the gateway's address,
# and that puts v's entry back on g1 by chance. Pin it while a test looks
# at what an entry is left holding, as an attacker in the middle would
# keep the gateway's ARP from v.
pin_g1() { ip -n g1 neigh replace 10.0.0.2 lladdr "$VMAC" dev eth0 nud permanent; }
unpin_g1() { ip -n g1 neigh del 10.0.0.2 dev eth0 2>/dev/null; }

# T34 (S1) an accepted further port's address replies unasked from a link
# source other than its sender address. Anybody could send that, so the
# port keeps its place, but the reply must not move the table to it.
clearlog
reset_state
resolve 10.0.0.1
Y=02:00:00:00:00:34; setmac $Y
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
ACC=$(grep -c "$Y" $AP/alt_gw_hwaddr)
B=$(neighmac 10.0.0.1)
pin_g1
sleep 1.2   # past locktime, so a reply may move the entry
ip netns exec at $ETHSRC eth0 reply 02:00:00:00:00:99 $Y 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC" "$VMAC"
sleep 0.5
LEFT=$(grep -c "$Y" $AP/alt_gw_hwaddr)
M=$(neighmac 10.0.0.1)
say "T34 accepted $ACC, table before $B, alt after $LEFT, table after $M"
klog | grep arp_project | tail -4
check 34 "unasked reply from another link source kept off the table, the port keeps its place" \
	bash -c "[ $ACC = 1 ] && [ $LEFT = 1 ] && [ '$M' != '$Y' ] && klog | grep -q '$Y claims the gateway without being asked, ignored'"
unpin_g1
reset_state
resolve 10.0.0.1
sleep 0.3

# T35 (S2) the default route is away for a moment and a claimant's request
# moves the entry meanwhile. Once the route is back the table must not be
# left on the claimant.
clearlog
reset_state
resolve 10.0.0.1
sleep 0.3
P0=$(prot 10.0.0.1)
A=02:00:00:00:00:35; setmac $A
pin_g1
ip -n v route del default via 10.0.0.1
sleep 0.5
ip netns exec at $SEND send eth0 request $A 10.0.0.1 00:00:00:00:00:00 10.0.0.2 >/dev/null
sleep 0.2
MA=$(neighmac 10.0.0.1)
ip -n v route add default via 10.0.0.1
sleep 1
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
say "T35 protected before $P0, table while routeless $MA, after the route is back: protected $P table $M"
klog | grep arp_project | tail -4
check 35 "entry moved while the route was away does not stay on the claimant" \
	bash -c "[ '$P0' = '$G1' ] && [ '$P' = '$G1' ] && [ '$M' != '$A' ]"
unpin_g1

# T35a the same while arp_project_enable is off, then turned back on
clearlog
reset_state
resolve 10.0.0.1
sleep 0.3
A=02:00:00:00:00:3a; setmac $A
pin_g1
echo 0 > $AP/arp_project_enable
ip netns exec at $SEND send eth0 request $A 10.0.0.1 00:00:00:00:00:00 10.0.0.2 >/dev/null
sleep 0.2
MA=$(neighmac 10.0.0.1)
echo 1 > $AP/arp_project_enable
sleep 1
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
say "T35a table while off $MA, after on: protected $P table $M"
check 35a "entry moved while protection was off does not stay on the claimant" \
	bash -c "[ '$P' = '$G1' ] && [ '$M' != '$A' ]"
unpin_g1
reset_state
resolve 10.0.0.1
sleep 0.3

# T36 (S3) the router was replaced: the table still holds the old router X
# as stale and the new one is g1. clear_gw_hwaddr is documented as the way
# out, so after it v's next packet to the gateway must get g1 protected.
clearlog
reset_state
X=02:00:00:00:00:36
ip -n v neigh replace 10.0.0.1 lladdr $X dev eth0 nud stale
pin_g1
echo 1 > $AP/clear_gw_hwaddr
ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
sleep 0.5
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
unpin_g1
say "T36 old router $X stale, after clear and a packet from v: protected $P table $M"
klog | grep arp_project | tail -4
check 36 "after clear_gw_hwaddr the gateway now answering is protected, not the stale entry" \
	test "$P" = "$G1"
ip -n v neigh del 10.0.0.1 dev eth0 2>/dev/null
reset_state
resolve 10.0.0.1
sleep 0.3

# T37 (B1) Y is accepted as a further port, then the gateway is replaced
# with allow_gw_hwaddr_change on. Y belonged to the old gateway and must
# not stay among the accepted ports of the new one.
clearlog
reset_state
resolve 10.0.0.1
Y=02:00:00:00:00:37; setmac $Y
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
ACC=$(grep -c "$Y" $AP/alt_gw_hwaddr)
ip -n g1 link set eth0 arp off
echo 1 > $AP/allow_gw_hwaddr_change
C=02:00:00:00:00:3c; setmac $C
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
REPL=$(klog | grep -c "gateway replaced, now protecting $C")
LEFT=$(grep -c "$Y" $AP/alt_gw_hwaddr)
say "T37 Y accepted $ACC, replaced by C $REPL, Y still accepted $LEFT"
cat $AP/alt_gw_hwaddr
check 37 "ports accepted for the old gateway are forgotten when it is replaced" \
	bash -c "[ $ACC = 1 ] && [ $REPL -ge 1 ] && [ $LEFT = 0 ]"
ip -n g1 link set eth0 arp on
reset_state
resolve 10.0.0.1
sleep 0.3
say "after task R protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
