# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# T61, T62 a device with more gateways than it keeps: the gateway of a
#   device after it still gets its record, and the walks stop (C1)
# T63 arp_project_enable turned on over and over: walks still spaced out
#   by ARP_GW_SYNC_GAP, and the recheck still done (S5)
# T64, T64a a probe that never left this host is not read as silence (P2)
# Sourced by arp_project_tests.sh with ARPT=Q. Uses its functions and namespaces.
#
#   qn  a host behind a second device of v   eth0 10.8.0.2/24, peer q0 in
#       v 10.8.0.1/24
# The walks are counted with the workqueue tracepoint, and T64 drops what
# v sends to one address with an nftables netdev egress chain.

TR=/sys/kernel/tracing
[ -d $TR/events ] || mount -t tracefs nodev $TR
WQ=$TR/events/workqueue/workqueue_execute_start
# How often the route sync of any namespace ran since the trace was cleared.
walks() { grep -c 'function arp_gw_sync_work' $TR/trace; }
NFT="ip netns exec v nft"
nft_drop() { # nft_drop MAC...: drop what v sends to these addresses
	$NFT add table netdev q64 &&
	$NFT add chain netdev q64 out "{ type filter hook egress device eth0 priority 0; }" &&
	$NFT add rule netdev q64 out ether daddr "{ $(echo "$@" | tr ' ' ,) }" drop
}
nft_undrop() { $NFT delete table netdev q64 2>/dev/null; }

# T61: 400 gateways through eth0, each its own on-link /24, are more than
# ARP_GW_ROUTED_MAX and ARP_GW_PENDING_MAX. The route through q0 comes
# after them, so only a walk that gets past eth0 can give it a record.
clearlog
reset_state
ip netns add qn
ip -n v link add q0 type veth peer name eth0 netns qn
ip -n v link set q0 up
ip -n qn link set lo up
ip -n qn link set eth0 up
ip -n v addr add 10.8.0.1/24 dev q0
ip -n qn addr add 10.8.0.2/24 dev eth0
QN=$(nsmac qn)
for i in $(seq 1 400); do
	echo "route add 10.$((200 + i / 250)).$((i % 250)).0/24 via 10.7.$((i / 250)).$((i % 250 + 1)) dev eth0 onlink"
done > /tmp/t61.batch
ip -n v -batch /tmp/t61.batch
sleep 2
ip -n v route add 10.8.1.0/24 via 10.8.0.2 dev q0
sleep 2
ip netns exec v ping -c1 -W1 10.8.0.2 >/dev/null 2>&1
sleep 0.5
P61=$(prot 10.8.0.2)
say "T61 eth0 routes $(ip -n v route show dev eth0 | wc -l), q0 gateway protected '$P61' (qn $QN)"
klog | grep arp_project | tail -3
check 61 "a device past its gateway limit leaves the next device's gateway its record" \
	test "$P61" = "$QN"

# T62: nothing changes for 4 seconds, so nothing is walked.
echo > $TR/trace
echo 1 > $WQ/enable
sleep 4
echo 0 > $WQ/enable
N62=$(walks)
say "T62 route walks in 4 quiet seconds: $N62"
check 62 "no route walk while no route changes, gateways past the limit or not" \
	test "$N62" -le 1
sed 's/^route add/route del/' /tmp/t61.batch > /tmp/t61.del
ip -n v -batch /tmp/t61.del
ip netns del qn
sleep 1.5

# T63: v's entry for the gateway is moved while v's arp_project_enable is
# 0, then v turns it on and off 100 times as fast as it can. The walks
# must stay ARP_GW_SYNC_GAP apart, and one of them must still fail the
# entry that was moved.
clearlog
reset_state
resolve 10.0.0.1
sleep 1.2
A=02:00:00:00:00:63; setmac $A
ip -n g1 neigh replace 10.0.0.2 lladdr "$VMAC" dev eth0 nud permanent
ip netns exec v sysctl -qw net.ipv4.arp_project.arp_project_enable=0
ip netns exec at $SEND send eth0 request $A 10.0.0.1 00:00:00:00:00:00 10.0.0.2 >/dev/null
sleep 0.2
MA=$(neighmac 10.0.0.1)
echo > $TR/trace
echo 1 > $WQ/enable
B0=$(date +%s%N)
ip netns exec v sh -c 'f=/proc/sys/net/ipv4/arp_project/arp_project_enable; i=0; while [ $i -lt 100 ]; do echo 1 > $f; echo 0 > $f; i=$((i + 1)); done; echo 1 > $f'
B1=$(date +%s%N)
sleep 1.5
echo 0 > $WQ/enable
N63=$(walks)
MS=$(( (B1 - B0) / 1000000 ))
MAX=$(( MS / 1000 + 2 ))
M=$(neighmac 10.0.0.1)
say "T63 table while off $MA; on 101 times in ${MS}ms: $N63 walks (at most $MAX), table after '$M'"
klog | grep arp_project | tail -3
check 63 "arp_project_enable on over and over: walks ARP_GW_SYNC_GAP apart, moved entry still failed" \
	bash -c "[ '$MA' = '$A' ] && [ $N63 -ge 1 ] && [ $N63 -le $MAX ] && [ '$M' != '$A' ]"
ip -n g1 neigh del 10.0.0.2 dev eth0 2>/dev/null
ip netns exec v sysctl -qw net.ipv4.arp_project.arp_project_enable=1
reset_state
resolve 10.0.0.1
sleep 0.3

# T64: g1 is alive, but nothing v sends to it leaves v. A claimant that
# answers its own probes must not take the gateway over, even with
# allow_gw_hwaddr_change set.
clearlog
reset_state
resolve 10.0.0.1
sleep 0.3
echo 1 > $AP/allow_gw_hwaddr_change
A=02:00:00:00:00:64; setmac $A
if nft_drop "$G1"; then NF=1; else NF=0; fi
ip netns exec at $SEND answer eth0 10.0.0.1 8 >/tmp/t64.out &
answer_ready
resolve 10.0.0.1
wait
nft_undrop
P=$(prot 10.0.0.1)
say "T64 egress drop set up $NF, claimant $(cat /tmp/t64.out), protected $P"
klog | grep arp_project | tail -5
check 64 "protected address's probes not sent: the claimant is not taken" \
	bash -c "[ $NF = 1 ] && [ '$P' = '$G1' ] && ! klog | grep -q 'now protecting $A' && klog | grep -q 'probes for the gateway did not go out, $A neither taken nor refused'"
echo 0 > $AP/allow_gw_hwaddr_change
reset_state
resolve 10.0.0.1
sleep 0.3

# T64a: neither probe leaves v. The claimant is not refused for that, so
# once the probes go out again its next answer is verified at once.
clearlog
A=02:00:00:00:00:6a; setmac $A
if nft_drop "$G1" "$A"; then NF=1; else NF=0; fi
ip netns exec at $SEND answer eth0 10.0.0.1 8 >/tmp/t64a.out &
answer_ready
resolve 10.0.0.1
wait
nft_undrop
U=$(klog | grep -c "probes for the gateway did not go out, $A neither taken nor refused")
ip netns exec at $SEND answer eth0 10.0.0.1 8 >>/tmp/t64a.out &
answer_ready
resolve 10.0.0.1
wait
say "T64a egress drop set up $NF, claimant $(cat /tmp/t64a.out | tr '\n' ' '), unprobed lines $U, alt $(grep -c "$A" $AP/alt_gw_hwaddr)"
klog | grep arp_project | tail -6
check 64a "neither probe sent: not judged, not refused, verified again on the next answer" \
	bash -c "[ $NF = 1 ] && [ $U -ge 1 ] && ! klog | grep -q '$A never answered for the gateway' && ! klog | grep -q '$A stays refused for the gateway' && klog | grep -q '$A also answers for the gateway'"
reset_state
resolve 10.0.0.1
sleep 0.3
