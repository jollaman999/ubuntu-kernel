# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task I and the multi-port half of task E (candidate 8): following the
# routes must not cost a walk of every route per route change, must cost
# nothing with arp_project_enable off and catch up when it comes back on;
# turning allow_multi_gw_hwaddr off must drop the ports it let in.
# Sourced by arp_project_tests.sh with ARPT=I.
#
#   riN, rjN  a namespace of its own per timing, veth ra/rb inside it,
#        ra 10.9.0.2/16, routes through 10.9.1.1 .. 10.9.1.64

# addroutes NS N: N /32 routes, each with its own metric so that each is a
# fib_info of its own. Prints ms.
addroutes() {
	local ns=$1 n=$2 t0 t1
	ip netns add "$ns"
	ip -n "$ns" link set lo up
	ip -n "$ns" link add ra type veth peer name rb
	ip -n "$ns" link set ra up
	ip -n "$ns" link set rb up
	ip -n "$ns" addr add 10.9.0.2/16 dev ra
	awk -v n="$n" 'BEGIN { for (i = 0; i < n; i++)
		printf "route add 172.%d.%d.%d/32 via 10.9.1.%d dev ra metric %d\n",
			16 + int(i / 65536), int(i / 256) % 256, i % 256,
			1 + i % 64, i + 1 }' > /tmp/i29.batch
	t0=$(date +%s%N)
	ip -n "$ns" -batch /tmp/i29.batch
	t1=$(date +%s%N)
	echo $(( (t1 - t0) / 1000000 ))
}

# T29a time to add N and 2N routes, protection on and off. Another load on
# the host only ever adds time, so each is the shortest of three.
t29_time() { # t29_time N: sets TA and TB for N and 2N, SA and SB to all three
	local k t
	TA= TB= SA= SB=
	for k in 1 2 3; do
		t=$(addroutes ri$k "$1"); ip netns del ri$k; sleep 3
		SA="$SA $t"; [ -n "$TA" ] && [ "$TA" -le "$t" ] || TA=$t
		t=$(addroutes rj$k $((2 * $1))); ip netns del rj$k; sleep 3
		SB="$SB $t"; [ -n "$TB" ] && [ "$TB" -le "$t" ] || TB=$t
	done
}
clearlog
reset_state
N=10000
t29_time $N; E1A=$TA; E1B=$TB; S1A=$SA; S1B=$SB
echo 0 > $AP/arp_project_enable
t29_time $N; E0A=$TA; E0B=$TB; S0A=$SA; S0B=$SB
R1=$(awk -v a=$E1A -v b=$E1B 'BEGIN { printf "%.2f", b / a }')
R0=$(awk -v a=$E0A -v b=$E0B 'BEGIN { printf "%.2f", b / a }')
say "T29a enable=1: $N routes ${E1A}ms, $((2 * N)) routes ${E1B}ms, ratio $R1 (of$S1A,$S1B)"
say "T29a enable=0: $N routes ${E0A}ms, $((2 * N)) routes ${E0B}ms, ratio $R0 (of$S0A,$S0B)"
check 29a "adding routes grows linearly with protection on and off (2N/N <= 2.5)" \
	awk -v r1=$R1 -v r0=$R0 'BEGIN { exit !(r1 <= 2.5 && r0 <= 2.5) }'

# T29b a route added while off is protected once protection is back on
GM=$(nsmac gm)
ip -n v route add 172.20.0.0/24 via 10.0.2.7
sleep 0.5
resolve 10.0.2.7
sleep 0.3
P0=$(prot 10.0.2.7)
echo 1 > $AP/arp_project_enable
sleep 0.5
resolve 10.0.2.7
sleep 0.3
P1=$(prot 10.0.2.7)
say "T29b 10.0.2.7 ($GM) protected while off '$P0', after turning on '$P1'"
check 29b "turning arp_project_enable on protects a gateway routed while it was off" \
	bash -c "[ -z '$P0' ] && [ '$P1' = '$GM' ]"
ip -n v route del 172.20.0.0/24 via 10.0.2.7
sleep 1

# T30 a further port accepted with allow_multi_gw_hwaddr on is dropped
# when it is turned off, and its next claim is judged an attack.
clearlog
reset_state
resolve 10.0.0.1
Y=02:00:00:00:00:30; setmac $Y
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
ACC=$(grep -c "$Y" $AP/alt_gw_hwaddr)
echo 0 > $AP/allow_multi_gw_hwaddr
LEFT=$(grep -c "$Y" $AP/alt_gw_hwaddr)
clearlog
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
BLK=$(grep -c "$Y" $AP/detected_attacker_hwaddr)
say "T30 accepted $ACC, alt after turning off $LEFT, blocked $BLK, protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
klog | grep arp_project | tail -5
check 30 "turning allow_multi_gw_hwaddr off drops the accepted ports, the next claim is blocked" \
	bash -c "[ $ACC = 1 ] && [ $LEFT = 0 ] && [ $BLK -ge 1 ] && \
		klog | grep -q 'ARP spoofing attacker detected as $Y' && \
		[ '$(prot 10.0.0.1)' = '$G1' ] && [ '$(neighmac 10.0.0.1)' = '$G1' ]"
reset_state
resolve 10.0.0.1
sleep 0.3
say "after task I protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
