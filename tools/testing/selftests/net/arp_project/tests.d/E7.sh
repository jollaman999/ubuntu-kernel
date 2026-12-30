# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task E7: a further gateway port past the eight the record keeps.
# Sourced by arp_project_tests.sh with ARPT=E7.

# Have the claimant at answer v's broadcast for the gateway as MAC and
# every probe of the verification that opens, until COMMAND sees the verdict.
claim_as() { # claim_as MAC COMMAND...
	local at
	setmac "$1"; shift
	ip netns exec at $SEND answer eth0 10.0.0.1 60 >/dev/null &
	at=$!
	answer_ready
	resolve 10.0.0.1
	wait_for 30 "$@"
	sleep 0.5
	stop $at
}

altn() { awk '$2 == "10.0.0.1"' $AP/alt_gw_hwaddr | wc -l; }

# T21 eight further ports are accepted, then a ninth answers the
# broadcast and every probe. There is no room for it, so it must not be
# reported accepted; it is refused, and when it answers again the
# refusal stands without another verification.
clearlog
reset_state
resolve 10.0.0.1
sleep 0.3
T21S=$(date +%s)
for k in 1 2 3 4 5 6 7 8; do
	claim_as 02:00:00:00:07:0$k accepted 02:00:00:00:07:0$k
done
N8=$(altn)
ACC=$(klog | grep -c 'also answers for the gateway, accepting it as another gateway port')
Y=02:00:00:00:07:09
claim_as $Y logged "$Y answers for the gateway too, but all 8 further ports are taken; refused"
N9=$(altn)
P1=$(klog | grep -c "$Y is claiming the gateway, probing both")
claim_as $Y logged "$Y stays refused for the gateway, not verifying it again yet"
P2=$(klog | grep -c "$Y is claiming the gateway, probing both")
T21E=$(date +%s)
P=$(prot 10.0.0.1)
say "T21 $((T21E - T21S))s: accepted $ACC, alt after 8 $N8 after 9 $N9, $Y probing $P1 then $P2, protected $P"
klog | grep arp_project | grep "$Y"
check 21 "a ninth further port is refused, not reported accepted, and not verified again" \
	bash -c "[ $ACC = 8 ] && [ $N8 = 8 ] && [ $N9 = 8 ] && [ $P1 = 1 ] && [ $P2 = 1 ] && [ '$P' = '$G1' ] && \
		! grep -q '$Y' $AP/alt_gw_hwaddr && ! grep -q '$Y' $AP/detected_attacker_hwaddr && \
		! klog | grep -q '$Y also answers for the gateway' && \
		klog | grep -q '$Y answers for the gateway too, but all 8 further ports are taken; refused' && \
		klog | grep -q '$Y stays refused for the gateway, not verifying it again yet'"
reset_state
resolve 10.0.0.1
sleep 0.3
say "after task E7 protected $(prot 10.0.0.1), alt $(altn)"
