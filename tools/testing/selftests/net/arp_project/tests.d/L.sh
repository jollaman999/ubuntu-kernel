# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# T57..T60 the log lines of a namespace other than init_net
# Sourced by arp_project_tests.sh with ARPT=L. Uses its functions and namespaces.
# v and g1 are not init_net, so their lines must say which namespace they
# are about and must not use up the budget of anybody else's. br0 is in
# the namespace these tests run in, which says so only if it is not
# init_net either.

lnsinum() { ip netns exec "$1" readlink /proc/self/ns/net | tr -dc 0-9; }
LSYS=/proc/sys/net/ipv4/arp_project
VNS=$(lnsinum v)
G1NS=$(lnsinum g1)
if [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net)" ]; then
	BRTAG=""
else
	BRTAG=" in namespace $(readlink /proc/self/ns/net | tr -dc 0-9):"
fi
say "t57 namespaces: v $VNS, g1 $G1NS, br0 tag '$BRTAG'"

# T57 50 writes of clear_attacker_hwaddr in a namespace log at most a
# rate limit's worth, not 50 lines
clearlog
sleep 6   # let the rate limit windows of earlier tests run out
ip netns exec v sh -c "for i in \$(seq 1 50); do echo 1 > $LSYS/clear_attacker_hwaddr; done"
C=$(klog | grep -c "clear_attacker_hwaddr: Blocked hardware addresses are cleared in namespace $VNS")
say "t57 clear_attacker_hwaddr written 50 times in v, lines $C"
check 57 "clear_attacker_hwaddr written 50 times in a namespace, rate-limited lines" \
	bash -c "[ $C -ge 1 ] && [ $C -le 20 ]"

# T58 the same for attacker_timeout, which logged every write
clearlog
ip netns exec v sh -c "for i in \$(seq 1 50); do echo \$((i % 2)) > $LSYS/attacker_timeout; done"
ip netns exec v sh -c "echo 0 > $LSYS/attacker_timeout"
T=$(klog | grep -c "attacker_timeout: [01] seconds in namespace $VNS")
say "t58 attacker_timeout written 50 times in v, lines $T, now $(ip netns exec v cat $LSYS/attacker_timeout)"
check 58 "attacker_timeout written 50 times in a namespace, rate-limited lines" \
	bash -c "[ $T -ge 1 ] && [ $T -le 20 ]"

# T59 a verdict line of v names v's namespace after the gateway
clearlog
reset_state
resolve 10.0.0.1
sleep 0.5
A=02:00:00:00:00:59; setmac $A
ip netns exec at $SEND send eth0 reply $A 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
sleep 0.5
klog | grep "$A claims the gateway" | tail -1
check 59 "a verdict line in a namespace ends with that namespace" \
	logged "$A claims the gateway without being asked, ignored (eth0, gateway 10.0.0.1) in namespace $VNS"

# T60 v flooded with ARP uses up its print_arp_info budget; g1's packets
# and br0's are still printed, each with its own namespace
clearlog
reset_state
resolve 10.0.0.1   # br0 learns v's address, so the flood goes to v alone
AMAC=$(nsmac at)
sleep 6   # let the print_arp_info windows of earlier tests run out
echo 1 > $AP/print_arp_info
ip netns exec at python3 -I -c '
import os, sys
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
s = send.sock("eth0")
me = send.own_mac("eth0")
f = send.frame(send.mac(sys.argv[1]), me, 1, me, send.ip("10.0.0.66"),
               b"\0" * 6, send.ip("10.0.0.99"))
for _ in range(300):
    s.send(f)
' "$VMAC"
sleep 0.3
ip netns exec at $SEND send eth0 request "$AMAC" 10.0.0.66 00:00:00:00:00:00 10.0.0.97
sleep 0.5
echo 0 > $AP/print_arp_info
VF=$(klog | grep -c "on eth0 ($VMAC): sender $AMAC 10.0.0.66, target 00:00:00:00:00:00 10.0.0.99$")
G1L=$(klog | grep -c "on eth0 ($G1): sender $AMAC 10.0.0.66, target 00:00:00:00:00:00 10.0.0.97$")
BRL=$(klog | grep -c "on br0 (.*): sender $AMAC 10.0.0.66, target 00:00:00:00:00:00 10.0.0.97$")
say "t60 v flood lines $VF, g1 lines for 10.0.0.97 $G1L, br0 lines $BRL"
klog | grep 'arp_print_info - ' | grep 10.0.0.97
check 60 "a namespace using up its print_arp_info budget leaves the others' packets in the log" \
	bash -c "[ $VF -ge 1 ] && klog | grep -q 'arp_print_info - in namespace $G1NS: received request on eth0 ($G1): sender $AMAC 10.0.0.66, target 00:00:00:00:00:00 10.0.0.97$' && klog | grep -q 'arp_print_info -$BRTAG received request on br0 (.*): sender $AMAC 10.0.0.66, target 00:00:00:00:00:00 10.0.0.97$'"

reset_state
resolve 10.0.0.1
clearlog
