# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# T23 print_arp_info under an ARP flood prints a few whole packets, not every one
# Sourced by arp_project_tests.sh with ARPT=J. Uses its functions and namespaces.
clearlog
reset_state
N=300
AMAC=$(nsmac at)
sleep 6   # let print_arp_info's 5 second rate limit window run out
echo 1 > $AP/print_arp_info
ip netns exec at python3 -I -c '
import os, sys
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
s = send.sock("eth0")
me = send.own_mac("eth0")
f = send.frame(send.mac(sys.argv[1]), me, 1, me, send.ip("10.0.0.66"),
               b"\0" * 6, send.ip("10.0.0.99"))
for _ in range(int(sys.argv[2])):
    s.send(f)
' "$VMAC" "$N"
sleep 1
echo 0 > $AP/print_arp_info
klog | grep 'arp_print_info - ' > /tmp/t23.log
L=$(wc -l < /tmp/t23.log)
G=$(grep -c 'target 00:00:00:00:00:00 10.0.0.99$' /tmp/t23.log)
W=$(grep -c "received request on eth0 ($VMAC): sender $AMAC 10.0.0.66, target 00:00:00:00:00:00 10.0.0.99$" /tmp/t23.log)
say "flood $N packets: print_arp_info lines $L, packets printed $G, whole $W"
check 23 "ARP flood rate-limited per packet, each packet one whole line" \
	bash -c "[ $G -ge 1 ] && [ $G -le $((N / 5)) ] && [ $L -le $((G * 2)) ] && [ $W -eq $G ]"
klog | grep arp_print_info | tail -8
clearlog
