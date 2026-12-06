# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Observability added in the 2026-12-06 round: the arp_project tracepoints
# and the ArpGw* counters. Sourced by arp_project_tests.sh with ARPT=O.

netstat_of() { # netstat_of NS NAME: one TcpExt counter of a namespace
	ip netns exec "$1" awk -v k="$2" '
		$1 == "TcpExt:" && !n { for (i = 2; i <= NF; i++) h[i] = $i; n = 1; next }
		$1 == "TcpExt:" { for (i = 2; i <= NF; i++) if (h[i] == k) print $i }' /proc/net/netstat
}

TR=/sys/kernel/tracing
[ -d $TR/events ] || mount -t tracefs nodev $TR

# T38 an unasked reply for the gateway shows up as a verdict tracepoint,
# with the device and the gateway, and counts in ArpGwRefused of v only
clearlog
reset_state
resolve 10.0.0.1
sleep 0.3
echo > $TR/trace
echo 1 > $TR/events/arp_project/enable
R0=$(netstat_of v ArpGwRefused)
H0=$(cat /proc/net/netstat | awk '$1 == "TcpExt:" && !n { for (i = 2; i <= NF; i++) if ($i == "ArpGwRefused") c = i; n = 1; next } $1 == "TcpExt:" { print $c }')
A=02:00:00:00:00:38; setmac $A
ip netns exec at $SEND send eth0 reply $A 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
sleep 0.5
R1=$(netstat_of v ArpGwRefused)
H1=$(cat /proc/net/netstat | awk '$1 == "TcpExt:" && !n { for (i = 2; i <= NF; i++) if ($i == "ArpGwRefused") c = i; n = 1; next } $1 == "TcpExt:" { print $c }')
echo 0 > $TR/events/arp_project/enable
L=$(grep 'arp_gw_verdict' $TR/trace | grep "hwaddr=$A" | head -n1)
say "T38 trace [$L] v ArpGwRefused $R0 -> $R1, init_net $H0 -> $H1"
check 38 "unasked reply traced with device, gateway and verdict" \
	bash -c "echo '$L' | grep -q 'dev=eth0 gw=10.0.0.1 hwaddr=$A verdict=UNSOLICITED'"
check 38a "ArpGwRefused counts in the namespace that refused, not in init_net" \
	bash -c "[ -n '$R0' ] && [ \$(( $R1 - $R0 )) -ge 1 ] && [ '$H0' = '$H1' ]"

# T39 the log line names the device and the gateway at its end, and nstat
# finds the nine counters
N=$(ip netns exec v nstat -az 'TcpExtArpGw*' 2>/dev/null | grep -c '^TcpExtArpGw')
say "T39 nstat lines $N"
klog | grep "$A claims the gateway" | tail -1
check 39 "verdict line ends with the device and the gateway" \
	logged "$A claims the gateway without being asked, ignored (eth0, gateway 10.0.0.1)"
check 39a "nstat shows the nine ArpGw counters" test "$N" = 9
V=$(cat $AP/arp_project_version)
say "T39b arp_project_version '$V'"
check 39b "arp_project_version says 4.2" test "$V" = 4.2
reset_state
resolve 10.0.0.1
sleep 0.3
