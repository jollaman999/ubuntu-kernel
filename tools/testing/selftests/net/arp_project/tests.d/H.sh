# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task H: an ICMP redirect from a protected gateway must not move a
# destination to a next hop arp_project does not protect. A move to another
# protected gateway is still taken, and ignore_gw_redirect=0 takes them all
# as before. Sourced by arp_project_tests.sh with ARPT=H.
#
#   at  sends the redirect with the source forged to 10.0.0.1
#       "192.168.99.5 is reached via NEWGW"
REDIR="python3 -I $HERE/redir.py"
DST=192.168.99.5
via() { ip -n v route get "$1" | awk '{for (i=1;i<=NF;i++) if ($i=="via") print $(i+1)}' | head -n1; }
redirect() { # redirect NEWGW: twice, the first one only resolves NEWGW
	ip netns exec at $REDIR 10.0.0.1 10.0.0.2 "$1" $DST >/dev/null
	sleep 0.5
	ip netns exec at $REDIR 10.0.0.1 10.0.0.2 "$1" $DST >/dev/null
	sleep 0.5
}
REFUSED='refused an ICMP redirect from protected gateway 10.0.0.1 to unprotected'

clearlog
reset_state
for k in accept_redirects secure_redirects shared_media log_martians; do
	say "v sysctl $k: all=$(ip netns exec v sysctl -n net.ipv4.conf.all.$k) default=$(ip netns exec v sysctl -n net.ipv4.conf.default.$k) eth0=$(ip netns exec v sysctl -n net.ipv4.conf.eth0.$k)"
done
say "v ip_forward=$(ip netns exec v sysctl -n net.ipv4.ip_forward)"
FLAG=$(cat $AP/ignore_gw_redirect 2>/dev/null)
say "ignore_gw_redirect default '$FLAG'"
ip -n v route replace default via 10.0.0.1
ip -n v route replace 192.168.50.0/24 via 10.0.0.254
resolve 10.0.0.1
resolve 10.0.0.254
ip -n v neigh replace 10.0.0.66 lladdr "$(nsmac at)" dev eth0 nud reachable
ip netns exec v ip route flush cache
sleep 0.3
cat $AP/protected_gw_hwaddr

# T31 protected gateway -> unprotected 10.0.0.66: refused
B=$(via $DST)
redirect 10.0.0.66
A=$(via $DST)
say "T31 before via $B, after redirect to 10.0.0.66 via $A"
klog | grep arp_project | tail -3
check 31 "redirect from a protected gateway to an unprotected next hop refused" \
	bash -c "[ '$FLAG' = 1 ] && [ '$B' = 10.0.0.1 ] && [ '$A' = 10.0.0.1 ] && klog | grep -q '$REFUSED 10.0.0.66'"
ip netns exec v ip route flush cache

# T31a protected gateway -> another protected gateway on the device: taken
clearlog
ip -n v neigh replace 10.0.0.66 lladdr "$(nsmac at)" dev eth0 nud reachable
B=$(via $DST)
redirect 10.0.0.254
A=$(via $DST)
say "T31a before via $B, after redirect to 10.0.0.254 via $A"
check 31a "redirect to another protected gateway taken" \
	bash -c "[ '$B' = 10.0.0.1 ] && [ '$A' = 10.0.0.254 ] && ! klog | grep -q '$REFUSED'"
ip netns exec v ip route flush cache

# T31b ignore_gw_redirect=0: the unprotected next hop is taken as before
clearlog
echo 0 > $AP/ignore_gw_redirect
ip -n v neigh replace 10.0.0.66 lladdr "$(nsmac at)" dev eth0 nud reachable
B=$(via $DST)
redirect 10.0.0.66
A=$(via $DST)
say "T31b ignore_gw_redirect=$(cat $AP/ignore_gw_redirect 2>/dev/null) before via $B, after via $A"
check 31b "with ignore_gw_redirect=0 the redirect is taken as before" \
	bash -c "[ '$B' = 10.0.0.1 ] && [ '$A' = 10.0.0.66 ] && ! klog | grep -q '$REFUSED'"

echo 1 > $AP/ignore_gw_redirect
ip netns exec v ip route flush cache
ip -n v neigh del 10.0.0.66 dev eth0 2>/dev/null
reset_state
resolve 10.0.0.1
sleep 0.3
say "after task H via $(via $DST), ignore_gw_redirect $(cat $AP/ignore_gw_redirect 2>/dev/null), protected $(prot 10.0.0.1)"
