# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# T43..T48 net.ipv4.arp_project.*: settings per network namespace (T3)
# Sourced by arp_project_tests.sh with ARPT=N. Uses its functions and namespaces.
#
#   nq  a second host under test   eth0 10.0.0.43/24, default via g1

nsinum() { ip netns exec "$1" readlink /proc/self/ns/net | tr -dc 0-9; }
nsctl() { ip netns exec "$1" sysctl -n "net.ipv4.arp_project.$2"; }
nsset() { ip netns exec "$1" sysctl -qw "net.ipv4.arp_project.$2=$3"; }
nqprot() { awk -v n="$NQNS" '$4 == n && $2 == "10.0.0.1" {print $3}' $AP/protected_gw_hwaddr; }
nqneigh() { ip -n nq neigh show 10.0.0.1 dev eth0 | awk '{for (i=1;i<=NF;i++) if ($i=="lladdr") print $(i+1)}'; }

clearlog
reset_state
mkns nq 10.0.0.43/24
ip -n nq route add default via 10.0.0.1
sleep 1
ip netns exec nq ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
resolve 10.0.0.1
sleep 0.5
NQNS=$(nsinum nq)
NQMAC=$(nsmac nq)

# T43 the files are there in every namespace and start out as sysfs says
S=""; BAD=0
for f in arp_project_enable print_arp_info ignore_gw_update_by_request \
	 ignore_gw_update_by_reply ignore_proxy_arp ignore_gw_redirect \
	 allow_gw_hwaddr_change allow_multi_gw_hwaddr attacker_timeout; do
	a=$(cat $AP/$f); b=$(sysctl -n net.ipv4.arp_project.$f); c=$(nsctl nq $f)
	S="$S $f=$a/$b/$c"
	{ [ -n "$a" ] && [ "$a" = "$b" ] && [ "$a" = "$c" ]; } || BAD=1
done
say "t43 sysfs/init/nq:$S"
check 43 "net.ipv4.arp_project.* in init_net and a new namespace, same values as sysfs" test $BAD = 0

# T44 arp_project_enable=0 in nq leaves v protected; back on, nq's entry
# taken meanwhile is failed.
clearlog
A=02:00:00:00:00:44; setmac $A
nsset nq arp_project_enable 0
sleep 1.2   # past locktime, so the unasked reply may override
ip netns exec at $SEND send eth0 reply $A 10.0.0.1 "$NQMAC" 10.0.0.43 "$NQMAC"
ip netns exec at $SEND send eth0 reply $A 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
sleep 0.5
NQ_OFF=$(nqneigh); V_OFF=$(neighmac 10.0.0.1)
nsset nq arp_project_enable 1
sleep 1
NQ_ON=$(nqneigh)
V_EN=$(nsctl v arp_project_enable)
SYS_EN=$(cat $AP/arp_project_enable)
say "t44 off: nq table $NQ_OFF, v table $V_OFF; back on: nq table '$NQ_ON', v enable $V_EN, sysfs $SYS_EN"
check 44 "arp_project_enable=0 in one namespace only, back on fails what it took meanwhile" \
	bash -c "[ '$NQ_OFF' = '$A' ] && [ '$V_OFF' = '$G1' ] && [ '$NQ_ON' != '$A' ] && [ '$SYS_EN' = 1 ] && [ '$V_EN' = 1 ] && klog | grep -q 'gateway entry held $A while unguarded, dropped'"

# T45 clear_gw_hwaddr in nq forgets nq's gateway, not v's
clearlog
ip netns exec nq ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
sleep 0.5
NQ_BEFORE=$(nqprot)
nsset nq clear_gw_hwaddr 1
NQ_AFTER=$(nqprot)
say "t45 nq protected '$NQ_BEFORE' -> '$NQ_AFTER', v protected '$(prot 10.0.0.1)'"
check 45 "clear_gw_hwaddr in one namespace leaves the others protected" \
	bash -c "[ '$NQ_BEFORE' = '$G1' ] && [ -z '$NQ_AFTER' ] && [ '$(prot 10.0.0.1)' = '$G1' ]"

# T46 a sysfs write reaches every namespace, one that changed its own too
nsset nq ignore_gw_redirect 1
echo 0 > $AP/ignore_gw_redirect
R0="$(sysctl -n net.ipv4.arp_project.ignore_gw_redirect)$(nsctl v ignore_gw_redirect)$(nsctl nq ignore_gw_redirect)"
echo 1 > $AP/ignore_gw_redirect
R1="$(sysctl -n net.ipv4.arp_project.ignore_gw_redirect)$(nsctl v ignore_gw_redirect)$(nsctl nq ignore_gw_redirect)"
say "t46 ignore_gw_redirect after sysfs 0: $R0, after sysfs 1: $R1"
check 46 "writing /sys/kernel/arp_project sets every namespace" test "$R0$R1" = "000111"

# T47 a namespace made after a sysfs write starts out with it
echo 1 > $AP/allow_gw_hwaddr_change
ip netns add nn
N1=$(nsctl nn allow_gw_hwaddr_change)
echo 0 > $AP/allow_gw_hwaddr_change
N0=$(nsctl nn allow_gw_hwaddr_change)
ip netns del nn
say "t47 new namespace allow_gw_hwaddr_change $N1, after sysfs 0: $N0"
check 47 "a new namespace starts with what sysfs says" test "$N1$N0" = "10"

# T48 the sysctls refuse what sysfs refuses, and leave the value alone
ip netns exec nq sysctl -qw net.ipv4.arp_project.clear_attacker_hwaddr=0 2>/dev/null; E1=$?
ip netns exec nq sysctl -qw net.ipv4.arp_project.attacker_timeout=86401 2>/dev/null; E2=$?
ip netns exec nq sysctl -qw net.ipv4.arp_project.print_arp_info=2 2>/dev/null; E3=$?
T=$(nsctl nq attacker_timeout); P=$(nsctl nq print_arp_info)
say "t48 clear=0 rc $E1, timeout 86401 rc $E2, flag 2 rc $E3, timeout now $T, print_arp_info now $P"
check 48 "out of range sysctl writes are refused" \
	bash -c "[ $E1 != 0 ] && [ $E2 != 0 ] && [ $E3 != 0 ] && [ '$T' = 0 ] && [ '$P' = 0 ]"

ip netns del nq
clearlog
