# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task G: what a namespace protects is read from /proc/net/arp_project in
# that namespace; the sysfs files are for root only and say when a page
# was not enough. Sourced by arp_project_tests.sh with ARPT=G.
#
#   gx  a host with two devices on the gm link
#       eth0 10.0.2.201/24, eth1 10.0.2.202/24
#       65 routes through 10.0.2.1 .. 10.0.2.65 on each device
PN=/proc/net/arp_project
NOBODY="setpriv --reuid=65534 --regid=65534 --clear-groups"
TRUNC='... truncated, read /proc/net/arp_project/%s in each namespace'
hdr() { head -n1 "$1" 2>/dev/null | awk '{$1 = $1; print}'; }

clearlog
reset_state
mkns gx 10.0.2.201/24
ip link add pgy type veth peer name eth1 netns gx
ip link set pgy master br0 up
ip -n gx link set eth1 up
ip -n gx addr add 10.0.2.202/24 dev eth1
ip netns exec gx sysctl -qw net.ipv4.conf.all.arp_ignore=1
sleep 2
for i in $(seq 1 65); do
	ip -n gx route add 172.18.$i.0/24 via 10.0.2.$i dev eth0
	ip -n gx route add 172.19.$i.0/24 via 10.0.2.$i dev eth1
done
sleep 2
for _ in 1 2; do
	for i in $(seq 1 65); do
		ip netns exec gx ping -c1 -W1 -I eth0 10.0.2.$i >/dev/null 2>&1 &
		ip netns exec gx ping -c1 -W1 -I eth1 10.0.2.$i >/dev/null 2>&1 &
	done
	wait
done
resolve 10.0.0.1
resolve 10.0.0.254
sleep 0.5
VINUM=$(stat -L -c %i /run/netns/v)
XINUM=$(stat -L -c %i /run/netns/gx)
SX=$(awk -v n="$XINUM" '$4 == n' $AP/protected_gw_hwaddr | wc -l)
say "v netns $VINUM, gx netns $XINUM, gx lines in sysfs protected_gw_hwaddr $SX"

# T27a the sysfs read files are root's
for f in protected_gw_hwaddr alt_gw_hwaddr detected_attacker_hwaddr; do
	$NOBODY cat $AP/$f >/dev/null 2>/tmp/t27a.$f
	echo "$? $(stat -c %a $AP/$f) $(cat /tmp/t27a.$f)"
done > /tmp/t27a.out
cat /tmp/t27a.out
check 27a "an unprivileged user cannot read the sysfs gateway and block lists" \
	bash -c "[ \$(grep -c '^1 400 .*Permission denied' /tmp/t27a.out) = 3 ]"

# T27b a namespace reads its own gateways and nobody else's
ip netns exec v cat $PN/protected_gw > /tmp/t27b.v 2>&1
ip netns exec gx cat $PN/protected_gw > /tmp/t27b.gx 2>&1
ip netns exec v $NOBODY cat $PN/protected_gw > /tmp/t27b.vn 2>&1
VN=$?
cat /tmp/t27b.v
head -3 /tmp/t27b.gx
V1=$(awk -v m="$G1" '$1 == "eth0" && $2 == "10.0.0.1" && $3 == m' /tmp/t27b.v | wc -l)
V2=$(awk -v m="$G2" '$1 == "eth0" && $2 == "10.0.0.254" && $3 == m' /tmp/t27b.v | wc -l)
VX=$(grep -c '10\.0\.2\.' /tmp/t27b.v)
XV=$(grep -c '10\.0\.0\.' /tmp/t27b.gx)
say "v: header '$(hdr /tmp/t27b.v)', .1 $V1, .254 $V2, gx's $VX; gx: v's $XV; nobody in v rc=$VN"
check 27b "/proc/net/arp_project/protected_gw shows the namespace's own gateways only" \
	bash -c "[ '$(hdr /tmp/t27b.v)' = 'Device Gateway HWaddress' ] && [ $V1 = 1 ] && [ $V2 = 1 ] && [ $VX = 0 ] && [ $SX -ge 1 ] && [ $XV = 0 ] && [ $VN = 0 ] && cmp -s /tmp/t27b.v /tmp/t27b.vn"

# T28 more than a page: /proc has every line, sysfs says it stopped
ip netns exec gx cat $PN/protected_gw > /tmp/t28.gx 2>&1
PX=$(awk 'NR > 1 && NF == 3' /tmp/t28.gx | wc -l)
P0=$(awk 'NR > 1 && $1 == "eth0" && NF == 3' /tmp/t28.gx | wc -l)
P1=$(awk 'NR > 1 && $1 == "eth1" && NF == 3' /tmp/t28.gx | wc -l)
cp $AP/protected_gw_hwaddr /tmp/t28.sys
SZ=$(wc -c < /tmp/t28.sys)
LAST=$(tail -n1 /tmp/t28.sys)
SBAD=$(sed '$d' /tmp/t28.sys | awk 'NF != 4' | wc -l)
WANT=$(printf "$TRUNC" protected_gw)
say "gx in /proc: $PX lines (eth0 $P0, eth1 $P1); sysfs $SZ bytes, $SBAD broken lines before the last, last '$LAST'"
check 28 "every gateway in /proc, sysfs ends in the truncation note after whole lines" \
	bash -c "[ $P0 = 64 ] && [ $P1 = 64 ] && [ $PX = 128 ] && [ '$LAST' = '$WANT' ] && [ $SBAD = 0 ] && [ \"\$(tail -c1 /tmp/t28.sys | od -An -c | tr -d ' ')\" = '\n' ]"

# T28b the block list: the namespace column in sysfs, its own entries in /proc
clearlog
echo 0 > $AP/allow_multi_gw_hwaddr
A=02:00:00:00:00:28; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
sleep 0.5
VIDX=$(ip -n v -o link show eth0 | cut -d: -f1)
SL=$(grep "$A" $AP/detected_attacker_hwaddr)
ip netns exec v cat $PN/detected_attacker > /tmp/t28b.v 2>&1
ip netns exec gx cat $PN/detected_attacker > /tmp/t28b.gx 2>&1
ip netns exec v cat $PN/alt_gw > /tmp/t28b.alt 2>&1
cat /tmp/t28b.v
DV=$(awk -v a="$A" 'NR > 1 && $1 == "eth0" && $2 == a && NF == 2' /tmp/t28b.v | wc -l)
DX=$(wc -l < /tmp/t28b.gx)
say "sysfs '$SL', v /proc $DV, gx /proc lines $DX header '$(hdr /tmp/t28b.gx)', alt_gw header '$(hdr /tmp/t28b.alt)'"
check 28b "detected_attacker_hwaddr names the namespace, /proc lists only the namespace's own" \
	bash -c "[ '$SL' = '$VIDX $A $VINUM' ] && [ '$(hdr /tmp/t28b.v)' = 'Device HWaddress' ] && [ $DV = 1 ] && [ $DX = 1 ] && [ '$(hdr /tmp/t28b.gx)' = 'Device HWaddress' ] && [ '$(hdr /tmp/t28b.alt)' = 'Device Gateway HWaddress' ]"
klog | grep arp_project | tail -5

ip netns del gx
reset_state
resolve 10.0.0.1
resolve 10.0.0.254
resolve 10.0.0.253
say "after G protected .1 $(prot 10.0.0.1) .254 $(prot 10.0.0.254)"
