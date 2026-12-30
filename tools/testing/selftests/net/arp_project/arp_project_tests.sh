#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# arp_project tests, run by arp_project.sh in a network namespace of their own.
# Pass criteria come from Documentation/networking/arp_project.rst.
#
#   v   the host under test   eth0 10.0.0.2/24, 10.0.2.200/24
#   g1  default gateway       eth0 10.0.0.1
#   g2  second gateway        eth0 10.0.0.254, 10.0.0.253 (nexthop object)
#   at  claimant / attacker   eth0 10.0.0.66, its MAC changed per test
#   gm  65 gateways           eth0 10.0.2.1 .. 10.0.2.65
# All on br0, in the namespace arp_project.sh made for it.

HERE=$(cd "$(dirname "$0")" && pwd)
export ARPT_DIR=$HERE
SEND="python3 -I $HERE/send.py"
AP=/sys/kernel/arp_project
PASS=0
FAIL=0

say() { echo "--- $*"; }
ok() { echo "T$1 pass: $2"; PASS=$((PASS + 1)); }
no() { echo "T$1 FAIL: $2"; FAIL=$((FAIL + 1)); }
check() { # check N desc cond-command...
	local n=$1 d=$2; shift 2
	if "$@"; then ok "$n" "$d"; else no "$n" "$d"; fi
}

macof() { cat "/sys/class/net/$1/address" 2>/dev/null || ip -n "$1" -br link show eth0 | awk '{print $3}'; }
nsmac() { ip -n "$1" -br link show eth0 | awk '{print $3}'; }
prot() { awk -v gw="$1" '$2 == gw {print $3}' $AP/protected_gw_hwaddr; }
neighmac() { ip -n v neigh show "$1" dev eth0 | awk '{for (i=1;i<=NF;i++) if ($i=="lladdr") print $(i+1)}'; }
# A gateway asks for v by unicast 5 s after v last pinged it. Landing between
# the del and the ping, that request puts the entry back as STALE, and the
# ping then broadcasts nothing and leaves it in DELAY: start over.
resolve() {
	local i
	for i in 1 2 3 4 5; do
		ip -n v neigh del "$1" dev eth0 2>/dev/null
		ip netns exec v ping -c1 -W1 "$1" >/dev/null 2>&1
		ip -n v neigh show "$1" dev eth0 | grep -q DELAY || return 0
	done
	echo "resolve: no broadcast for $1 in $i tries" >&2
}
logged() { klog | grep -q -- "$1"; }
# The kernel log since the last clearlog. The log is not cleared, so it
# stays whole for whoever reads it after the test. KLOG_FROM is the line it
# ended with then. When that one has been overwritten, all there is came later.
clearlog() { KLOG_FROM=$(dmesg | tail -n 1); export KLOG_FROM; }
klog() { dmesg | awk '{ l[n++] = $0 } $0 == ENVIRON["KLOG_FROM"] { n = 0 } END { for (i = 0; i < n; i++) print l[i] }'; }
export -f klog
# in_init_net COMMAND...: run COMMAND in the initial network namespace, that
# of pid 1.
in_init_net() { nsenter --net=/proc/1/ns/net "$@"; }
setmac() { ip -n at link set eth0 address "$1"; }
# After "ip netns exec NS send.py answer ... &" (or anything that calls
# send.ready()): wait until the answering socket is up, at most 5 s.
# Python can take well over 0.3 s to start, and a broadcast sent before
# the socket is up goes unanswered.
answer_ready() {
	local i
	for i in $(seq 1 50); do
		[ -e /tmp/answer.ready.$! ] && return 0
		sleep 0.1
	done
	echo "answer_ready: pid $! not ready after 5s"
}
# wait_for SECS COMMAND...: until COMMAND succeeds, at most SECS seconds.
wait_for() {
	local end=$((SECONDS + $1)); shift
	until "$@"; do
		[ $SECONDS -lt $end ] || return 1
		sleep 0.2
	done
}
# A claimant answers until it is stopped once its verdict is in: how long a
# verification takes on a loaded host is not known beforehand.
blocked() { grep -q "$1" $AP/detected_attacker_hwaddr; }
accepted() { grep -q "$1" $AP/alt_gw_hwaddr; }
stop() { kill "$@" 2>/dev/null; wait "$@" 2>/dev/null; }
reset_state() {
	echo 1 > $AP/clear_attacker_hwaddr
	echo 1 > $AP/clear_gw_hwaddr
	echo 1 > $AP/allow_multi_gw_hwaddr
	echo 0 > $AP/allow_gw_hwaddr_change
}

mkns() { # mkns NAME ADDR...
	local n=$1; shift
	ip netns add "$n"
	ip link add "p$n" type veth peer name eth0 netns "$n"
	ip link set "p$n" master br0 up
	ip -n "$n" link set lo up
	ip -n "$n" link set eth0 up
	for a in "$@"; do ip -n "$n" addr add "$a" dev eth0; done
}

ip link add br0 type bridge
ip link set br0 up
mkns v 10.0.0.2/24 10.0.2.200/24
mkns g1 10.0.0.1/24
mkns g2 10.0.0.254/24 10.0.0.253/24
mkns at 10.0.0.66/24
mkns gm
for i in $(seq 1 65); do ip -n gm addr add 10.0.2.$i/24 dev eth0; done
ip netns exec at sysctl -qw net.ipv4.conf.all.arp_ignore=8   # the claimant only answers through send.py
sleep 2

G1=$(nsmac g1)
G2=$(nsmac g2)
VMAC=$(nsmac v)
say "g1 $G1  g2 $G2  v $VMAC"

# T1 several gateways, each protected with its own address
clearlog
ip -n v route add default via 10.0.0.1
ip -n v route add 192.168.50.0/24 via 10.0.0.254
sleep 1
resolve 10.0.0.1
resolve 10.0.0.254
sleep 0.5
check 1 "default and second gateway both protected" \
	test "$(prot 10.0.0.1)" = "$G1" -a "$(prot 10.0.0.254)" = "$G2"
cat $AP/protected_gw_hwaddr

# T2 a reply nobody asked for is ignored
clearlog
A=02:00:00:00:00:02; setmac $A
ip netns exec at $SEND send eth0 reply $A 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
sleep 0.5
check 2 "unasked reply ignored, table and protection kept" \
	bash -c "[ '$(neighmac 10.0.0.1)' = '$G1' ] && [ '$(prot 10.0.0.1)' = '$G1' ] && klog | grep -q '$A claims the gateway without being asked, ignored' && ! klog | grep -q '$A is claiming the gateway, probing both'"

# T3 claimant answers this host's broadcast, multi off -> blocked
clearlog
echo 0 > $AP/allow_multi_gw_hwaddr
A=02:00:00:00:00:03; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/tmp/t3.out &
answer_ready
resolve 10.0.0.1
wait
check 3 "answering claimant verified and blocked, gateway kept" \
	bash -c "klog | grep -q '$A is claiming the gateway, probing both' && klog | grep -q 'ARP spoofing attacker detected as $A' && grep -q '$A' $AP/detected_attacker_hwaddr && [ '$(prot 10.0.0.1)' = '$G1' ] && [ '$(neighmac 10.0.0.1)' = '$G1' ]"
klog | grep arp_project | tail -5
cat $AP/detected_attacker_hwaddr
say "t3 claimant $(cat /tmp/t3.out), probing lines $(klog | grep -c "$A is claiming the gateway, probing both")"
check 3b "one probing line for one verification, however often the claimant answers" \
	bash -c "[ \$(awk '/^answered/ {print \$2}' /tmp/t3.out) -ge 3 ] && [ \$(klog | grep -c '$A is claiming the gateway, probing both') -eq 1 ]"
echo 1 > $AP/allow_multi_gw_hwaddr

# T4 a route goes away and comes back, its record is kept
clearlog
ip -n v route del 192.168.50.0/24 via 10.0.0.254
sleep 1
GONE=$(prot 10.0.0.254)
ip -n v route add 192.168.50.0/24 via 10.0.0.254
sleep 1
check 4 "unlisted while routeless, back with the same address" \
	test -z "$GONE" -a "$(prot 10.0.0.254)" = "$G2"

# T5 link down and up keeps what was learned
clearlog
ip -n v link set eth0 down
sleep 1
ip -n v link set eth0 up
ip -n v route replace default via 10.0.0.1
ip -n v route replace 192.168.50.0/24 via 10.0.0.254
sleep 1
check 5 "link flap keeps both protected addresses" \
	test "$(prot 10.0.0.1)" = "$G1" -a "$(prot 10.0.0.254)" = "$G2"

# T6 a route through an ip nexthop object
clearlog
ip -n v nexthop add id 10 via 10.0.0.253 dev eth0
ip -n v route add 192.168.60.0/24 nhid 10
sleep 1
resolve 10.0.0.253
sleep 0.5
check 6 "nexthop object gateway protected" test "$(prot 10.0.0.253)" = "$G2"

# T7 more gateways than a device keeps
clearlog
for i in $(seq 1 65); do ip -n v route add 172.16.$i.0/24 via 10.0.2.$i; done
sleep 2
for i in $(seq 1 65); do ip netns exec v ping -c1 -W1 10.0.2.$i >/dev/null 2>&1 & done
wait
VIDX=$(ip -n v -o link show eth0 | cut -d: -f1)
N=$(awk -v i="$VIDX" '$1 == i' $AP/protected_gw_hwaddr | wc -l)
MISS=$(for i in $(seq 1 65); do [ -z "$(prot 10.0.2.$i)" ] && echo x; done | wc -l)
say "v protected lines: $N, 10.0.2.x not protected: $MISS"
check 7 "at most 64 gateways, the rest logged and left out" \
	bash -c "[ $N -le 64 ] && [ $MISS -ge 1 ] && klog | grep -q 'has more than 64 gateways'"
for i in $(seq 1 65); do ip -n v route del 172.16.$i.0/24 via 10.0.2.$i; done
sleep 1

# T8 ARP flux: a second port answers the broadcast, multi on -> accepted
clearlog
A=02:00:00:00:00:08; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/tmp/t8.out &
answer_ready
resolve 10.0.0.1
wait
check 8 "second port accepted as another gateway port" \
	bash -c "klog | grep -q '$A also answers for the gateway' && grep -q '$A' $AP/alt_gw_hwaddr && [ '$(prot 10.0.0.1)' = '$G1' ]"
cat $AP/alt_gw_hwaddr
say "t8 claimant $(cat /tmp/t8.out), probing lines $(klog | grep -c "$A is claiming the gateway, probing both")"
check 8b "one probing line for one verification, however often the claimant answers" \
	bash -c "[ \$(awk '/^answered/ {print \$2}' /tmp/t8.out) -ge 3 ] && [ \$(klog | grep -c '$A is claiming the gateway, probing both') -eq 1 ]"

# T9 that port replies unasked -> dropped from the accepted ports
clearlog
ip netns exec at $SEND send eth0 reply $A 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
sleep 0.5
check 9 "accepted port that answers unasked is dropped" \
	bash -c "klog | grep -q '$A was a gateway port but answered unasked, dropped' && ! grep -q '$A' $AP/alt_gw_hwaddr"

# T10 a request from a claimant is answered, the table stays
clearlog
A=02:00:00:00:00:0a; setmac $A
ip netns exec at $SEND send eth0 request $A 10.0.0.1 00:00:00:00:00:00 10.0.0.2 --expect-reply 1 >/tmp/t10.out
R=$?
sleep 0.3
check 10 "claimant request answered, table not moved" \
	bash -c "[ $R = 0 ] && [ '$(neighmac 10.0.0.1)' = '$G1' ] && [ '$(prot 10.0.0.1)' = '$G1' ]"
cat /tmp/t10.out

# T11 the gateway goes silent and somebody else answers
clearlog
ip -n g1 link set eth0 arp off
A=02:00:00:00:00:0b; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
R1=$(klog | grep -c "gateway looks replaced by $A, refused because allow_gw_hwaddr_change is off")
P1=$(prot 10.0.0.1)
clearlog
echo 1 > $AP/allow_gw_hwaddr_change
A=02:00:00:00:00:0c; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
R2=$(klog | grep -c "gateway replaced, now protecting $A")
P2=$(prot 10.0.0.1)
say "off: refused=$R1 protected=$P1  on: replaced=$R2 protected=$P2"
check 11 "replacement refused when off, taken when on" \
	bash -c "[ $R1 -ge 1 ] && [ '$P1' = '$G1' ] && [ $R2 -ge 1 ] && [ '$P2' = '$A' ]"
echo 0 > $AP/allow_gw_hwaddr_change
ip -n g1 link set eth0 arp on

# T12 the two clear files
clearlog
echo 0 > $AP/allow_multi_gw_hwaddr
A=02:00:00:00:00:0d; setmac $A
echo 1 > $AP/clear_gw_hwaddr
resolve 10.0.0.1
ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
answer_ready
resolve 10.0.0.1
wait
B1=$(grep -c "$A" $AP/detected_attacker_hwaddr)
echo 1 > $AP/clear_attacker_hwaddr
B2=$(grep -c . $AP/detected_attacker_hwaddr)
echo 1 > $AP/clear_gw_hwaddr
C1=$(grep -c . $AP/protected_gw_hwaddr)
resolve 10.0.0.1
P=$(prot 10.0.0.1)
say "blocked before $B1 after $B2, protected after clear $C1, relearned $P"
check 12 "clear_attacker empties the block list, clear_gw relearns the gateway" \
	bash -c "[ $B1 -ge 1 ] && [ $B2 = 0 ] && [ $C1 = 0 ] && [ '$P' = '$G1' ]"
reset_state

# T13 a quiet second port, answering broadcast and unicast but never asking
clearlog
reset_state
resolve 10.0.0.1
A=02:00:00:00:00:13; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.1 8 >/tmp/t13.out &
answer_ready
resolve 10.0.0.1
wait
check 13 "quiet second port accepted without traffic of its own" \
	bash -c "klog | grep -q '$A also answers for the gateway' && grep -q '$A' $AP/alt_gw_hwaddr && [ '$(prot 10.0.0.1)' = '$G1' ]"
cat /tmp/t13.out
klog | grep arp_project | tail -5
cat $AP/alt_gw_hwaddr

# T14 the gateway goes silent and a quiet claimant takes over, change on
clearlog
reset_state
resolve 10.0.0.1
ip -n g1 link set eth0 arp off
echo 1 > $AP/allow_gw_hwaddr_change
A=02:00:00:00:00:14; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.1 8 >/tmp/t14.out &
answer_ready
resolve 10.0.0.1
wait
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
say "protected $P, table $M"
check 14 "quiet replacement taken, protection and table both moved" \
	bash -c "klog | grep -q 'gateway replaced, now protecting $A' && [ '$P' = '$A' ] && [ '$M' = '$A' ]"
cat /tmp/t14.out
klog | grep arp_project | tail -5
echo 0 > $AP/allow_gw_hwaddr_change
ip -n g1 link set eth0 arp on
echo 1 > $AP/clear_gw_hwaddr
resolve 10.0.0.1
say "after T14 protected $(prot 10.0.0.1)"

# T15 a claimant that only answers broadcasts never answers a probe
clearlog
reset_state
resolve 10.0.0.1
A=02:00:00:00:00:15; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.77 30 --bcast-only >/dev/null &
PRE=$!
answer_ready
ip netns exec g2 $SEND send eth0 request $G2 10.0.0.254 00:00:00:00:00:00 10.0.0.77 $A --expect-reply 1 >/dev/null
U=$?
ip netns exec g2 $SEND send eth0 request $G2 10.0.0.254 00:00:00:00:00:00 10.0.0.77 --expect-reply 1 >/dev/null
BC=$?
kill $PRE 2>/dev/null
wait
say "--bcast-only: unicast request rc=$U (want 1), broadcast request rc=$BC (want 0)"
ip netns exec at $SEND answer eth0 10.0.0.1 15 --bcast-only >/tmp/t15.out &
answer_ready
# diagnosis of the intermittent "answered 0": does the broadcast reach the
# bridge at all? g2 counts broadcast requests for 10.0.0.1 meanwhile.
ip netns exec g2 python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
s = send.sock("eth0")
s.settimeout(0.05)
send.ready()
gw = send.ip("10.0.0.1")
n = 0
end = time.time() + 15
while time.time() < end:
    try:
        p = send.parse(s.recv(2048))
    except OSError:
        continue
    if p and p["op"] == 1 and p["tpa"] == gw and p["dst"] == send.BCAST:
        n += 1
print("g2 saw broadcasts", n)
' >/tmp/t15g2.out &
answer_ready
say "t15 before resolve: $(ip -n v neigh show 10.0.0.1 dev eth0)"
resolve 10.0.0.1
say "t15 after resolve: $(ip -n v neigh show 10.0.0.1 dev eth0)"
wait
say "t15 $(cat /tmp/t15g2.out)"
check 15 "claimant that never answers a probe is judged, nobody blocked" \
	bash -c "[ $U = 1 ] && [ $BC = 0 ] && klog | grep -q '$A never answered for the gateway, blocking nobody' && [ '$(prot 10.0.0.1)' = '$G1' ] && [ '$(neighmac 10.0.0.1)' = '$G1' ]"
cat /tmp/t15.out
klog | grep arp_project | tail -5

# T16 a failed entry still holding an old address is not taken as the gateway's
clearlog
reset_state
resolve 10.0.0.1
A=02:00:00:00:00:16
ip -n v neigh replace 10.0.0.1 lladdr $A dev eth0 nud stale
ip -n v neigh change 10.0.0.1 dev eth0 nud failed
say "neigh change nud failed rc=$?"
ip -n v neigh show 10.0.0.1 dev eth0
echo 1 > $AP/clear_gw_hwaddr
ip -n g1 neigh del 10.0.0.2 dev eth0 2>/dev/null
ip netns exec g1 ping -c1 -W1 10.0.0.2 >/dev/null 2>&1
sleep 0.5
P=$(prot 10.0.0.1)
say "protected after clear $P"
check 16 "clear_gw_hwaddr does not relearn a failed entry's address" \
	test "$P" = "$G1"
klog | grep arp_project | tail -5
reset_state
resolve 10.0.0.1

# T17 ignore_proxy_arp on a forwarding host only stops proxy answers
clearlog
ip netns exec v sysctl -qw net.ipv4.ip_forward=1
ip -n v link add dm0 type veth peer name dm1
ip -n v link set dm1 up
ip -n v link set dm0 up
ip -n v addr add 10.9.0.1/24 dev dm0
ip netns exec v sysctl -qw net.ipv4.conf.eth0.proxy_arp=1
A=02:00:00:00:00:17; setmac $A
echo 0 > $AP/ignore_proxy_arp
sleep 0.5
ip netns exec at $SEND send eth0 request $A 10.0.0.66 00:00:00:00:00:00 10.9.0.5 --expect-reply 1 >/tmp/t17.out
R0=$?
echo 1 > $AP/ignore_proxy_arp
ip netns exec at $SEND send eth0 request $A 10.0.0.66 00:00:00:00:00:00 10.9.0.5 --expect-reply 1 >>/tmp/t17.out
R1=$?
say "proxy answer with ignore_proxy_arp=0 rc=$R0 (want 0), =1 rc=$R1 (want 1)"
cat /tmp/t17.out
check 17a "proxy request goes unanswered with ignore_proxy_arp" \
	bash -c "[ $R0 = 0 ] && [ $R1 = 1 ]"
clearlog
ip -n v neigh replace 10.0.0.66 lladdr 02:00:00:00:01:01 dev eth0 nud stale
sleep 1.5
B=02:00:00:00:00:18; setmac $B
ip netns exec at $SEND send eth0 request $B 10.0.0.66 00:00:00:00:00:00 10.0.0.99
sleep 0.5
M=$(neighmac 10.0.0.66)
say "10.0.0.66 now $M"
check 17b "request for somebody else's address still updates the sender" \
	bash -c "[ '$M' = '$B' ] && ! klog | grep -q 'Ignoring proxy ARP'"
klog | grep arp_project | tail -5
clearlog
ip netns exec v sysctl -qw net.ipv4.conf.eth0.proxy_arp=0
ip -n v neigh replace 10.0.0.66 lladdr 02:00:00:00:01:01 dev eth0 nud stale
sleep 1.5
C=02:00:00:00:00:19; setmac $C
ip netns exec at $SEND send eth0 request $C 10.0.0.66 00:00:00:00:00:00 10.9.0.5 --expect-reply 1 >/tmp/t17c.out
R2=$?
M=$(neighmac 10.0.0.66)
say "routed out dm0, proxy_arp off: reply rc=$R2 (want 1), 10.0.0.66 now $M"
check 17c "request routed out another device, not proxied, still updates the sender" \
	bash -c "[ $R2 = 1 ] && [ '$M' = '$C' ] && ! klog | grep -q 'Ignoring proxy ARP'"
klog | grep arp_project | tail -5
echo 0 > $AP/ignore_proxy_arp
ip netns exec v sysctl -qw net.ipv4.ip_forward=0
ip -n v link del dm0

# Extra tests, ARPT="A B" -> tests.d/A.sh tests.d/B.sh; all of them by default
for t in ${ARPT-A B E7 D J F C G I H K R O P N S U Q L M T V W X Y Z}; do
	# shellcheck source=/dev/null
	if [ -f "$HERE/tests.d/$t.sh" ]; then . "$HERE/tests.d/$t.sh"; else no "x-$t" "tests.d/$t.sh missing"; fi
done

echo "=== result: $PASS pass, $FAIL fail"
