# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task A: the protected address is only taken from the answer to this
# host's own request. Sourced by arp_project_tests.sh with ARPT=A.

# Forget what is protected for the gateway and what the table holds for it.
unpin() {
	reset_state
	ip -n v neigh del 10.0.0.1 dev eth0 2>/dev/null
	sleep 0.2
}

# How many ARP frames carrying SHA reach v's eth0 within SECS.
sniff_sha() { # sniff_sha SECS SHA
	ip netns exec v python3 -I -c '
import os, socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
s.bind(("eth0", 0))
s.settimeout(0.1)
want = bytes(int(x, 16) for x in sys.argv[2].split(":"))
end = time.time() + float(sys.argv[1])
n = 0
while time.time() < end:
    try:
        b = s.recv(2048)
    except socket.timeout:
        continue
    if len(b) >= 28 and b[22:28] == want:
        n += 1
print(n)' "$1" "$2"
}

# A broadcast ARP frame from at whose Ethernet source differs from its sha.
rawsend() { # rawsend ETHSRC OP SHA SPA THA TPA
	ip netns exec at python3 -I -c '
import socket, struct, sys
m = lambda s: bytes(int(x, 16) for x in s.split(":"))
src, op, sha, spa, tha, tpa = sys.argv[1:7]
f = (b"\xff" * 6 + m(src) + struct.pack("!H", 0x0806) +
     struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1 if op == "request" else 2) +
     m(sha) + socket.inet_aton(spa) + m(tha) + socket.inet_aton(tpa))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
s.bind(("eth0", 0))
s.send(f)' "$@"
}

# One frame from the claimant before the gateway is first resolved, then a
# normal resolution. The frame must not set the protected address, and the
# real gateway must be protected and reachable afterwards.
pin_try() { # pin_try N DESC SEND-ARGS...
	local n=$1 d=$2 p0 p1 n0 r p m
	shift 2
	clearlog
	unpin
	p0=$(prot 10.0.0.1)
	ip netns exec at $SEND send eth0 "$@"
	sleep 0.3
	p1=$(prot 10.0.0.1)
	n0=$(neighmac 10.0.0.1)
	ip -n v neigh del 10.0.0.1 dev eth0 2>/dev/null
	ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
	r=$?
	sleep 0.3
	p=$(prot 10.0.0.1)
	m=$(neighmac 10.0.0.1)
	say "T$n before '$p0' after frame '$p1' table '$n0', ping rc=$r, protected $p table $m"
	check "$n" "$d" \
		bash -c "[ -z '$p0' ] && [ -z '$p1' ] && [ '$n0' != '$A' ] && [ $r = 0 ] && [ '$p' = '$G1' ] && [ '$m' = '$G1' ] && ! klog | grep -q 'gateway looks replaced'"
	klog | grep arp_project | tail -3
}

# T18 S1a: a broadcast reply for the gateway, sent before this host asked
A=02:00:00:00:00:1a; setmac $A
pin_try 18 "broadcast reply before first resolution does not pick the protected address" \
	reply $A 10.0.0.1 ff:ff:ff:ff:ff:ff 10.0.0.99

# T18a..T18d the same claim written other ways
pin_try 18a "gratuitous reply (sip = tip = gateway) before first resolution ignored" \
	reply $A 10.0.0.1 ff:ff:ff:ff:ff:ff 10.0.0.1
pin_try 18b "unasked reply addressed to this host before first resolution ignored" \
	reply $A 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
pin_try 18c "request from the gateway address for another host ignored" \
	request $A 10.0.0.1 00:00:00:00:00:00 10.0.0.99
pin_try 18d "gratuitous request (sip = tip = gateway) ignored" \
	request $A 10.0.0.1 00:00:00:00:00:00 10.0.0.1

# T18e a zero or multicast sha. With the Ethernet source equal to it, as a
# station would send it, the bridge drops the frame; with a real source
# under it, v sees it but the sha does not match the link.
clearlog
unpin
for S in 00:00:00:00:00:00 01:00:5e:00:00:01; do
	sniff_sha 1 $S >/tmp/a18e.$S &
	sleep 0.3
	ip netns exec at $SEND send eth0 reply $S 10.0.0.1 ff:ff:ff:ff:ff:ff 10.0.0.99
	ip netns exec at $SEND send eth0 reply $S 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
	wait
	say "sha $S with the same Ethernet source: v saw $(cat /tmp/a18e.$S) frames"
done
Z1=$(cat /tmp/a18e.00:00:00:00:00:00)
M1=$(cat /tmp/a18e.01:00:5e:00:00:01)
for S in 00:00:00:00:00:00 01:00:5e:00:00:01; do
	sniff_sha 1 $S >/tmp/a18e.$S &
	sleep 0.3
	rawsend $A reply $S 10.0.0.1 ff:ff:ff:ff:ff:ff 10.0.0.99
	rawsend $A request $S 10.0.0.1 00:00:00:00:00:00 10.0.0.2
	wait
	say "sha $S under Ethernet source $A: v saw $(cat /tmp/a18e.$S) frames"
done
Z2=$(cat /tmp/a18e.00:00:00:00:00:00)
M2=$(cat /tmp/a18e.01:00:5e:00:00:01)
P1=$(prot 10.0.0.1)
N1=$(neighmac 10.0.0.1)
resolve 10.0.0.1
sleep 0.3
P=$(prot 10.0.0.1)
say "bridged: zero $Z1 mcast $M1, real source: zero $Z2 mcast $M2; after frames '$P1' table '$N1', then $P"
check 18e "zero or multicast sha never becomes the protected address" \
	bash -c "[ -z '$P1' ] && [ -z '$N1' ] && [ '$P' = '$G1' ]"

# T19 S1b: a request from the gateway address pins it first, multi off, and
# the claimant then answers the probes. The real gateway must not be blocked.
clearlog
unpin
echo 0 > $AP/allow_multi_gw_hwaddr
A=02:00:00:00:00:1b; setmac $A
P0=$(prot 10.0.0.1)
ip netns exec at $SEND send eth0 request $A 10.0.0.1 00:00:00:00:00:00 10.0.0.2
sleep 0.3
P1=$(prot 10.0.0.1)
N1=$(neighmac 10.0.0.1)
ip -n v neigh del 10.0.0.1 dev eth0 2>/dev/null
ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1 &
PING=$!
sleep 0.2
ip netns exec at $SEND answer eth0 10.0.0.1 5 >/tmp/a19.out &
wait $PING
R=$?
wait
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
say "T19 before '$P0' after request '$P1' table '$N1', ping rc=$R, protected $P table $M, claimant $(cat /tmp/a19.out)"
cat $AP/detected_attacker_hwaddr
check 19 "request before first resolution does not pin the claimant, gateway not blocked" \
	bash -c "[ -z '$P0' ] && [ -z '$P1' ] && [ '$N1' != '$A' ] && [ $R = 0 ] && [ '$P' = '$G1' ] && [ '$M' = '$G1' ] && ! grep -qi '$G1' $AP/detected_attacker_hwaddr && ! klog | grep -q 'attacker detected as $G1'"
klog | grep arp_project | tail -5

# T19a the gateway asks for this host before this host asked for it: the
# request is answered, and the protected address still comes from this
# host's own resolution right after.
clearlog
unpin
ip -n g1 neigh del 10.0.0.2 dev eth0 2>/dev/null
ip netns exec g1 ping -c1 -W1 10.0.0.2 >/dev/null 2>&1
R=$?
sleep 0.3
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
say "T19a g1 ping rc=$R, protected $P table $M"
check 19a "gateway asking first still answered, then protected by the reply to this host" \
	bash -c "[ $R = 0 ] && [ '$P' = '$G1' ] && [ '$M' = '$G1' ]"
klog | grep arp_project | tail -3

reset_state
resolve 10.0.0.1
say "after task A protected $(prot 10.0.0.1)"
