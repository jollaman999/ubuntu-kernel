# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task G1 (2026-12-14): a gateway entry written before its record existed,
# or left valid behind clear_gw_hwaddr, must not become the protected
# address, and an answer refused for its framing alone is logged. Each
# check FAILs on the kernel that has the defect. Sourced by arp_project_tests.sh
# with ARPT=S.

# s_route_forge GW NET SHA: add the route to NET through GW in v and, in
# the same breath, send one broadcast request from at claiming GW with
# SHA. The record of GW is made ARP_GW_SYNC_DELAY or more after the route,
# and a command started after "ip route add" lands too late under KASAN,
# so one process does both: it opens the socket in at, enters v's
# namespace for the netlink request, and reads v's ARP table 10 ms after
# the frame. Prints the netlink error and what the table then holds.
s_route_forge() {
	ip netns exec at python3 -I -c '
import os, socket, struct, sys, time
sys.path.insert(0, sys.argv[1])
import send
gw, net, sha = sys.argv[2], sys.argv[3], sys.argv[4]
addr, plen = net.split("/")
s = send.sock("eth0")
f = send.frame(send.BCAST, send.mac(sha), 1, send.mac(sha), send.ip(gw),
               bytes(6), send.ip("10.0.0.2"))
with open("/run/netns/v") as ns:
    os.setns(ns.fileno(), os.CLONE_NEWNET)


def rta(t, d):
    return struct.pack("HH", 4 + len(d), t) + d + bytes(-len(d) % 4)


# rtmsg: AF_INET, dst_len, src_len, tos, RT_TABLE_MAIN, RTPROT_BOOT,
# RT_SCOPE_UNIVERSE, RTN_UNICAST, flags; then RTA_DST, RTA_GATEWAY, RTA_OIF
body = struct.pack("BBBBBBBBI", socket.AF_INET, int(plen), 0, 0, 254, 3, 0, 1, 0)
body += rta(1, socket.inet_aton(addr)) + rta(5, socket.inet_aton(gw))
body += rta(4, struct.pack("i", socket.if_nametoindex("eth0")))
nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
# RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE
nl.send(struct.pack("IHHII", 16 + len(body), 24, 0x605, 1, 0) + body)
s.send(f)
err = struct.unpack("i", nl.recv(4096)[16:20])[0]
time.sleep(0.01)
hw = [x.split()[3] for x in open("/proc/self/net/arp") if x.split()[0] == gw]
print("route", err, "table", hw[0] if hw else "-")' "$HERE" "$@"
}

# s_answer_framed GW ETHSRC SHA THA SECS: for SECS seconds answer every
# request for GW from at, with ETHSRC as the link source, SHA as the
# sender and THA as the target hardware address.
s_answer_framed() {
	ip netns exec at python3 -I -c '
import sys, time
sys.path.insert(0, sys.argv[1])
import send
gw = send.ip(sys.argv[2])
src, sha, tha = (send.mac(x) for x in sys.argv[3:6])
s = send.sock("eth0")
s.settimeout(0.05)
send.ready()
n = 0
end = time.time() + float(sys.argv[6])
while time.time() < end:
    try:
        p = send.parse(s.recv(2048))
    except OSError:
        continue
    if p and p["op"] == 1 and p["tpa"] == gw:
        s.send(send.frame(p["src"], src, 2, sha, gw, tha, p["spa"]))
        n += 1
print("answered", n)' "$HERE" "$@" &
	answer_ready
}

# s_window N GW NET PRE DESC: one forged request from at for GW lands
# right after the route through GW is added, before GW has a record. Then
# the real gateway (g1, which holds GW) asks for v, and v pings GW without
# clearing its entry. PRE is 1 when what the test set up beforehand held.
s_window() {
	local n=$1 gw=$2 net=$3 pre=$4 d=$5 fo p1 r p m
	fo=$(s_route_forge "$gw" "$net" "$A")
	sleep 1.5   # the walk makes the record
	ip netns exec g1 $SEND send eth0 request "$G1" "$gw" 00:00:00:00:00:00 10.0.0.2
	sleep 0.3
	p1=$(prot "$gw")
	ip netns exec v ping -c1 -W1 "$gw" >/dev/null 2>&1
	r=$?
	sleep 0.3
	p=$(prot "$gw")
	m=$(neighmac "$gw")
	say "T$n window: $fo; after the gateway's request protected '$p1'; ping rc=$r, protected '$p' table '$m'"
	ip -n v neigh show "$gw" dev eth0
	klog | grep arp_project | tail -4
	check "$n" "$d" \
		bash -c "[ $pre = 1 ] && [ '$fo' = 'route 0 table $A' ] && [ '$p1' != '$A' ] && [ $r = 0 ] && [ '$p' = '$G1' ] && [ '$m' = '$G1' ]"
	ip -n v route del "$net" via "$gw"
	ip -n v neigh del "$gw" dev eth0 2>/dev/null
}

# T49 (S1) the gateway has never been resolved; a forged request from its
# address lands right after its route is added, before the record exists.
clearlog
reset_state
ip -n g1 addr add 10.0.0.49/24 dev eth0
A=02:00:00:00:00:49; setmac $A
s_window 49 10.0.0.49 192.168.149.0/24 1 \
	"entry forged before the record is not protected, the gateway is learnt"
ip -n g1 addr del 10.0.0.49/24 dev eth0

# T50 (S1) the same when v already holds the real gateway as REACHABLE,
# resolved before any route went through it.
clearlog
reset_state
ip -n g1 addr add 10.0.0.50/24 dev eth0
resolve 10.0.0.50
B0=$(ip -n v neigh show 10.0.0.50 dev eth0)
PRE=0; echo "$B0" | grep -q "lladdr $G1 REACHABLE" && PRE=1
say "T50 before the route: $B0"
A=02:00:00:00:00:50; setmac $A
s_window 50 10.0.0.50 192.168.150.0/24 $PRE \
	"a REACHABLE gateway overwritten in the window is not protected, relearnt"
ip -n g1 addr del 10.0.0.50/24 dev eth0

# T51 (P1) answers to v's own broadcast for a new gateway that are refused
# for their framing alone: the link source differs from the sender, or
# the target hardware address is not v's. Still refused, but logged.
clearlog
reset_state
ip -n v route add 192.168.151.0/24 via 10.0.0.51
sleep 1.5
A=02:00:00:00:00:51; setmac $A
S=02:00:00:00:00:5f
s_answer_framed 10.0.0.51 "$A" "$S" "$VMAC" 3 >/tmp/s51.out
ip netns exec v ping -c1 -W1 10.0.0.51 >/dev/null 2>&1
wait
P=$(prot 10.0.0.51)
say "T51 $(cat /tmp/s51.out), protected '$P'"
klog | grep arp_project | tail -3
check 51 "answer whose link source is not its sender is refused and logged" \
	bash -c "[ -z '$P' ] && klog | grep -q '$S answered for the gateway but its link source is not its sender address, not learnt'"
ip -n v neigh del 10.0.0.51 dev eth0 2>/dev/null
clearlog
B=02:00:00:00:00:5b; setmac $B
s_answer_framed 10.0.0.51 "$B" "$B" 00:00:00:00:00:00 3 >/tmp/s51b.out
ip netns exec v ping -c1 -W1 10.0.0.51 >/dev/null 2>&1
wait
P=$(prot 10.0.0.51)
say "T51b $(cat /tmp/s51b.out), protected '$P'"
klog | grep arp_project | tail -3
check 51b "answer not addressed to this host's hardware address is refused and logged" \
	bash -c "[ -z '$P' ] && klog | grep -q '$B answered for the gateway but it is not addressed to this host.s hardware address, not learnt'"
ip -n v route del 192.168.151.0/24 via 10.0.0.51
ip -n v neigh del 10.0.0.51 dev eth0 2>/dev/null

# T52 what the clear_gw_hwaddr race leaves behind: the record emptied and
# a valid entry on an old address that landed after the entry was failed.
# The next packet from the gateway must not protect that address.
clearlog
reset_state
resolve 10.0.0.1
X=02:00:00:00:00:52
echo 1 > $AP/clear_gw_hwaddr
ip -n v neigh replace 10.0.0.1 lladdr $X dev eth0 nud stale
ip netns exec g1 $SEND send eth0 request "$G1" 10.0.0.1 00:00:00:00:00:00 10.0.0.2
sleep 0.3
P1=$(prot 10.0.0.1)
resolve 10.0.0.1
sleep 0.3
P=$(prot 10.0.0.1)
M=$(neighmac 10.0.0.1)
say "T52 after the gateway's request protected '$P1', after resolving protected '$P' table '$M'"
klog | grep arp_project | tail -4
check 52 "a valid entry left behind clear_gw_hwaddr is not protected" \
	bash -c "[ '$P1' != '$X' ] && [ '$P' = '$G1' ] && [ '$M' = '$G1' ]"
# T52a a record with nothing protected yet keeps an entry written while
# arp_project_enable was off. Refreshing it would only ask that address,
# so turning protection back on must fail the entry.
clearlog
reset_state
X=02:00:00:00:00:5a
echo 0 > $AP/arp_project_enable
ip -n v neigh replace 10.0.0.1 lladdr $X dev eth0 nud stale
echo 1 > $AP/arp_project_enable
sleep 1.5
E=$(ip -n v neigh show 10.0.0.1 dev eth0)
say "T52a entry after protection is back: '$E'"
klog | grep arp_project | tail -4
check 52a "an unguarded entry of a record with nothing protected is failed" \
	bash -c "! echo '$E' | grep -q 'lladdr $X .*STALE'"
reset_state
resolve 10.0.0.1
sleep 0.3
say "after task S protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
