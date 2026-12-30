# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task lb (2026-12-29): where the gateway records meet the routes. A
# gateway whose last nexthop left and came back between two walks of the
# routes is rejoined all the same, an entry the control plane validated
# is left alone, and a request that went out before the record was there
# still counts as asked. Each check but the ones named "control" FAILs on
# the kernel that has the defect. Sourced by arp_project_tests.sh with ARPT=W.

# w_ip: run the ip commands on stdin in v from one process, so that they
# all land between two walks of the routes (ARP_GW_SYNC_DELAY apart at
# the least).
w_ip() { ip -n v -batch - || echo "w_ip rc=$?"; }

# w_gw_up GW: g1 holds GW and v has it protected with g1's address. A
# route through GW is there already.
w_gw_up() {
	sleep 1.5
	resolve "$1"
	sleep 0.3
}

# w_other N GW SHA: at answers for GW as SHA in place of g1, and v asks
# the whole link. Returns once the verification is judged. Sets P, M.
w_other() {
	ip -n g1 addr del "$2/24" dev eth0
	setmac "$3"
	ip netns exec at $SEND answer eth0 "$2" 8 >/tmp/w.out &
	answer_ready
	resolve "$2"
	wait
	P=$(prot "$2")
	M=$(neighmac "$2")
	say "T$1 before '$P0', after protected '$P' table '$M', at $(cat /tmp/w.out)"
	klog | grep arp_project | tail -4
}

# w_moved N GW SHA DESC: the last nexthop through GW has just left and
# come back, and another gateway answers at GW now: it is taken.
w_moved() {
	w_other "$1" "$2" "$3"
	check "$1" "$4" \
		bash -c "[ '$P0' = '$G1' ] && [ '$P' = '$3' ] && [ '$M' = '$3' ] && klog | grep -q 'gateway changed while its route was away, now protecting $3'"
}

# w_kept N GW SHA DESC: a nexthop through GW was there all along, so what
# answers at GW now is a replacement and is refused.
w_kept() {
	w_other "$1" "$2" "$3"
	check "$1" "$4" \
		bash -c "[ '$P0' = '$G1' ] && [ '$P' = '$G1' ] && [ '$M' != '$3' ] && klog | grep -q 'gateway looks replaced by $3, refused because allow_gw_hwaddr_change is off' && ! klog | grep -q 'now protecting $3'"
}

# T70 the only route goes and comes back before the walk sees it gone.
clearlog
reset_state
ip -n g1 addr add 10.0.0.70/24 dev eth0
ip -n v route add 192.168.170.0/24 via 10.0.0.70
w_gw_up 10.0.0.70
P0=$(prot 10.0.0.70)
w_ip <<'B'
route del 192.168.170.0/24 via 10.0.0.70
route add 192.168.170.0/24 via 10.0.0.70
B
w_moved 70 10.0.0.70 02:00:00:00:00:70 \
	"route away for less than a walk still counts as a rejoin"
ip -n v route del 192.168.170.0/24

# T70a the route is moved to another gateway and back.
clearlog
reset_state
ip -n g1 addr add 10.0.0.71/24 dev eth0
ip -n v route add 192.168.170.0/24 via 10.0.0.71
w_gw_up 10.0.0.71
P0=$(prot 10.0.0.71)
w_ip <<'B'
route replace 192.168.170.0/24 via 10.0.0.99
route replace 192.168.170.0/24 via 10.0.0.71
B
w_moved 70a 10.0.0.71 02:00:00:00:00:71 \
	"route moved to another gateway and back counts as a rejoin"
ip -n v route del 192.168.170.0/24

# T70b the same with an "ip nexthop" object, deleted and made again.
clearlog
reset_state
ip -n g1 addr add 10.0.0.72/24 dev eth0
w_ip <<'B'
nexthop add id 70 via 10.0.0.72 dev eth0
route add 192.168.170.0/24 nhid 70
B
w_gw_up 10.0.0.72
P0=$(prot 10.0.0.72)
w_ip <<'B'
nexthop del id 70
nexthop add id 70 via 10.0.0.72 dev eth0
route add 192.168.170.0/24 nhid 70
B
w_moved 70b 10.0.0.72 02:00:00:00:00:72 \
	"nexthop object deleted and made again counts as a rejoin"

# T70c the object is replaced with another gateway and back.
clearlog
reset_state
ip -n g1 addr add 10.0.0.73/24 dev eth0
ip -n v nexthop replace id 70 via 10.0.0.73 dev eth0
w_gw_up 10.0.0.73
P0=$(prot 10.0.0.73)
w_ip <<'B'
nexthop replace id 70 via 10.0.0.99 dev eth0
nexthop replace id 70 via 10.0.0.73 dev eth0
B
w_moved 70c 10.0.0.73 02:00:00:00:00:73 \
	"nexthop object replaced and put back counts as a rejoin"
ip -n v nexthop del id 70

# T71 (control) other nexthops through the gateway stay while a route or
# an object goes and comes back, each in its own way.
clearlog
reset_state
ip -n g1 addr add 10.0.0.74/24 dev eth0
w_ip <<'B'
route add 192.168.170.0/24 via 10.0.0.74
route add 192.168.171.0/24 via 10.0.0.74
route add 192.168.172.0/24 via 10.0.0.74 mtu 1400
nexthop add id 70 via 10.0.0.74 dev eth0
B
w_gw_up 10.0.0.74
P0=$(prot 10.0.0.74)
w_ip <<'B'
route del 192.168.170.0/24
route add 192.168.170.0/24 via 10.0.0.74
route del 192.168.172.0/24
route add 192.168.172.0/24 via 10.0.0.74 mtu 1400
nexthop del id 70
nexthop add id 70 via 10.0.0.74 dev eth0
nexthop replace id 70 via 10.0.0.74 dev eth0
route del 192.168.170.0/24
route del 192.168.171.0/24
route del 192.168.172.0/24
route add 192.168.172.0/24 via 10.0.0.74 mtu 1400
nexthop del id 70
B
w_kept 71 10.0.0.74 02:00:00:00:00:74 \
	"control: one of several nexthops away and back is no rejoin"
ip -n v route del 192.168.172.0/24

# T71a (control) the only route replaced in place: the new nexthop is
# there before the old one goes.
clearlog
reset_state
ip -n g1 addr add 10.0.0.75/24 dev eth0
ip -n v route add 192.168.170.0/24 via 10.0.0.75
w_gw_up 10.0.0.75
P0=$(prot 10.0.0.75)
w_ip <<'B'
route replace 192.168.170.0/24 via 10.0.0.75 mtu 1400
route replace 192.168.170.0/24 via 10.0.0.75
B
w_kept 71a 10.0.0.75 02:00:00:00:00:75 \
	"control: a route replaced in place is no rejoin"
ip -n v route del 192.168.170.0/24

# w_fail CMD...: an "ip nexthop" command that has to fail in v.
w_fail() {
	ip -n v nexthop "$@" 2>/tmp/w.err && PRE=0
	say "nexthop $*: $(tr '\n' ' ' </tmp/w.err)"
}

# T71b (control) commands that fail while the only route stays, each
# naming its gateway: an id that is there already, a group replaced with
# a nexthop, a group of two given a blackhole. None of them added a
# nexthop, so none may be counted as one going, or the next route through
# the gateway would look like the first one to come back.
clearlog
reset_state
ip -n g1 addr add 10.0.0.83/24 dev eth0
w_ip <<'B'
nexthop add id 70 via 10.0.0.99 dev eth0
nexthop add id 71 via 10.0.0.98 dev eth0
nexthop add id 72 group 70/71
route add 192.168.170.0/24 via 10.0.0.83
B
w_gw_up 10.0.0.83
P0=$(prot 10.0.0.83)
PRE=1
w_fail add id 70 via 10.0.0.83 dev eth0
w_fail replace id 72 via 10.0.0.83 dev eth0
w_fail replace id 70 blackhole
w_fail add id 72 group 70
[ $PRE = 1 ] || P0="a command did not fail"
ip -n v route add 192.168.171.0/24 via 10.0.0.83 mtu 1400
w_kept 71b 10.0.0.83 02:00:00:00:00:83 \
	"control: failed nexthop commands beside a route are no rejoin"
w_ip <<'B'
route del 192.168.170.0/24
route del 192.168.171.0/24
nexthop del id 72
nexthop del id 70
nexthop del id 71
B

# T71c a failed command does not hide a rejoin either: it is not counted
# as a nexthop that is still there.
clearlog
reset_state
ip -n g1 addr add 10.0.0.84/24 dev eth0
w_ip <<'B'
nexthop add id 70 via 10.0.0.99 dev eth0
route add 192.168.170.0/24 via 10.0.0.84
B
w_gw_up 10.0.0.84
P0=$(prot 10.0.0.84)
PRE=1
w_fail add id 70 via 10.0.0.84 dev eth0
[ $PRE = 1 ] || P0="a command did not fail"
w_ip <<'B'
route del 192.168.170.0/24
route add 192.168.170.0/24 via 10.0.0.84
B
w_moved 71c 10.0.0.84 02:00:00:00:00:84 \
	"a rejoin is seen after a failed nexthop command"
w_ip <<'B'
route del 192.168.170.0/24
nexthop del id 70
B

# T72 entries marked extern_valid when the record of their gateway is made.
if ip neigh help 2>&1 | grep -q extern_valid; then
clearlog
reset_state
X=02:00:00:00:01:72
w_ip <<B
neigh replace 10.0.0.76 lladdr $X nud reachable extern_learn extern_valid dev eth0
neigh replace 10.0.0.77 lladdr $X nud stale extern_learn extern_valid dev eth0
neigh replace 10.0.0.78 lladdr $X nud stale dev eth0
route add 192.168.176.0/24 via 10.0.0.76
route add 192.168.177.0/24 via 10.0.0.77
route add 192.168.178.0/24 via 10.0.0.78
B
sleep 1.5
M1=$(neighmac 10.0.0.76); M2=$(neighmac 10.0.0.77); M3=$(neighmac 10.0.0.78)
say "T72 extern_valid reachable '$M1' stale '$M2', plain stale '$M3'"
check 72 "extern_valid entries survive their gateway's record being made" \
	bash -c "[ '$M1' = '$X' ] && [ '$M2' = '$X' ] && [ -z '$M3' ]"

# T72a the same entries when protection is turned back on, and when what
# is protected is forgotten.
echo 0 > $AP/arp_project_enable
w_ip <<B
neigh replace 10.0.0.76 lladdr $X nud reachable extern_learn extern_valid dev eth0
neigh replace 10.0.0.77 lladdr $X nud stale extern_learn extern_valid dev eth0
neigh replace 10.0.0.78 lladdr $X nud stale dev eth0
B
echo 1 > $AP/arp_project_enable
sleep 1.5
M1=$(neighmac 10.0.0.76); M2=$(neighmac 10.0.0.77); M3=$(neighmac 10.0.0.78)
echo 1 > $AP/clear_gw_hwaddr
C1=$(neighmac 10.0.0.76); C2=$(neighmac 10.0.0.77)
say "T72a after enable '$M1' '$M2', plain '$M3'; after clear_gw_hwaddr '$C1' '$C2'"
check 72a "extern_valid entries survive arp_project_enable and clear_gw_hwaddr" \
	bash -c "[ '$M1' = '$X' ] && [ '$M2' = '$X' ] && [ -z '$M3' ] && [ '$C1' = '$X' ] && [ '$C2' = '$X' ]"
for i in 6 7 8; do
	ip -n v route del 192.168.17$i.0/24
	ip -n v neigh del 10.0.0.7$i dev eth0 2>/dev/null
done
else
	say "T72 T72a skipped: ip does not know extern_valid"
fi

# w_late GW NET SHA MODE [SECS]: one process adds the route to NET through GW in
# v, which gets GW's record made ARP_GW_SYNC_DELAY later, and has at send
# one reply for GW as SHA SECS (0.3) after the route. MODE is
#   ask    v asks for GW right before the route is added
#   none   v never asks
#   gaveup v asked, and had given up by the time the route is added
# Prints when each step came and what v's table holds 600 ms after the
# route, ahead of v asking again a second after the first request.
w_late() {
	ip netns exec at python3 -I -c '
import os, socket, struct, sys, time
sys.path.insert(0, sys.argv[1])
import send
gw, net, sha, mode, wait, vmac = sys.argv[2:8]
addr, plen = net.split("/")
s = send.sock("eth0")
f = send.frame(send.mac(vmac), send.mac(sha), 2, send.mac(sha), send.ip(gw),
               send.mac(vmac), send.ip("10.0.0.2"))
with open("/run/netns/v") as ns:
    os.setns(ns.fileno(), os.CLONE_NEWNET)


def rta(t, d):
    return struct.pack("HH", 4 + len(d), t) + d + bytes(-len(d) % 4)


def state():
    return [x.split()[2:4] for x in open("/proc/self/net/arp")
            if x.split()[0] == gw]


# As in S.sh: RTM_NEWROUTE, unicast, through gw on eth0.
body = struct.pack("BBBBBBBBI", socket.AF_INET, int(plen), 0, 0, 254, 3, 0, 1, 0)
body += rta(1, socket.inet_aton(addr)) + rta(5, socket.inet_aton(gw))
body += rta(4, struct.pack("i", socket.if_nametoindex("eth0")))
nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
if mode != "none":
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(b"x", (gw, 9))
if mode == "gaveup":
    time.sleep(4.5)
t0 = time.monotonic()
nl.send(struct.pack("IHHII", 16 + len(body), 24, 0x605, 1, 0) + body)
err = struct.unpack("i", nl.recv(4096)[16:20])[0]
time.sleep(max(0, t0 + float(wait) - time.monotonic()))
before = state()
s.send(f)
t1 = time.monotonic()
time.sleep(max(0, t0 + 0.6 - time.monotonic()))
print("route", err, "reply at %d ms" % ((t1 - t0) * 1000), "table before", before,
      "read at %d ms" % ((time.monotonic() - t0) * 1000), "table", state())
' "$HERE" "$1" "$2" "$3" "$4" "${5:-0.3}" "$VMAC"
}

# T73 the answer to a request that went out before the record was made.
clearlog
reset_state
sleep 1.5
A=02:00:00:00:00:7a
R=$(w_late 10.0.0.79 192.168.179.0/24 $A ask)
P=$(prot 10.0.0.79)
say "T73 $R, protected '$P'"
check 73 "answer to a request sent before the record was made is learnt" \
	bash -c "echo \"$R\" | grep -q \"table .*0x0.*table .*0x2.*$A\" && [ '$P' = '$A' ]"
ip -n v route del 192.168.179.0/24
ip -n v neigh del 10.0.0.79 dev eth0 2>/dev/null

# T73a, T73b (control) the same reply when v never asked, and when it had
# given up asking: nothing is learnt.
for m in none gaveup; do
	[ $m = none ] && n=73a || n=73b
	[ $m = none ] && gw=10.0.0.80 || gw=10.0.0.81
	clearlog
	reset_state
	sleep 1.5
	R=$(w_late $gw 192.168.179.0/24 $A $m)
	P=$(prot $gw)
	say "T$n $R, protected '$P'"
	check $n "control: first answer with no request open ($m) is not learnt" \
		bash -c "echo \"$R\" | grep -q '^route 0 ' && ! echo \"$R\" | grep -q '$A' && [ -z '$P' ]"
	ip -n v route del 192.168.179.0/24
	ip -n v neigh del $gw dev eth0 2>/dev/null
done

# T74 the same for a record that is there but not routed: v asks as the
# route comes back, and what the new gateway answers opens a verification
# rather than being refused as unasked. That takes an answer within
# ARP_PROBE_WINDOW (300 ms) of the request, so it comes sooner here.
clearlog
reset_state
ip -n g1 addr add 10.0.0.82/24 dev eth0
ip -n v route add 192.168.182.0/24 via 10.0.0.82
w_gw_up 10.0.0.82
P0=$(prot 10.0.0.82)
ip -n v route del 192.168.182.0/24
sleep 1.5
PU=$(prot 10.0.0.82)
ip -n g1 addr del 10.0.0.82/24 dev eth0
ip -n v neigh del 10.0.0.82 dev eth0 2>/dev/null
clearlog
A=02:00:00:00:00:7b
R=$(w_late 10.0.0.82 192.168.182.0/24 $A ask 0.2)
say "T74 before '$P0' unrouted '$PU'; $R"
klog | grep arp_project | tail -3
check 74 "answer to a request sent before the record was routed again is judged" \
	bash -c "[ '$P0' = '$G1' ] && [ -z '$PU' ] && klog | grep -q '$A is claiming the gateway, probing both' && ! klog | grep -q '$A claims the gateway without being asked'"
sleep 4
ip -n v route del 192.168.182.0/24
ip -n v neigh del 10.0.0.82 dev eth0 2>/dev/null
reset_state
resolve 10.0.0.1
sleep 0.3
say "after task W protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
