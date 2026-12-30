# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task lb2 (2026-12-29): what a rejoin does to an address refused before
# it, and what a verdict does to an extern_valid entry holding the address
# it blocks. Each check but the ones named "control" FAILs on the kernel
# that has the defect. Sourced by arp_project_tests.sh with ARPT=M.

m_ip() { ip -n v -batch - || echo "m_ip rc=$?"; }

# m_answer GW SHA: at answers for GW as SHA while v asks the whole link.
# Returns once the verification, if one opened, is judged.
m_answer() {
	setmac "$2"
	ip netns exec at $SEND answer eth0 "$1" 8 >/tmp/m.out &
	answer_ready
	resolve "$1"
	wait
}

# m_refused GW SHA NET: v has GW protected with g1's address and a route
# to NET through it. The gateway goes silent, SHA answers instead and is
# refused for the hold-off. Sets PRE to 1 when all that held.
m_refused() {
	clearlog
	reset_state
	ip -n g1 addr add "$1/24" dev eth0
	ip -n v route add "$3" via "$1"
	sleep 1.5
	resolve "$1"
	sleep 0.3
	P0=$(prot "$1")
	ip -n g1 addr del "$1/24" dev eth0
	m_answer "$1" "$2"
	PRE=0
	[ "$P0" = "$G1" ] && [ "$(prot "$1")" = "$G1" ] &&
		klog | grep -q "gateway looks replaced by $2, refused" && PRE=1
	say "refused $2 for $1: $PRE"
	clearlog
}

# T97 the refused address answers again after the only route went and came
# back between two walks: it is judged, and taken.
A=02:00:00:00:00:97
m_refused 10.0.0.90 $A 192.168.190.0/24
m_ip <<'B'
route del 192.168.190.0/24
route add 192.168.190.0/24 via 10.0.0.90
B
m_answer 10.0.0.90 $A
P=$(prot 10.0.0.90)
say "T97 after the rejoin protected '$P'"
klog | grep arp_project | tail -3
check 97 "an address refused before a rejoin between two walks is judged after it" \
	bash -c "[ $PRE = 1 ] && [ '$P' = '$A' ] && klog | grep -q 'gateway changed while its route was away, now protecting $A'"
ip -n v route del 192.168.190.0/24

# T97a the same with the route away long enough for a walk to see it.
A=02:00:00:00:01:97
m_refused 10.0.0.91 $A 192.168.190.0/24
ip -n v route del 192.168.190.0/24
sleep 1.5
ip -n v route add 192.168.190.0/24 via 10.0.0.91
sleep 1.5
m_answer 10.0.0.91 $A
P=$(prot 10.0.0.91)
say "T97a after the rejoin protected '$P'"
klog | grep arp_project | tail -3
check 97a "an address refused before the route was away is judged when it is back" \
	bash -c "[ $PRE = 1 ] && [ '$P' = '$A' ] && klog | grep -q 'gateway changed while its route was away, now protecting $A'"
ip -n v route del 192.168.190.0/24

# T97b (control) routes change, but one through the gateway is always
# there: the refusal stands for its hold-off.
A=02:00:00:00:02:97
m_refused 10.0.0.92 $A 192.168.190.0/24
m_ip <<'B'
route add 192.168.191.0/24 via 10.0.0.92 mtu 1400
route del 192.168.191.0/24
route replace 192.168.190.0/24 via 10.0.0.92 mtu 1400
route add 192.168.192.0/24 via 10.0.0.99
route del 192.168.192.0/24
B
sleep 1.5
m_answer 10.0.0.92 $A
P=$(prot 10.0.0.92)
say "T97b protected '$P'"
klog | grep arp_project | tail -3
check 97b "control: a refusal stands while a route through the gateway stays" \
	bash -c "[ $PRE = 1 ] && [ '$P' = '$G1' ] && klog | grep -q '$A stays refused for the gateway' && ! klog | grep -q '$A is claiming the gateway'"
ip -n v route del 192.168.190.0/24

# What follows writes extern_valid entries.
if ! ip neigh help 2>&1 | grep -q extern_valid; then
	say "T98 to T101h skipped: ip does not know extern_valid"
	reset_state
	resolve 10.0.0.1
	return 0
fi

# m_blocked FLAGS...: a claimant is judged an attacker while the table
# holds it in an entry with FLAGS. The gateway answers the probes of the
# verification, and that may move the entry, so it is written again until
# the verdict is there. An answer can still be in the entry at the very
# moment of the verdict, which then says nothing about it, so that is
# tried again. Sets S, the entry a while after the verdict.
m_blocked() {
	local k
	for k in 1 2 3 4; do
		m_blocked_once "$@"
		klog | grep -q "holding $Z is\|Deleted gateway from ARP table" && break
	done
}
m_blocked_once() {
	clearlog
	reset_state
	resolve 10.0.0.1
	echo 0 > $AP/allow_multi_gw_hwaddr
	setmac $Z
	ip netns exec at $SEND answer eth0 10.0.0.1 8 10.0.0.2 >/dev/null &
	answer_ready
	ip -n v neigh del 10.0.0.1 dev eth0 2>/dev/null
	ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1 &
	for i in $(seq 400); do
		klog | grep -q "ARP spoofing attacker detected as $Z" && break
		ip -n v neigh replace 10.0.0.1 lladdr $Z dev eth0 "$@"
		sleep 0.01
	done
	sleep 1
	S=$(ip -n v neigh show 10.0.0.1 dev eth0)
	wait
	say "$*: after the verdict [$S]"
	klog | grep arp_project | tail -3
	ip -n v neigh del 10.0.0.1 dev eth0
}

# T98 the entry is extern_valid: it is not failed, and the log says so.
Z=02:00:00:00:00:98
m_blocked nud reachable extern_learn extern_valid
check 98 "attacker verdict leaves an extern_valid entry in place, and logs it" \
	bash -c "echo '$S' | grep -q 'lladdr .*extern_valid' && klog | grep -q 'gateway entry holding $Z is extern_valid, left in place' && ! klog | grep -q 'Deleted gateway from ARP table'"

# T98c the entry left in place does not stay on the blocked address: the
# gateway is asked and moves it. The loop in m_blocked can write the
# entry once more after that, so it gets a few tries.
R=0
for k in 1 2 3 4; do
	Z=02:00:00:00:1$k:98
	m_blocked nud reachable extern_learn extern_valid
	klog | grep -q "holding $Z is extern_valid, left in place" || continue
	case "$S" in *"$G1"*extern_valid*) R=1; break;; esac
done
check 98c "an extern_valid entry left in place goes back to the gateway" [ $R = 1 ]

# T98a, T98b (control) a permanent entry stays with its old line, and an
# entry only learnt by a control plane goes.
Z=02:00:00:00:01:98
m_blocked nud permanent
check 98a "control: a permanent entry stays, logged as static" \
	bash -c "echo '$S' | grep -q 'lladdr $Z PERMANENT' && klog | grep -q 'gateway entry holding $Z is static, left in place'"
Z=02:00:00:00:02:98
m_blocked nud reachable extern_learn
check 98b "control: an entry that is not extern_valid is dropped" \
	bash -c "klog | grep -q 'ARP spoofing attacker detected as $Z' && klog | grep -q 'Deleted gateway from ARP table' && ! klog | grep -q 'left in place'"

# T99 an extern_valid entry was moved by one forged request before its
# gateway had a record. It is not failed, but the link is asked, and the
# gateway's answer puts the right address there. The forger says no more.
clearlog
reset_state
F=02:00:00:00:00:99
ip -n g1 addr add 10.0.0.93/24 dev eth0
ip -n v neigh replace 10.0.0.93 lladdr "$G1" dev eth0 nud stale extern_learn extern_valid
sleep 1.2
ip netns exec at $SEND send eth0 request $F 10.0.0.93 00:00:00:00:00:00 10.0.0.2
sleep 0.2
S0=$(ip -n v neigh show 10.0.0.93 dev eth0)
ip -n v route add 192.168.193.0/24 via 10.0.0.93
sleep 3
S=$(ip -n v neigh show 10.0.0.93 dev eth0)
P=$(prot 10.0.0.93)
say "T99 before the record [$S0] after [$S] protected '$P'"
check 99 "a forged extern_valid entry is put right by asking the link" \
	bash -c "echo '$S0' | grep -q 'lladdr $F .*extern_valid' && echo '$S' | grep -q 'lladdr $G1 .*extern_valid' && [ '$P' = '$G1' ]"
ip -n v route del 192.168.193.0/24
ip -n v neigh del 10.0.0.93 dev eth0
ip -n g1 addr del 10.0.0.93/24 dev eth0

# T99a (control) nobody answers for the gateway: the entry stays as the
# control plane wrote it, and nothing is protected.
clearlog
reset_state
ip -n v neigh replace 10.0.0.94 lladdr $F dev eth0 nud stale extern_learn extern_valid
ip -n v route add 192.168.193.0/24 via 10.0.0.94
sleep 3
S=$(ip -n v neigh show 10.0.0.94 dev eth0)
P=$(prot 10.0.0.94)
say "T99a after [$S] protected '$P'"
check 99a "control: an extern_valid entry stays when nobody answers for it" \
	bash -c "echo '$S' | grep -q 'lladdr $F .*extern_valid' && ! echo '$S' | grep -q FAILED && [ -z '$P' ]"
ip -n v route del 192.168.193.0/24
ip -n v neigh del 10.0.0.94 dev eth0

# T99b, T99c ignore_gw_update_by_request goes back on after a forged
# request moved the extern_valid entry of a protected gateway while it was
# off: the entry is never failed, and the gateway's answer moves it back.
# With the gateway silent (T99c, control) it stays where it is.
for c in 99b 99c; do
	clearlog
	reset_state
	F=02:00:00:00:0$([ $c = 99b ] && echo 2 || echo 3):99
	ip -n g1 addr add 10.0.0.95/24 dev eth0
	ip -n v route add 192.168.193.0/24 via 10.0.0.95
	sleep 1.5
	resolve 10.0.0.95
	P=$(prot 10.0.0.95)
	[ $c = 99c ] && ip -n g1 link set eth0 arp off
	ip netns exec v sh -c 'echo 0 > /proc/sys/net/ipv4/arp_project/ignore_gw_update_by_request'
	ip -n v neigh replace 10.0.0.95 lladdr "$G1" dev eth0 nud stale extern_learn extern_valid
	sleep 1.2
	ip netns exec at $SEND send eth0 request $F 10.0.0.95 00:00:00:00:00:00 10.0.0.2
	sleep 0.3
	S0=$(ip -n v neigh show 10.0.0.95 dev eth0)
	ip -n v monitor neigh > /tmp/m.mon & MP=$!
	sleep 0.3
	ip netns exec v sh -c 'echo 1 > /proc/sys/net/ipv4/arp_project/ignore_gw_update_by_request'
	sleep 3
	kill $MP
	S=$(ip -n v neigh show 10.0.0.95 dev eth0)
	N=$(grep "^10.0.0.95 " /tmp/m.mon | grep -c "FAILED\|INCOMPLETE")
	say "T$c protected '$P', moved [$S0], back on [$S], seen failed $N"
	[ $c = 99b ] && W=$G1 || W=$F
	[ $c = 99b ] && D="ignore_gw_update_by_request back on: a moved extern_valid entry goes back without being failed" ||
		D="control: with the gateway silent the extern_valid entry stays"
	check $c "$D" bash -c "[ '$P' = '$G1' ] && echo '$S0' | grep -q 'lladdr $F .*extern_valid' && [ $N = 0 ] && echo '$S' | grep -q 'lladdr $W .*extern_valid'"
	ip -n g1 link set eth0 arp on
	ip -n v route del 192.168.193.0/24
	ip -n v neigh del 10.0.0.95 dev eth0
	ip -n g1 addr del 10.0.0.95/24 dev eth0
done

# m_count GW SECS FILE: g2 notes when v asks the whole link for GW, one
# line for each request, in seconds from the start. Runs for SECS. The time
# is the one the kernel puts on the packet, not when python got to run.
# m_asks FILE: how many, and the least time between two of them in ms.
m_count() {
	rm -f "$3" "$3.up"
	ip netns exec g2 python3 -I -c '
import socket, struct, sys, time
sys.path.insert(0, sys.argv[4]); import send
s = send.sock("eth0"); s.settimeout(0.05); s.setsockopt(socket.SOL_SOCKET, 35, 1)
gw = send.ip(sys.argv[1]); v = send.mac(sys.argv[3]); t0 = time.time(); open(sys.argv[5] + ".up", "w").close()
with open(sys.argv[5], "w") as f:
    while time.time() < t0 + float(sys.argv[2]):
        try: b, c, _, _ = s.recvmsg(2048, 64)
        except OSError: continue
        p = send.parse(b); sec, ns = struct.unpack("qq", c[0][2])
        if p and p["op"] == 1 and p["tpa"] == gw and p["dst"] == send.BCAST and p["sha"] == v:
            f.write("%.3f\n" % (sec + ns / 1e9 - t0)); f.flush()' "$1" "$2" "$VMAC" "$HERE" "$3" &
	CP=$!
	local i
	for i in $(seq 100); do [ -e "$3.up" ] && break; sleep 0.05; done
}
m_asks() { awk '{ if (NR > 1 && ($1 - l < m || m == "")) m = $1 - l; l = $1 } END { printf "%d %d\n", NR, m == "" ? 99999 : m * 1000 }' "$1"; }

# m_unicast: g1 answers for 10.0.0.1 what is asked of it alone, and never
# what the whole link is asked, until it is killed (UP).
m_unicast() {
	rm -f /tmp/m.uni
	ip -n g1 link set eth0 arp off
	ip netns exec g1 python3 -I -c '
import sys, time
sys.path.insert(0, sys.argv[1]); import send
s = send.sock("eth0"); me = send.own_mac("eth0"); s.settimeout(0.05)
gw = send.ip("10.0.0.1"); end = time.time() + 300; open("/tmp/m.uni", "w").close()
while time.time() < end:
    try: p = send.parse(s.recv(2048))
    except OSError: continue
    if p and p["op"] == 1 and p["tpa"] == gw and p["dst"] == me: s.send(send.frame(p["sha"], me, 2, me, gw, p["sha"], p["spa"]))' "$HERE" &
	UP=$!
	local i
	for i in $(seq 100); do [ -e /tmp/m.uni ] && break; sleep 0.05; done
}

# m_stuck MAC FLAGS...: MAC is blocked while the table holds it in an entry
# with FLAGS, and the gateway misses every request to the whole link.
# Sets PRE to 1 when that held.
m_stuck() {
	local i k z=$1
	shift
	for k in 1 2 3 4; do
		clearlog
		reset_state
		ip -n g1 link set eth0 arp on
		resolve 10.0.0.1
		echo 0 > $AP/allow_multi_gw_hwaddr
		setmac $z
		m_unicast
		ip netns exec at $SEND answer eth0 10.0.0.1 6 10.0.0.2 >/dev/null &
		AT=$!
		answer_ready
		ip -n v neigh del 10.0.0.1 dev eth0 2>/dev/null
		ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1 &
		for i in $(seq 400); do
			klog | grep -q "ARP spoofing attacker detected as $z" && break
			ip -n v neigh replace 10.0.0.1 lladdr $z dev eth0 "$@"
			sleep 0.01
		done
		kill $UP
		wait $UP 2>/dev/null
		PRE=0
		klog | grep -q "holding $z is .*, left in place" && PRE=1 && break
	done
}

# T100 the gateway misses the request sent after the verdict: the link is
# asked again, never twice in a second, while the attacker floods, and the
# entry goes back once the gateway hears. One line says it takes long.
Z=02:00:00:00:01:00
m_stuck $Z nud reachable extern_learn extern_valid
m_count 10.0.0.1 22 /tmp/m.t100
wait $AT
for i in $(seq 40); do ip netns exec at $SEND send eth0 reply $Z 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"; done >/dev/null 2>&1
wait $CP
S0=$(ip -n v neigh show 10.0.0.1 dev eth0)
set -- $(m_asks /tmp/m.t100)
N=$1; G=$2
L=$(klog | grep -c "still holds $Z, the gateway does not answer")
ip -n g1 link set eth0 arp on
sleep 9.5
S=$(ip -n v neigh show 10.0.0.1 dev eth0)
say "T100 pre $PRE, asked $N times in 22 s ($(tr '\n' ' ' < /tmp/m.t100)), least $G ms apart, lines $L, entry [$S0], gateway hears again [$S]"
check 100 "the link is asked again for an entry left on a blocked address, until the gateway hears" \
	bash -c "[ $PRE = 1 ] && [ $N -ge 3 ] && [ $N -le 6 ] && [ $G -ge 990 ] && [ $L = 1 ] && echo '$S0' | grep -q 'lladdr $Z .*extern_valid' && echo '$S' | grep -q 'lladdr $G1 .*extern_valid'"
m_count 10.0.0.1 10 /tmp/m.t100
wait $CP
set -- $(m_asks /tmp/m.t100)
say "T100a after the entry went back: $1"
check 100a "no more asking once the entry holds the gateway's address" \
	bash -c "[ $1 = 0 ] && echo '$S' | grep -q 'lladdr $G1 .*extern_valid'"
ip -n v neigh del 10.0.0.1 dev eth0

# T100b the block is lifted while the entry still holds the address and
# another one is protected: the asking goes on until the gateway hears.
Z=02:00:00:00:02:00
m_stuck $Z nud reachable extern_learn extern_valid
wait $AT
echo 1 > $AP/clear_attacker_hwaddr
sleep 0.2
m_count 10.0.0.1 12 /tmp/m.t100
wait $CP
set -- $(m_asks /tmp/m.t100)
S0=$(ip -n v neigh show 10.0.0.1 dev eth0)
ip -n g1 link set eth0 arp on
sleep 9.5
S=$(ip -n v neigh show 10.0.0.1 dev eth0)
say "T100b pre $PRE, asked $1 times after the block was lifted, entry [$S0], gateway hears again [$S]"
check 100b "the asking goes on when the block is lifted and another address is protected" \
	bash -c "[ $PRE = 1 ] && [ $1 -ge 1 ] && echo '$S0' | grep -q 'lladdr $Z .*extern_valid' && echo '$S' | grep -q 'lladdr $G1 .*extern_valid'"
ip -n v neigh del 10.0.0.1 dev eth0

# T100c (control) a permanent entry is not asked for.
Z=02:00:00:00:03:00
m_stuck $Z nud permanent
m_count 10.0.0.1 5 /tmp/m.t100
wait $CP
set -- $(m_asks /tmp/m.t100)
S=$(ip -n v neigh show 10.0.0.1 dev eth0)
say "T100c pre $PRE, asked $1 times, entry [$S]"
check 100c "control: the link is not asked for a permanent entry" \
	bash -c "[ $PRE = 1 ] && [ $1 = 0 ] && echo '$S' | grep -q 'lladdr $Z PERMANENT'"
ip -n g1 link set eth0 arp on
ip -n v neigh del 10.0.0.1 dev eth0

# T101 the gateway misses the request sent when its record is made, and
# the entry holds what one forged request put there: asked again, it
# answers and is protected.
clearlog
reset_state
F=02:00:00:00:01:01
ip -n v neigh replace 10.0.0.96 lladdr $F dev eth0 nud stale extern_learn extern_valid
ip -n v route add 192.168.193.0/24 via 10.0.0.96
sleep 2.2
S0=$(ip -n v neigh show 10.0.0.96 dev eth0)
ip -n g1 addr add 10.0.0.96/24 dev eth0
sleep 6
S=$(ip -n v neigh show 10.0.0.96 dev eth0)
P=$(prot 10.0.0.96)
say "T101 gateway away [$S0], there [$S], protected '$P'"
check 101 "a gateway that missed the first request is asked again and learnt" \
	bash -c "echo '$S0' | grep -q 'lladdr $F .*extern_valid' && echo '$S' | grep -q 'lladdr $G1 .*extern_valid' && [ '$P' = '$G1' ]"

# T101a the same for a protected gateway whose route was away: the address
# in the entry is not blocked, only not the protected one.
F=02:00:00:00:02:01
resolve 10.0.0.96
P=$(prot 10.0.0.96)
ip -n v route del 192.168.193.0/24
sleep 1.5
ip -n g1 addr del 10.0.0.96/24 dev eth0
ip -n v neigh replace 10.0.0.96 lladdr $F dev eth0 nud stale extern_learn extern_valid
ip -n v route add 192.168.193.0/24 via 10.0.0.96
sleep 3
S0=$(ip -n v neigh show 10.0.0.96 dev eth0)
ip -n g1 addr add 10.0.0.96/24 dev eth0
sleep 9
S=$(ip -n v neigh show 10.0.0.96 dev eth0)
say "T101a protected '$P', silent [$S0], back [$S]"
check 101a "a protected gateway that was silent when its route came back is asked again" \
	bash -c "[ '$P' = '$G1' ] && echo '$S0' | grep -q 'lladdr $F .*extern_valid' && echo '$S' | grep -q 'lladdr $G1 .*extern_valid'"
ip -n v route del 192.168.193.0/24
ip -n v neigh del 10.0.0.96 dev eth0
ip -n g1 addr del 10.0.0.96/24 dev eth0

# T101b nothing is protected and nobody answers: four requests, then the
# entry is left to the control plane without a word.
clearlog
reset_state
F=02:00:00:00:03:01
ip -n v neigh replace 10.0.0.97 lladdr $F dev eth0 nud stale extern_learn extern_valid
m_count 10.0.0.97 32 /tmp/m.t101
ip -n v route add 192.168.193.0/24 via 10.0.0.97
wait $CP
set -- $(m_asks /tmp/m.t101)
S=$(ip -n v neigh show 10.0.0.97 dev eth0)
L=$(klog | grep -c "still holds")
say "T101b asked $1 times ($(tr '\n' ' ' < /tmp/m.t101)), least $2 ms apart, lines $L, entry [$S]"
check 101b "with nothing protected the asking ends after four requests" \
	bash -c "[ $1 = 4 ] && [ $2 -ge 990 ] && [ $L = 0 ] && echo '$S' | grep -q 'lladdr $F .*extern_valid'"

# T101c settings written over and over do not add requests: never two in a
# second.
m_count 10.0.0.97 10 /tmp/m.t101
for i in $(seq 40); do
	echo 1 > $AP/clear_gw_hwaddr
	echo 0 > $AP/arp_project_enable
	echo 1 > $AP/arp_project_enable
	sleep 0.1
done
wait $CP
set -- $(m_asks /tmp/m.t101)
say "T101c asked $1 times in 10 s, least $2 ms apart"
check 101c "writing clear_gw_hwaddr and arp_project_enable over and over asks once a second at most" \
	bash -c "[ $1 -ge 2 ] && [ $1 -le 11 ] && [ $2 -ge 990 ]"
ip -n v route del 192.168.193.0/24
ip -n v neigh del 10.0.0.97 dev eth0

# T101d the block times out while the gateway is silent. That does not
# move the entry, so the asking goes on and the gateway gets it back.
TO=$(cat $AP/attacker_timeout)
Z=02:00:00:00:04:01
m_stuck $Z nud reachable extern_learn extern_valid
wait $AT
echo 5 > $AP/attacker_timeout
B0=$(grep -c $Z $AP/detected_attacker_hwaddr)
sleep 20
B1=$(grep -c $Z $AP/detected_attacker_hwaddr)
S0=$(ip -n v neigh show 10.0.0.1 dev eth0)
ip -n g1 link set eth0 arp on
sleep 9.5
S=$(ip -n v neigh show 10.0.0.1 dev eth0)
say "T101d pre $PRE, blocked $B0 then $B1, entry [$S0], gateway hears again [$S]"
check 101d "an entry left on an address whose block timed out goes back to the gateway" \
	bash -c "[ $PRE = 1 ] && [ $B0 = 1 ] && [ $B1 = 0 ] && echo '$S0' | grep -q 'lladdr $Z .*extern_valid' && echo '$S' | grep -q 'lladdr $G1 .*extern_valid'"
echo $TO > $AP/attacker_timeout
ip -n v neigh del 10.0.0.1 dev eth0

# T101e, T101f no longer blocked, the address is judged again and taken: as
# a further port of the gateway (T101e), or as its new address, the old
# one being silent (T101f). The entry is right then and the asking ends.
for c in 101e 101f; do
	[ $c = 101e ] && Z=02:00:00:00:05:01 || Z=02:00:00:00:06:01
	m_stuck $Z nud reachable extern_learn extern_valid
	wait $AT
	CH=$(cat $AP/allow_gw_hwaddr_change)
	if [ $c = 101e ]; then
		echo 1 > $AP/allow_multi_gw_hwaddr
		m_unicast
	else
		echo 1 > $AP/allow_gw_hwaddr_change
	fi
	echo 1 > $AP/clear_attacker_hwaddr
	ip netns exec at $SEND answer eth0 10.0.0.1 35 10.0.0.2 >/dev/null &
	AT=$!
	answer_ready
	# the claim is judged after the next request, up to eight seconds away
	for i in $(seq 160); do
		grep -q "$Z" $AP/alt_gw_hwaddr && break
		[ "$(prot 10.0.0.1)" = $Z ] && break
		sleep 0.1
	done
	# the gateway answering its probe moves the entry (T101e), so it is
	# written again, before the next request is due
	ip -n v neigh replace 10.0.0.1 lladdr $Z dev eth0 nud reachable extern_learn extern_valid
	A=$(grep -c "$Z" $AP/alt_gw_hwaddr)
	P=$(prot 10.0.0.1)
	sleep 0.5
	m_count 10.0.0.1 11 /tmp/m.t101
	wait $CP
	set -- $(m_asks /tmp/m.t101)
	S=$(ip -n v neigh show 10.0.0.1 dev eth0)
	[ $c = 101e ] && { kill $UP; wait $UP 2>/dev/null; W="$A$P"; X="1$G1"; D="a further port"; } || { W=$P; X=$Z; D="the new address"; }
	say "T$c pre $PRE, further port $A, protected $P, asked $1 times after that, entry [$S]"
	check $c "the asking ends when the address is taken as $D of the gateway" \
		bash -c "[ $PRE = 1 ] && [ '$W' = '$X' ] && [ $1 = 0 ] && echo '$S' | grep -q 'lladdr $Z .*extern_valid'"
	wait $AT
	echo $CH > $AP/allow_gw_hwaddr_change
	ip -n g1 link set eth0 arp on
	ip -n v neigh del 10.0.0.1 dev eth0
done

# T101g nothing is protected any more and the block times out: the asking
# goes on while the address is blocked and ends after that. Four requests
# are over seven seconds after the first; the next is due at fifteen, and
# the one after that, at 23, finds the address no longer blocked. One that
# went out just before the count started stands for the first.
Z=02:00:00:00:07:01
m_stuck $Z nud reachable extern_learn extern_valid
wait $AT
echo 20 > $AP/attacker_timeout
m_count 10.0.0.1 40 /tmp/m.t101
echo 1 > $AP/clear_gw_hwaddr
wait $CP
set -- $(m_asks /tmp/m.t101)
LAST=$(tail -1 /tmp/m.t101)
S=$(ip -n v neigh show 10.0.0.1 dev eth0)
say "T101g pre $PRE, asked $1 times ($(tr '\n' ' ' < /tmp/m.t101)), protected '$(prot 10.0.0.1)', entry [$S]"
check 101g "with nothing protected the asking ends once the block timed out" \
	bash -c "[ $PRE = 1 ] && [ ${LAST%.*} -ge 12 ] && [ ${LAST%.*} -lt 24 ] && echo '$S' | grep -q 'lladdr $Z .*extern_valid'"
echo $TO > $AP/attacker_timeout
ip -n g1 link set eth0 arp on
ip -n v neigh del 10.0.0.1 dev eth0

# T101h (control) the route of a protected gateway comes back while the
# gateway is silent, and one address answers what the link is asked for the
# entry: it becomes the protected address, as after any rejoin. v sends
# nothing to the gateway itself.
clearlog
reset_state
ip -n g1 addr add 10.0.0.98/24 dev eth0
ip -n v route add 192.168.193.0/24 via 10.0.0.98
sleep 1.5
resolve 10.0.0.98
P0=$(prot 10.0.0.98)
ip -n v route del 192.168.193.0/24
sleep 1.5
ip -n g1 addr del 10.0.0.98/24 dev eth0
F=02:00:00:00:08:01
ip -n v neigh replace 10.0.0.98 lladdr $F dev eth0 nud stale extern_learn extern_valid
A=02:00:00:00:09:01
setmac $A
ip netns exec at $SEND answer eth0 10.0.0.98 16 >/dev/null &
AT=$!
answer_ready
ip -n v route add 192.168.193.0/24 via 10.0.0.98
wait $AT
S=$(ip -n v neigh show 10.0.0.98 dev eth0)
P=$(prot 10.0.0.98)
say "T101h protected '$P0' then '$P', entry [$S]"
klog | grep arp_project | tail -3
check 101h "control: after a rejoin with the gateway silent, the one that answers is taken" \
	bash -c "[ '$P0' = '$G1' ] && [ '$P' = '$A' ] && klog | grep -q 'gateway changed while its route was away, now protecting $A'"
ip -n v route del 192.168.193.0/24
ip -n v neigh del 10.0.0.98 dev eth0

reset_state
resolve 10.0.0.1
sleep 0.3
say "after task M protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
