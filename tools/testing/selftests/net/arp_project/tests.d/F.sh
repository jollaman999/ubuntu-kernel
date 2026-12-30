# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task F: the block list is per namespace. A namespace that blocks more
# than ARP_ATTACKER_SLOTS addresses must not push out what another
# namespace has blocked. Sourced by arp_project_tests.sh with ARPT=F.
#
#   fx  a second host under test   eth0 10.0.5.100/24, routes via fg
#   fg  its gateways               eth0 10.0.5.1 .. 10.0.5.$FN
#   fa  claimant for all of them   answers 10.0.5.i as 02:00:00:00:f1:i
FN=17
VA=02:00:00:00:00:f0

# Answer every request for 10.0.5.1..N, each address with its own MAC,
# for SECS seconds or until SIGTERM. Like send.py answer, but N claimants at
# once. BYTE is the last but one of their MACs.
fclaim() { # fclaim N SECS BYTE; exec, so that $! is the python's pid for answer_ready
	exec ip netns exec fa python3 -I -c '
import os, signal, socket, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
n, secs = int(sys.argv[1]), float(sys.argv[2])
gws = {send.ip("10.0.5.%d" % i): send.mac("02:00:00:00:%s:%02x" % (sys.argv[3], i))
       for i in range(1, n + 1)}
s = send.sock("eth0")
s.settimeout(0.05)
end = time.time() + secs
def stop(*_):
    global end
    end = 0
signal.signal(signal.SIGTERM, stop)
send.ready()
answered = 0
while time.time() < end:
    try:
        p = send.parse(s.recv(2048))
    except socket.timeout:
        continue
    if not p or p["op"] != 1 or p["tpa"] not in gws:
        continue
    me = gws[p["tpa"]]
    if p["sha"] == me or p["dst"] not in (send.BCAST, me):
        continue
    s.send(send.frame(p["sha"], me, 2, me, p["tpa"], p["sha"], p["spa"]))
    answered += 1
print("answered", answered)
' "$1" "$2" "$3"
}
fx_full() { # all FN verdicts are in: the list is full and one was pushed out
	[ "$(grep -c '02:00:00:00:f1:' $AP/detected_attacker_hwaddr)" = 16 ] &&
		logged 'all 16 slots were taken, dropped the oldest'
}
listed() { [ "$(grep -c . $AP/detected_attacker_hwaddr)" -ge "$1" ]; }

clearlog
reset_state
echo 0 > $AP/allow_multi_gw_hwaddr

# One address blocked in v, by a real verdict as in T3.
resolve 10.0.0.1
setmac $VA
ip netns exec at $SEND answer eth0 10.0.0.1 60 >/dev/null &
AT=$!
answer_ready
resolve 10.0.0.1
wait_for 30 blocked $VA
stop $AT
sleep 0.5
V0=$(grep -c "$VA" $AP/detected_attacker_hwaddr)

# FN more blocked in fx, all verified at the same time.
mkns fg
for i in $(seq 1 $FN); do ip -n fg addr add 10.0.5.$i/24 dev eth0; done
mkns fx 10.0.5.100/24
mkns fa
sleep 2
for i in $(seq 1 $FN); do ip -n fx route add 172.17.$i.0/24 via 10.0.5.$i; done
sleep 1
for i in $(seq 1 $FN); do ip netns exec fx ping -c1 -W1 10.0.5.$i >/dev/null 2>&1 & done
wait
FP=$(for i in $(seq 1 $FN); do ip -n fx neigh show 10.0.5.$i dev eth0 | grep -q lladdr && echo x; done | wc -l)
fclaim $FN 60 f1 >/tmp/t24.out &
FC=$!
answer_ready
# fg first, or a request of its own puts an entry of fx back before the ping
ip -n fg neigh flush dev eth0
ip -n fx neigh flush dev eth0
PINGS=
for i in $(seq 1 $FN); do ip netns exec fx ping -c1 -W1 10.0.5.$i >/dev/null 2>&1 & PINGS="$PINGS $!"; done
wait $PINGS
wait_for 30 fx_full
stop $FC
sleep 0.5
FD=$(klog | grep -c 'ARP spoofing attacker detected as 02:00:00:00:f1:')   # rate-limited, a floor
FE=$(klog | grep -c 'all 16 slots were taken, dropped the oldest')
FB=$(grep -c '02:00:00:00:f1:' $AP/detected_attacker_hwaddr)
V1=$(grep -c "$VA" $AP/detected_attacker_hwaddr)
say "fx gateways resolved $FP/$FN, claimant $(cat /tmp/t24.out), fx verdicts logged $FD, evictions logged $FE, fx listed $FB, v listed before $V0 after $V1"
cat $AP/detected_attacker_hwaddr
check 24 "a namespace blocking more than 16 addresses leaves another namespace's entry alone" \
	bash -c "[ $V0 = 1 ] && [ $FB = 16 ] && [ $FE -ge 1 ] && [ $V1 = 1 ]"

# clear_attacker_hwaddr empties every namespace's list.
echo 1 > $AP/clear_attacker_hwaddr
C=$(grep -c . $AP/detected_attacker_hwaddr)
check 24b "clear_attacker_hwaddr empties the lists of all namespaces" test "$C" = 0

# attacker_timeout times out entries in every namespace. The claimants have
# MACs of their own: one refused in T24 would stay refused for a minute.
ip -n fg neigh flush dev eth0
ip -n fx neigh flush dev eth0
for i in 1 2; do ip netns exec fx ping -c1 -W1 10.0.5.$i >/dev/null 2>&1 & done
wait
fclaim 2 60 f2 >/dev/null &
FC=$!
answer_ready
ip -n fg neigh flush dev eth0
ip -n fx neigh flush dev eth0
PINGS=
for i in 1 2; do ip netns exec fx ping -c1 -W1 10.0.5.$i >/dev/null 2>&1 & PINGS="$PINGS $!"; done
setmac 02:00:00:00:00:f2
ip netns exec at $SEND answer eth0 10.0.0.1 60 >/dev/null &
AT=$!
answer_ready
resolve 10.0.0.1
wait $PINGS
wait_for 30 listed 3
stop $FC $AT
sleep 0.5
T0=$(grep -c . $AP/detected_attacker_hwaddr)
echo 2 > $AP/attacker_timeout
sleep 3
T1=$(grep -c . $AP/detected_attacker_hwaddr)
echo 0 > $AP/attacker_timeout
say "blocked before attacker_timeout=2: $T0, 3 s after: $T1"
check 24c "attacker_timeout times out the entries of all namespaces" \
	bash -c "[ $T0 = 3 ] && [ $T1 = 0 ]"
klog | grep arp_project | tail -5

ip netns del fx
ip netns del fa
ip netns del fg
reset_state
resolve 10.0.0.1
clearlog
