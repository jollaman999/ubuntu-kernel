# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# T40 a gateway that answers later than ARP_PROBE_WINDOW is still learnt (P1)
# T41 a claim from a multicast sender address opens no verification (S6)
# T42 a namespace changing routes over and over: walks spaced out, new gateway still followed (S4)
# Sourced by arp_project_tests.sh with ARPT=P. Uses its functions and namespaces.

# T40: at answers for 10.0.0.77 half a second after each request.
clearlog
reset_state
A=02:00:00:00:00:40; setmac $A
ip -n v route add 192.168.77.0/24 via 10.0.0.77
sleep 1
ip netns exec at python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
s = send.sock("eth0")
me = send.own_mac("eth0")
gw = send.ip("10.0.0.77")
s.settimeout(0.05)
end = time.time() + 6
n = 0
while time.time() < end:
    try:
        p = send.parse(s.recv(2048))
    except OSError:
        continue
    if not p or p["op"] != 1 or p["tpa"] != gw or p["sha"] == me:
        continue
    time.sleep(0.5)
    s.send(send.frame(p["sha"], me, 2, me, gw, p["sha"], p["spa"]))
    n += 1
print("answered late", n)
' > /tmp/t40.out &
sleep 0.5
ip -n v neigh del 10.0.0.77 dev eth0 2>/dev/null
ip netns exec v ping -c2 -W3 10.0.0.77 >/dev/null 2>&1
wait
say "t40 $(cat /tmp/t40.out), protected '$(prot 10.0.0.77)', table '$(neighmac 10.0.0.77)'"
check 40 "gateway answering 500ms late is learnt and protected" \
	bash -c "[ '$(prot 10.0.0.77)' = '$A' ] && [ '$(neighmac 10.0.0.77)' = '$A' ]"
ip -n v route del 192.168.77.0/24 via 10.0.0.77

# T41: a direct veth pair, so no bridge drops the multicast link source.
clearlog
ip netns add sv
ip netns add sa
ip link add eth0 netns sv type veth peer name eth0 netns sa
ip -n sv link set lo up; ip -n sa link set lo up
ip -n sv link set eth0 up; ip -n sa link set eth0 up
ip -n sv addr add 10.9.0.2/24 dev eth0
ip -n sa addr add 10.9.0.1/24 dev eth0
ip -n sv route add default via 10.9.0.1
sleep 1
ip netns exec sv ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
sleep 0.5
SA=$(nsmac sa)
M=01:00:5e:00:00:41
ip netns exec sa python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
s = send.sock("eth0")
m = send.mac(sys.argv[1])
gw = send.ip("10.9.0.1")
s.settimeout(0.05)
send.ready()
end = time.time() + 4
n = 0
while time.time() < end:
    try:
        p = send.parse(s.recv(2048))
    except OSError:
        continue
    if not p or p["op"] != 1 or p["tpa"] != gw or p["dst"] != send.BCAST:
        continue
    s.send(send.frame(p["sha"], m, 2, m, gw, p["sha"], p["spa"]))
    n += 1
print("multicast answers", n)
' "$M" > /tmp/t41.out &
answer_ready
say "t41 before: $(ip -n sv neigh show 10.9.0.1 dev eth0)"
ip -n sv neigh del 10.9.0.1 dev eth0
say "t41 after del rc=$?: $(ip -n sv neigh show 10.9.0.1 dev eth0)"
ip netns exec sv ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
say "t41 after ping: $(ip -n sv neigh show 10.9.0.1 dev eth0)"
wait
P41=$(awk '$2 == "10.9.0.1" {print $3}' $AP/protected_gw_hwaddr)
say "t41 $(cat /tmp/t41.out), protected '$P41'"
klog | grep arp_project | tail -4
check 41 "multicast sender answering the broadcast opens no verification" \
	bash -c "grep -q 'multicast answers [1-9]' /tmp/t41.out && ! klog | grep -q '$M is claiming the gateway' && [ '$P41' = '$SA' ]"
ip netns del sv
ip netns del sa

# T42: sw has 4000 routes, each its own fib_info; one route flaps every 20ms
# for 6 seconds. ARP_GW_SYNC_GAP keeps the walks of sw about a second apart.
# A gateway added in the middle of the storm is protected within 2 seconds.
clearlog
mkns sw 10.0.0.42/24
for i in $(seq 1 4000); do echo "route add 10.$((i / 250 + 100)).$((i % 250)).0/24 via 10.0.0.1 metric $i"; done > /tmp/t42.batch
ip -n sw -batch /tmp/t42.batch
sleep 2
B0=$(date +%s%N)
for i in $(seq 1 100); do ip -n v link set lo up; done
B1=$(date +%s%N)
ip netns exec sw bash -c 'end=$((SECONDS + 6)); while [ $SECONDS -lt $end ]; do ip route replace 10.99.0.0/24 via 10.0.0.1 metric 9; ip route del 10.99.0.0/24; sleep 0.02; done' &
FL=$!
# another namespace's own RTNL users during the storm
T0=$(date +%s%N)
for i in $(seq 1 100); do ip -n v link set lo up; done
T1=$(date +%s%N)
sleep 2
ip -n sw route add 192.168.42.0/24 via 10.0.0.254
ip netns exec sw ping -c1 -W1 10.0.0.254 >/dev/null 2>&1
sleep 2
SWNS=$(ip netns exec sw readlink /proc/self/ns/net | tr -dc 0-9)
P42=$(awk -v n="$SWNS" '$4 == n && $2 == "10.0.0.254" {print $3}' $AP/protected_gw_hwaddr)
wait $FL
say "t42 100 rtnl ops in v took $(( (B1 - B0) / 1000000 ))ms before the storm, $(( (T1 - T0) / 1000000 ))ms during it; new gateway protected '$P42'"
check 42 "gateway added during a route storm protected within 2 seconds" test "$P42" = "$G2"
ip netns del sw
