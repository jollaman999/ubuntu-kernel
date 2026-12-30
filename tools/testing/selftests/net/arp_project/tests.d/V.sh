# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# T65..T69 what the namespaces other than init_net can put in the log
# together, and the line about blocks that timed out.
# Sourced by arp_project_tests.sh with ARPT=V. Uses its functions and namespaces.

VSYS=/proc/sys/net/ipv4/arp_project
vinum() { ip netns exec "$1" readlink /proc/self/ns/net | tr -dc 0-9; }
VNS=$(vinum v)
G1NS=$(vinum g1)
I0=$(in_init_net readlink /proc/self/ns/net | tr -dc 0-9)

# v_block MAC: have at claim the gateway as MAC until v blocks it. Takes
# three seconds or more from the claim to the verdict.
# allow_multi_gw_hwaddr must be off.
v_block() {
	local p rc
	setmac "$1"
	ip netns exec at $SEND answer eth0 10.0.0.1 60 >/dev/null &
	p=$!
	answer_ready
	resolve 10.0.0.1
	wait_for 30 blocked "$1"
	rc=$?
	stop $p
	[ $rc = 0 ] || echo "v_block: $1 not blocked"
	return $rc
}

# v_shared: the lines in the log that count against the total the call
# sites share, so all about other namespaces but those about what
# arp_project did: verifications opened and what they ended in, changes to
# what is protected or blocked, entries thrown out. Those have only the
# budget of their own place. Before there was a total, the lines saying how
# much a place held back did not say that it was about other namespaces.
v_shared() {
	klog | grep -E 'in namespace|in other namespaces|other namespaces:|arp_[a-z_]*: [0-9]+ callbacks suppressed$' |
		grep -vE "in namespace $I0|arp_gw_(apply_verdict|drop_entry|no_room|no_memory|make|stuck)|arp_set_attacker|arp_print_|, unblocked|answered unasked, dropped|, probing both|while unguarded, dropped|as its protection moved on, dropped"
}
v_total() { v_shared | wc -l; }

# v_burst: the most of those lines that came in one rate limit window, and
# how many windows there were. Only for a log that is flooded all the
# while: each window is then used up as soon as it opens and nothing comes
# until the next, five seconds later, so a pause tells them apart by the
# times the kernel gave the lines, however long the test itself takes.
v_burst() {
	v_shared | sed -n 's/^\[ *\([0-9.]*\)\].*/\1/p' |
		awk 'NR == 1 || $1 - last > 1 {n = 0; w++} {last = $1; if (++n > max) max = n} END {print max + 0, w + 0}'
}

# T65 print_arp_info in many namespaces: the lines saying how much was
# suppressed count against the budget the namespaces share. Each round
# every namespace gets more packets than it may print, one round per
# rate limit window.
clearlog
reset_state
sleep 6   # let the rate limit windows of earlier tests run out
python3 -I -c '
import os, subprocess, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
own = os.open("/proc/self/ns/net", os.O_RDONLY)
me = send.mac("02:00:00:00:00:65")
f = send.frame(send.BCAST, me, 1, me, send.ip("10.0.0.50"), bytes(6),
               send.ip("10.0.0.60"))
socks = []
for i in range(60):
    os.unshare(os.CLONE_NEWNET)
    subprocess.run(["ip", "-batch", "-"], check=True, text=True, input="""
link add v0 type veth peer name v1
link set v0 up
link set v1 up
addr add 10.0.0.2/24 dev v1
""")
    with open("/proc/sys/net/ipv4/arp_project/print_arp_info", "w") as c:
        c.write("1")
    socks.append(send.sock("v0"))
os.setns(own, os.CLONE_NEWNET)
time.sleep(6)
log = subprocess.run(["dmesg"], capture_output=True, text=True, errors="replace").stdout
print(log.rstrip("\n").split("\n")[-1])
t0 = time.time()
for r in range(5):
    start = time.time()
    for s in socks:
        for _ in range(13):
            s.send(f)
    if r < 4:
        time.sleep(max(0, 5.3 - (time.time() - start)))
time.sleep(0.5)
print(int((time.time() - t0) // 5) + 1)' >/tmp/v65.out
KLOG_FROM=$(head -1 /tmp/v65.out); export KLOG_FROM   # as clearlog
W=$(tail -1 /tmp/v65.out)
P=$(klog | grep -c 'arp_print_info - in namespace')
S=$(klog | grep -c 'arp_print_ok: .*callbacks suppressed')
U=$(klog | grep -c 'arp_print_ok: [0-9]* callbacks suppressed$')
# 50 lines a window, and one a window from the shared budget itself
MAX=$((${W:-0} * 51))
say "t65 60 namespaces, $W windows: packet lines $P, suppressed lines $S ($U without a namespace), together at most $MAX"
klog | grep 'callbacks suppressed' | head -3
check 65 "suppressed lines of many namespaces stay within their shared budget" \
	bash -c "[ $P -ge 50 ] && [ $S -ge 1 ] && [ $U = 0 ] && [ $((P + S)) -le $MAX ]"

# T65b init_net still says how many of its packets it left out
clearlog
in_init_net ip link add v65a type veth peer name v65b
in_init_net ip link set v65a up
in_init_net ip link set v65b up
in_init_net ip addr add 10.65.0.2/24 dev v65b
in_init_net sysctl -qw net.ipv4.arp_project.print_arp_info=1
in_init_net python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
s = send.sock("v65a")
me = send.own_mac("v65a")
f = send.frame(send.BCAST, me, 1, me, send.ip("10.65.0.1"), bytes(6),
               send.ip("10.65.0.9"))
for _ in range(40):
    s.send(f)
time.sleep(5.5)
s.send(f)
time.sleep(0.3)'
in_init_net sysctl -qw net.ipv4.arp_project.print_arp_info=0
in_init_net ip link del v65a
klog | grep 'callbacks suppressed' | tail -2
check 65b "init_net still logs how many packets it did not print" \
	bash -c "klog | grep -q 'arp_print_ok: [0-9]* callbacks suppressed$'"

# T66 one namespace logging from many places at once: ten lines from each,
# but no more than the total for all of them. None of these is a verdict.
clearlog
reset_state
echo 0 > $AP/allow_multi_gw_hwaddr
resolve 10.0.0.1
X=02:00:00:00:00:66
v_block $X
B66=$(ip netns exec v grep -c "$X" /proc/net/arp_project/detected_attacker)
setmac 02:00:00:00:00:6a
ip -n v link add dm0 type veth peer name dm1
ip -n v link set dm1 up
ip -n v link set dm0 up
ip -n v addr add 10.9.0.1/24 dev dm0
ip netns exec v sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.eth0.proxy_arp=1 \
	net.ipv4.arp_project.ignore_proxy_arp=1
sleep 6   # a window of its own for all of the below
clearlog
python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
v, g1, x = (send.mac(a) for a in sys.argv[1:4])
o = send.mac("02:00:00:00:00:6a")
gw, me, z = send.ip("10.0.0.1"), send.ip("10.0.0.2"), bytes(6)
with open("/run/netns/at") as ns:
    os.setns(ns.fileno(), os.CLONE_NEWNET)
s = send.sock("eth0")
t0 = time.time()
for _ in range(15):
    s.send(send.frame(v, x, 1, x, gw, z, me))
    s.send(send.frame(v, o, 2, o, gw, v, me))
    s.send(send.frame(v, o, 1, g1, send.ip("10.0.0.77"), z, gw))
    s.send(send.frame(v, o, 1, o, send.ip("10.0.0.66"), z, send.ip("10.9.0.5")))
time.sleep(0.3)
with open("/run/netns/v") as ns:
    os.setns(ns.fileno(), os.CLONE_NEWNET)
for i in range(16):
    for name, val in (("ignore_gw_redirect", i % 2), ("attacker_timeout", 600),
                      ("clear_attacker_hwaddr", 1)):
        try:
            with open("/proc/sys/net/ipv4/arp_project/" + name, "w") as c:
                c.write(str(val))
        except OSError as e:
            print(name, e)
print("took %.1f" % (time.time() - t0))' "$VMAC" "$G1" "$X" >/tmp/v66.out
T66=$(klog | grep -c "in namespace $VNS")
O66=$(v_total)
say "t66 $(tail -1 /tmp/v66.out) s, blocked first $B66, lines about v $T66, counted against the total $O66, by place:"
klog | grep "in namespace $VNS" | sed 's/.*arp_project: //; s/[0-9a-f:]\{17\}/M/g' | cut -c1-60 | sort | uniq -c
check 66 "one namespace logging from many places stays within one total" \
	bash -c "[ $B66 = 1 ] && [ $T66 -ge 40 ] && [ $T66 -le 50 ] && [ $O66 -le 51 ]"

# T66b with that total used up, init_net's lines are all still there
in_init_net bash -c "for i in \$(seq 1 20); do echo 0 > $VSYS/attacker_timeout; done"
I66=$(klog | grep -c "attacker_timeout: 0 seconds in namespace $I0")
say "t66b init_net's own lines $I66 of 20"
check 66b "init_net's lines do not count against that total" test "$I66" = 20
ip netns exec v sysctl -qw net.ipv4.ip_forward=0 net.ipv4.conf.eth0.proxy_arp=0 \
	net.ipv4.arp_project.ignore_proxy_arp=0 net.ipv4.arp_project.attacker_timeout=0
ip -n v link del dm0

# T67 the verdict of a namespace is logged while another writes its
# sysctls in a loop, which fills three places. The loop goes on until the
# verdict is in.
clearlog
reset_state
echo 0 > $AP/allow_multi_gw_hwaddr
resolve 10.0.0.1
sleep 6
clearlog
ip netns exec g1 bash -c "
	i=0
	while [ ! -e /tmp/v67s.stop ]; do
		i=\$((1 - i))
		echo \$i > $VSYS/ignore_gw_redirect
		echo 600 > $VSYS/attacker_timeout
		echo 1 > $VSYS/clear_attacker_hwaddr
	done
	echo 0 > $VSYS/attacker_timeout" 2>/dev/null &
SPAM=$!
sleep 1
X=02:00:00:00:00:67
setmac $X
ip netns exec at $SEND answer eth0 10.0.0.1 60 >/dev/null &
AT=$!
answer_ready
resolve 10.0.0.1
wait_for 30 blocked $X
stop $AT
touch /tmp/v67s.stop
wait $SPAM
rm -f /tmp/v67s.stop
N67=$(klog | grep -c "in namespace $G1NS")
say "t67 lines about g1 $N67"
klog | grep "in namespace $VNS" | tail -4
check 67 "the verdict of a namespace is logged while another writes its sysctls" \
	bash -c "[ $N67 -ge 10 ] && klog | grep -q 'ARP spoofing attacker detected as $X (eth0, gateway 10.0.0.1) in namespace $VNS'"

# T67b and while one fills five places, more than the total: three with
# its sysctls and two with forged ARP on a link of its own.
clearlog
reset_state
echo 0 > $AP/allow_multi_gw_hwaddr
resolve 10.0.0.1
ip netns add vsp
ip netns add vsg
ip link add sp0 netns vsp type veth peer name sg0 netns vsg
ip -n vsg link set sg0 address 02:00:00:00:05:01
ip -n vsg addr add 10.50.0.1/24 dev sg0
ip -n vsg link set sg0 up
ip -n vsp addr add 10.50.0.2/24 dev sp0
ip -n vsp link set sp0 up
ip -n vsp route add 192.168.1.0/24 via 10.50.0.1
sleep 1.5
ip netns exec vsp ping -c1 -W1 10.50.0.1 >/dev/null
SPNS=$(vinum vsp)
sleep 6
clearlog
python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
def enter(n):
    with open("/run/netns/" + n) as ns:
        os.setns(ns.fileno(), os.CLONE_NEWNET)
enter("vsp")
me = send.mac(sys.argv[1])
c = [open("/proc/sys/net/ipv4/arp_project/" + n, "w")
     for n in ("ignore_gw_redirect", "attacker_timeout", "clear_attacker_hwaddr")]
enter("vsg")
s = send.sock("sg0")
g, x = send.mac("02:00:00:00:05:01"), send.mac("02:00:00:00:05:66")
gw, ip = send.ip("10.50.0.1"), send.ip("10.50.0.2")
i = 0
while not os.path.exists("/tmp/v67.stop"):
    i ^= 1
    for f, val in zip(c, (str(i), "600", "1")):
        f.seek(0)
        f.write(val)
        f.flush()
    s.send(send.frame(me, x, 2, x, gw, me, ip))
    s.send(send.frame(me, x, 1, g, send.ip("10.50.0.77"), bytes(6), gw))
    time.sleep(0.005)' "$(ip -n vsp -br link show sp0 | awk '{print $3}')" &
SPAM=$!
sleep 6
B67=0
L67=0
for i in 1 2 3; do
	X=02:00:00:00:67:0$i
	v_block $X
	ip netns exec v grep -q $X /proc/net/arp_project/detected_attacker && B67=$((B67 + 1))
	klog | grep -q "attacker detected as $X (eth0, gateway 10.0.0.1) in namespace $VNS" && L67=$((L67 + 1))
done
# T67c gateways v has no room for, meanwhile. The line comes from two
# places, ten in five seconds each, and the first of them can fall into a
# window that is already open.
T1=$(date +%s)
for i in $(seq 1 80); do echo "route add 172.17.$i.0/24 via 10.0.2.$i"; done | ip -n v -batch -
sleep 3
R67=$(klog | grep -c "has more than 64 gateways, not protecting .* in namespace $VNS")
M67=$(((($(date +%s) - T1) / 5 + 2) * 20))
touch /tmp/v67.stop
wait $SPAM
N67=$(v_total)
read -r X67 W <<< "$(v_burst)"
S67=$(klog | grep "in namespace $SPNS" | sed 's/.*arp_project: //; s/[0-9a-f:]\{17\}/M/g; s/[0-9][0-9]* seconds/N seconds/' | cut -c1-40 | sort | uniq -c)
rm -f /tmp/v67.stop
echo "$S67"
say "t67b v blocked $B67 of 3, verdict lines $L67; counted against the total $N67 in $W windows, at most $X67 in one, want 51 or fewer"
check 67b "the verdicts of a namespace are logged while another fills five places" \
	bash -c "[ $B67 = 3 ] && [ $L67 = 3 ] && [ $N67 -ge 100 ] && [ $X67 -le 51 ]"
say "t67c lines about gateways past the limit $R67, at most $M67"
check 67c "gateways left unprotected are logged meanwhile, within a budget" \
	bash -c "[ $R67 -ge 1 ] && [ $R67 -le $M67 ]"
for i in $(seq 1 80); do echo "route del 172.17.$i.0/24 via 10.0.2.$i"; done | ip -n v -batch -
ip netns del vsp
ip netns del vsg
sleep 1

# T68 a block that times out is logged when a read of the list finds it,
# in /proc of the namespace and in /sys/kernel/arp_project
clearlog
reset_state
echo 0 > $AP/allow_multi_gw_hwaddr
resolve 10.0.0.1
v_block 02:00:00:00:00:68
sleep 5.5
ip netns exec v sh -c "echo 1 > $VSYS/attacker_timeout"
sleep 1.5
clearlog
L=$(ip netns exec v grep -c 02:00:00:00:00:68 /proc/net/arp_project/detected_attacker)
klog | grep arp_project
check 68 "a block that a read of detected_attacker times out is logged" \
	bash -c "[ $L = 0 ] && klog | grep -q '1 blocked address(es) timed out in namespace $VNS'"
ip netns exec v sh -c "echo 0 > $VSYS/attacker_timeout"
clearlog
v_block 02:00:00:00:00:6b
sleep 5.5
ip netns exec v sh -c "echo 1 > $VSYS/attacker_timeout"
sleep 1.5
clearlog
L=$(grep -c 02:00:00:00:00:6b $AP/detected_attacker_hwaddr)
klog | grep arp_project
check 68b "a block that a read of detected_attacker_hwaddr times out is logged" \
	bash -c "[ $L = 0 ] && klog | grep -q '1 blocked address(es) timed out in namespace $VNS'"

# T69 the same when blocking another address finds it. The probes go out
# at 0, 1 and 2 s and the verdict comes at 3 s, with no packet from the
# gateway's address after the answers at 2 s, so the first block is timed
# to run out at 2.5 s.
ip netns exec v sh -c "echo 0 > $VSYS/attacker_timeout"
clearlog
v_block 02:00:00:00:00:69
sleep 5.5
clearlog
X=02:00:00:00:00:6d
setmac $X
# answers like "send.py answer", and writes attacker_timeout 1.5 s after
# the first probe
python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
def enter(n):
    with open("/run/netns/" + n) as ns:
        os.setns(ns.fileno(), os.CLONE_NEWNET)
enter("v")
c = open("/proc/sys/net/ipv4/arp_project/attacker_timeout", "w")
enter("at")
s = send.sock("eth0")
s.settimeout(0.02)
me, gw = send.mac(sys.argv[1]), send.ip("10.0.0.1")
send.ready()
end, first, wrote = time.time() + 60, None, False
while time.time() < end:
    if first and not wrote and time.time() >= first + 1.5:
        c.write("1")
        c.close()
        wrote = True
    try:
        p = send.parse(s.recv(2048))
    except OSError:
        continue
    if not p or p["op"] != 1 or p["tpa"] != gw or p["sha"] == me:
        continue
    if p["dst"] not in (send.BCAST, me):
        continue
    if p["dst"] == me and not first:
        first = time.time()
    s.send(send.frame(p["sha"], me, 2, me, gw, p["sha"], p["spa"]))' $X &
AT=$!
answer_ready
resolve 10.0.0.1
# by the log: reading the block list would time out the first block itself
wait_for 30 logged "attacker detected as $X"
sleep 0.5
stop $AT
klog | grep arp_project
stamp() { klog | grep "$1" | head -1 | sed 's/^\[ *\([0-9.]*\)\].*/\1/'; }
GAP=$(echo "$(stamp "attacker detected as $X") $(stamp 'attacker_timeout: 1 seconds')" | awk '{print int(($1 - $2) * 1000)}')
# the new block runs out a second later and is logged too, so only a line
# that comes with the verdict is about the first one
WITH=$(echo "$(stamp '1 blocked address(es) timed out') $(stamp "attacker detected as $X")" | awk 'NF == 2 {print int(($1 - $2) * 1000)}')
say "t69 the verdict came $GAP ms after attacker_timeout=1, want more than 1000; timed out line '$WITH' ms after the verdict, want under 500"
check 69 "a block timed out by blocking another address is logged" \
	bash -c "[ $GAP -gt 1000 ] && [ -n '$WITH' ] && [ ${WITH:-9999} -ge 0 ] && [ ${WITH:-9999} -lt 500 ]"

ip netns exec v sh -c "echo 0 > $VSYS/attacker_timeout"
reset_state
resolve 10.0.0.1
say "after task V protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
clearlog
