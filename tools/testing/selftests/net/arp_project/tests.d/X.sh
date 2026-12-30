# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task C (2026-12-29): what a walk of the routes logs, allocates and holds
# RTNL for. Sourced by arp_project_tests.sh with ARPT=X. Uses its functions and
# namespaces.
#
# T75      a device past its gateway limit is logged once, not every walk
# T75a     and each of twenty that pass it together, past the rate limit
# T76      no memory for a new gateway: logged, and made once there is some
# T77      gateways a full walk leaves out for good are logged
# T78 T78a a namespace in a cgroup past its memory limit does not hold up
#          RTNL, and its gateways get their records once there is memory
# T78b     and no process of that cgroup is killed for them meanwhile
# T79      walks of large tables are spaced out by how long they take
# T79a     and a small namespace does not wait for them
# T79b     nor a large one for its own, once its routes have been quiet
# T79c     nor to have a moved entry failed when arp_project_enable goes
#          back on
# T79d     nor when ignore_gw_update_by_request does (skipped where that
#          rechecks nothing in a small namespace either)
# T79e     an entry written with arp_project_enable off again is left alone
#          by the walk that was still to come
# T79f     and by a recheck or a walk that was queued just before a setting
#          went off, in a small namespace
# T79g     control: with the setting on again it is failed after all
#
# T76 needs CONFIG_MEMCG, CONFIG_FAILSLAB, CONFIG_FAULT_INJECTION_DEBUG_FS
# and CONFIG_SLUB_DEBUG, T78 needs CONFIG_MEMCG. Without them they are
# skipped, which is said in the log.

X_TR=/sys/kernel/tracing
[ -d $X_TR/events ] || mount -t tracefs nodev $X_TR
X_CG=/sys/fs/cgroup
[ -e $X_CG/cgroup.controllers ] || mountpoint -q $X_CG || mount -t cgroup2 nodev $X_CG
X_MEMCG=0
grep -qw memory $X_CG/cgroup.controllers 2>/dev/null &&
	echo +memory > $X_CG/cgroup.subtree_control && X_MEMCG=1

# Time requests that take RTNL in this namespace for SECS seconds, by
# setting the txqueuelen of br0, and print the longest in ms.
x_rtnl() { # x_rtnl SECS
	python3 -I -c '
import socket, struct, sys, time
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
idx = socket.if_nametoindex("br0")
end = time.time() + float(sys.argv[1])
q, top = 1000, 0
while time.time() < end:
    q = 2001 - q
    body = struct.pack("BxHiII", 0, 0, idx, 0, 0) + struct.pack("HHI", 8, 13, q)
    t = time.perf_counter()
    # RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, IFLA_TXQLEN
    s.send(struct.pack("IHHII", 16 + len(body), 16, 5, 1, 0) + body)
    s.recv(4096)
    top = max(top, time.perf_counter() - t)
    time.sleep(0.005)
print(int(top * 1000))' "$1"
}

# T75: 70 gateways through eth0, then five more walks for a route that has
# nothing to do with them. Each of those has a metric of its own, as routes
# alike but for where they go share their nexthop and cause no walk. Once
# the 70 are gone and back it is news again.
clearlog
reset_state
for i in $(seq 1 70); do
	echo "route add 10.210.$i.0/24 via 10.7.0.$i dev eth0 onlink"
done > /tmp/t75.batch
sed 's/^route add/route del/' /tmp/t75.batch > /tmp/t75.del
ip -n v -batch /tmp/t75.batch
sleep 1.5
for i in 1 2 3 4 5; do
	ip -n v route add 10.211.$i.0/24 via 10.0.0.1 metric $i
	sleep 1.3
done
N1=$(klog | grep -c 'eth0 has more than 64 gateways')
S1=$(klog | grep -c 'arp_gw_no_room: .*callbacks suppressed')
clearlog
ip -n v -batch /tmp/t75.del
sleep 1.5
N2=$(klog | grep -c 'eth0 has more than 64 gateways')
ip -n v -batch /tmp/t75.batch
sleep 1.5
N3=$(klog | grep -c 'eth0 has more than 64 gateways')
say "T75 lines over 6 walks $N1 (suppressed $S1), with room again $N2, full again $N3"
check 75 "a device past its gateway limit is logged once each time that begins" \
	test "$N1" = 1 -a "$S1" = 0 -a "$N2" = 0 -a "$N3" = 1
ip -n v -batch /tmp/t75.del
for i in 1 2 3 4 5; do ip -n v route del 10.211.$i.0/24 via 10.0.0.1 metric $i; done
sleep 1.5

# T75a: twenty devices with 64 gateways each get one more at the same time.
# Only ten lines come from one place in five seconds; the walks after that
# log the devices whose line was held back, and none of them twice.
clearlog
ip netns add xf
for d in $(seq 1 20); do
	ip -n xf link add x$d type veth peer name y$d
	ip -n xf link set x$d up
	ip -n xf link set y$d up
	ip -n xf addr add 10.6.0.$d/32 dev x$d
done
for d in $(seq 1 20); do for i in $(seq 1 64); do
	echo "route add 10.$((100 + d)).$i.0/24 via 10.7.$d.$i dev x$d onlink"
done; done > /tmp/t75a.batch
ip -n xf -batch /tmp/t75a.batch
sleep 8
N0=$(klog | grep -c ' has more than 64 gateways')
for d in $(seq 1 20); do
	echo "route add 10.$((100 + d)).65.0/24 via 10.7.$d.65 dev x$d onlink"
done > /tmp/t75a.batch
ip -n xf -batch /tmp/t75a.batch
sleep 1.5
N1=$(klog | grep -c ' has more than 64 gateways')
for i in $(seq 1 10); do
	ip -n xf route add 10.99.$i.0/24 via 10.7.1.1 dev x1 onlink metric $i
	sleep 1.3
done
N2=$(klog | grep -c ' has more than 64 gateways')
D2=$(klog | grep -o ' x[0-9]* has more than 64 gateways' | sort -u | wc -l)
say "T75a lines before the limit $N0, after 20 devices passed it $N1, ten walks later $N2 about $D2 devices"
check 75a "every one of twenty devices past the limit is logged, once" \
	test "$N0" = 0 -a "$N1" -le 10 -a "$N2" = 20 -a "$D2" = 20
ip netns del xf
sleep 1

# T76: the work that walks the routes gets no memory from the caches a new
# gateway needs. The route is added with arp_project_enable off, so the
# first walk that sees it is one that fails.
X_FS=/sys/kernel/debug/failslab
[ -d /sys/kernel/debug/tracing ] || mount -t debugfs nodev /sys/kernel/debug 2>/dev/null
if [ $X_MEMCG = 1 ] && [ -e $X_FS/cache-filter ] && [ -e /sys/kernel/slab/kmalloc-cg-32/failslab ]; then
	clearlog
	reset_state
	ip -n g1 addr add 10.0.0.76/24 dev eth0
	ip netns exec v sysctl -qw net.ipv4.arp_project.arp_project_enable=0
	ip -n v route add 10.212.0.0/24 via 10.0.0.76
	for c in 32 512 1k; do echo 1 > /sys/kernel/slab/kmalloc-cg-$c/failslab; done
	echo 1 > /proc/2/make-it-fail
	for p in $(pgrep kworker); do echo 1 > /proc/$p/make-it-fail; done 2>/dev/null
	echo 1 > $X_FS/cache-filter
	echo 1 > $X_FS/task-filter
	echo 0 > $X_FS/ignore-gfp-wait
	echo 0 > $X_FS/verbose
	echo -1 > $X_FS/times
	echo 100 > $X_FS/probability
	ip netns exec v sysctl -qw net.ipv4.arp_project.arp_project_enable=1
	sleep 3.5
	resolve 10.0.0.76
	P0=$(prot 10.0.0.76)
	echo 0 > $X_FS/probability
	N=$(klog | grep -c 'no memory for gateway 10.0.0.76 of eth0, trying again later')
	sleep 2.5
	resolve 10.0.0.76
	sleep 0.3
	P=$(prot 10.0.0.76)
	say "T76 without memory: protected '$P0', lines $N; with memory: protected '$P'"
	check 76 "no memory for a new gateway is logged, and it is protected once there is some" \
		bash -c "[ -z '$P0' ] && [ $N -ge 1 ] && [ $N -le 8 ] && [ '$P' = '$G1' ]"
	for c in 32 512 1k; do echo 0 > /sys/kernel/slab/kmalloc-cg-$c/failslab; done
	echo 0 > $X_FS/task-filter
	echo 0 > $X_FS/cache-filter
	echo 1 > $X_FS/ignore-gfp-wait
	for p in 2 $(pgrep kworker); do echo 0 > /proc/$p/make-it-fail; done 2>/dev/null
	ip -n v route del 10.212.0.0/24 via 10.0.0.76
	ip -n g1 addr del 10.0.0.76/24 dev eth0
	sleep 1.2
else
	say "T76 skipped: needs CONFIG_MEMCG, FAILSLAB, FAULT_INJECTION_DEBUG_FS, SLUB_DEBUG"
fi

# T77: four devices whose 64 gateways are those of "ip nexthop" objects,
# each with 64 routes through other gateways. Those are noted and then
# refused, 256 of them, so the walk gets to nothing on the fifth device.
clearlog
ip netns add xn
for d in 1 2 3 4 5; do
	ip -n xn link add x$d type veth peer name y$d
	ip -n xn link set x$d up
	ip -n xn link set y$d up
	ip -n xn addr add 10.6.0.$d/32 dev x$d   # onlink wants a local address
done
for d in 1 2 3 4; do for i in $(seq 1 64); do
	echo "nexthop add id $((d * 100 + i)) via 10.7.$d.$i dev x$d onlink"
done; done > /tmp/t77.nh
for d in 1 2 3 4; do for i in $(seq 1 64); do
	echo "route add 10.22$d.$i.0/24 via 10.8.$d.$i dev x$d onlink"
done; done > /tmp/t77.rt
ip -n xn -batch /tmp/t77.nh
sleep 1.5
ip -n xn -batch /tmp/t77.rt
ip -n xn route add 10.225.1.0/24 via 10.8.5.1 dev x5 onlink
sleep 2.5
N1=$(klog | grep -c 'not protecting 10.8.5.1 of x5')
for i in 2 3 4; do
	ip -n xn route add 10.225.$i.0/24 via 10.8.5.1 dev x5 onlink metric $i
	sleep 1.3
done
N2=$(klog | grep -c 'not protecting 10.8.5.1 of x5')
say "T77 lines about the gateway left out: $N1, after three more walks $N2"
klog | grep arp_project | tail -6
check 77 "a gateway the walk never gets to is logged, once" \
	test "$N1" = 1 -a "$N2" = 1
ip netns del xn
sleep 1

if [ $X_MEMCG = 1 ]; then
# T78: the namespace was made in a cgroup that is past its memory.high, and
# gets 240 new gateways every second. A charge that may wait is put to
# sleep for up to two seconds there.
clearlog
reset_state
mkdir $X_CG/x78
echo 0 > $X_CG/x78/memory.high
sh -c "echo \$\$ > $X_CG/x78/cgroup.procs; exec ip netns add xh"
for d in 1 2 3 4; do
	ip -n xh link add x$d type veth peer name y$d
	ip -n xh link set x$d up
	ip -n xh link set y$d up
	ip -n xh addr add 10.6.0.$d/32 dev x$d
done
for r in $(seq 0 7); do for d in 1 2 3 4; do for i in $(seq 1 60); do
	echo "route replace 10.23$d.$i.0/24 via 10.$((r + 10)).$d.$i dev x$d onlink"
done; done > /tmp/t78.$r; done
x_rtnl 16 > /tmp/t78.out &
XP=$!
for r in 0 1 2 3 4 5 6 7 0 1 2 3; do ip -n xh -batch /tmp/t78.$r; sleep 1.05; done
wait $XP
MS=$(cat /tmp/t78.out)
say "T78 longest wait for RTNL outside the namespace ${MS}ms, $(grep '^high ' $X_CG/x78/memory.events)"
check 78 "gateways of a namespace past memory.high do not hold up RTNL" \
	test "$MS" -lt 500
ip netns del xh
sleep 1.5
rmdir $X_CG/x78

# T78a: at memory.max with nothing to reclaim, 60 gateways do not all get a
# record. Once the limit is raised they do, with no route changing. Memory
# is charged ahead 64 pages at a time on each CPU, room for the 60 and more
# without the debug options: 1200 gateways on other devices use that up first.
clearlog
mkdir $X_CG/x78a
[ -e $X_CG/x78a/memory.swap.max ] && echo 0 > $X_CG/x78a/memory.swap.max
# on a tmpfs, as the page cache of a disk would be reclaimed
[ "$(stat -f -c %T /tmp)" = tmpfs ] && X_PIN=/tmp/t78a.pin || X_PIN=/dev/shm/t78a.pin
(echo $BASHPID > $X_CG/x78a/cgroup.procs; mkns xm 10.0.2.201/24)
for d in $(seq 1 20); do
	ip -n xm link add x$d type veth peer name y$d
	ip -n xm link set x$d up
	ip -n xm link set y$d up
	for i in $(seq 1 60); do
		echo "route add 203.0.113.$i via 198.51.100.$i dev x$d onlink metric $d"
	done >> /tmp/t78a.fill
done
sleep 1.5
sh -c "echo \$\$ > $X_CG/x78a/cgroup.procs; exec head -c 32M /dev/zero" > $X_PIN
echo 16M > $X_CG/x78a/memory.max
# Something to kill, moved in only now: lowering the limit kills as well.
sleep 1000 &
XK=$!
sleep 0.5
echo $XK > $X_CG/x78a/cgroup.procs
ip -n xm -batch /tmp/t78a.fill
sleep 3
for i in $(seq 1 60); do echo "route add 10.240.$i.0/24 via 10.0.2.$i"; done > /tmp/t78a.batch
ip -n xm -batch /tmp/t78a.batch
sleep 4
x_prot() {
	for i in $(seq 1 60); do ip netns exec xm ping -c1 -W1 10.0.2.$i >/dev/null 2>&1 & done
	wait
	ip netns exec xm grep -c ' 10\.0\.2\.' /proc/net/arp_project/protected_gw
}
X1=$(x_prot)
N=$(klog | grep -c 'no memory for gateway .*, trying again later')
OOM=$(klog | grep -c 'kworker.*invoked oom-killer')
OK=$(awk '$1 == "oom_kill" {print $2}' $X_CG/x78a/memory.events)
XA=0; kill -0 $XK 2>/dev/null && XA=1
echo max > $X_CG/x78a/memory.max
sleep 4
X2=$(x_prot)
say "T78a protected at the limit $X1 of 60, lines $N, after raising it $X2"
check 78a "gateways short of memory are protected once there is some" \
	bash -c "[ $X1 -lt 60 ] && [ $N -ge 1 ] && [ $X2 = 60 ]"
say "T78b OOM killer called from a kworker $OOM times, killed $OK, process alive $XA"
check 78b "no process of the container is killed for a gateway record" \
	test "$OOM" = 0 -a "$OK" = 0 -a "$XA" = 1
kill $XK 2>/dev/null
wait $XK 2>/dev/null
ip netns del xm
rm -f $X_PIN
sleep 1.5
rmdir $X_CG/x78a
else
	say "T78 T78a skipped: need CONFIG_MEMCG"
fi

# Time from a new route in namespace NS until the gateway it goes through
# has its record, N times 1.5 s apart, and print the longest in ms. The
# neighbour entry made beforehand goes as the record is made.
x_late() { # x_late NS DEV PREFIX N
	ip netns exec "$1" python3 -I -c '
import subprocess, sys, time
dev, pre, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
top = 0
def ip(*a):
    subprocess.run(["ip"] + " ".join(a).split(), check=True)
for i in range(n):
    gw = "%s.%d" % (pre, i + 1)
    ip("neigh replace", gw, "lladdr 02:00:00:00:00:79 dev", dev, "nud stale")
    t = time.time()
    ip("route add 10.251.0.0/24 via", gw, "dev", dev, "onlink")
    while time.time() < t + 30:
        if not [l for l in open("/proc/net/arp") if l.startswith(gw + " ") and " 0x2 " in l]:
            break
        time.sleep(0.01)
    top = max(top, time.time() - t)
    ip("route del 10.251.0.0/24")
    if i < n - 1:
        time.sleep(1.5)
print(int(top * 1000))' "$2" "$3" "$4"
}

# T79a, T79b: XN namespaces with 200 routes of 63 nexthops each, changing a
# route all the time.
XN=30
clearlog
reset_state
python3 -I -c '
h = " ".join("nexthop via 10.7.0.%d dev x1 onlink" % (i + 1) for i in range(63))
for r in range(200):
    print("route add 10.%d.%d.0/24 metric %d %s" % (200 + r // 250, r % 250, r + 1, h))
' > /tmp/t79.batch
for n in $(seq $XN); do
	ip netns add xw$n
	ip -n xw$n link add x1 type veth peer name y1
	ip -n xw$n link set x1 up
	ip -n xw$n link set y1 up
	ip -n xw$n addr add 10.6.0.1/32 dev x1
	ip -n xw$n -batch /tmp/t79.batch
done
sleep 5
rm -f /tmp/t79.stop
for n in $(seq $XN); do
	ip netns exec xw$n sh -c 'while [ ! -e /tmp/t79.stop ]; do
		ip route add 10.250.0.0/24 via 10.7.0.1 dev x1 onlink; sleep 0.5
		ip route del 10.250.0.0/24; sleep 0.5; done' 2>/dev/null &
done
sleep 10
# A small namespace gets its gateways protected as if they were not there.
mkns xs 10.0.0.79/24
XS=$(x_late xs eth0 10.7.9 6)
sleep 4
touch /tmp/t79.stop
wait
# Quiet for longer than any gap, then one change in one of the large ones.
sleep 11
XL=$(x_late xw1 x1 10.7.9 1)
say "T79a T79b new gateway protected after at most ${XS}ms in a small namespace meanwhile, ${XL}ms in a large one after that"
check 79a "a small namespace has new gateways protected meanwhile" \
	test "$XS" -le 1500
check 79b "a large namespace has the first change after a quiet time followed at once" \
	test "$XL" -le 1000
for n in $(seq $XN); do ip netns del xw$n; done

# T79c, T79d: xl has a table that spaces its walks out by up to 10 s, and
# has just had one. While a setting is 0 the entry of its gateway is moved,
# and is to be failed soon after the setting is back at 1.
# The time is taken from ArpGwEntryDropped: an entry that has failed is still
# listed in /proc/net/arp.
x_moved() { # x_moved NS SETTING: ms until the moved entry is failed, or -1
	ip netns exec "$1" python3 -I -c '
import subprocess, sys, time
f = "/proc/sys/net/ipv4/arp_project/" + sys.argv[1]
def put(v):
    with open(f, "w") as o:
        o.write(v)
def dropped():
    lines = open("/proc/net/netstat").read().splitlines()
    for names, vals in zip(lines[::2], lines[1::2]):
        d = dict(zip(names.split(), vals.split()))
        if "ArpGwEntryDropped" in d:
            return int(d["ArpGwEntryDropped"])
put("0")
subprocess.run("ip neigh replace 10.0.0.1 lladdr 02:00:00:00:00:7c dev eth0 nud stale".split(), check=True)
n = dropped()
t = time.time()
put("1")
while dropped() == n and time.time() < t + 15:
    time.sleep(0.02)
print(-1 if dropped() == n else int((time.time() - t) * 1000))' "$2"
}
mkns xl 10.0.0.80/24
ip -n xl link add x1 type veth peer name y1
ip -n xl link set x1 up
ip -n xl link set y1 up
ip -n xl addr add 10.6.0.1/32 dev x1
python3 -I -c '
h = " ".join("nexthop via 10.7.0.%d dev x1 onlink" % (i + 1) for i in range(63))
for r in range(2000):
    print("route add 10.%d.%d.0/24 metric %d %s" % (200 + r // 250, r % 250, r + 1, h))
' > /tmp/t79.batch
ip -n xl -batch /tmp/t79.batch

# T79: one route of xl changes all the time. Its walks are to leave 500 times
# the CPU time the last one took, at most 10 s; without that they are 1 s
# apart. The table is large enough for far more than the 3 s asked for here,
# as the CPU time cannot be read off a busy host. The walks are told from the
# runs that only find it is too early by how long they take.
if [ -e $X_TR/events/workqueue/workqueue_execute_start ]; then
sleep 11
X_CLK=$(sed 's/.*\[\(.*\)\].*/\1/' $X_TR/trace_clock)
echo mono > $X_TR/trace_clock
echo > $X_TR/trace
echo 1 > $X_TR/events/workqueue/workqueue_execute_start/enable
echo 1 > $X_TR/events/workqueue/workqueue_execute_end/enable
ip netns exec xl sh -c 'for i in $(seq 25); do
	ip route add 10.250.0.0/24 via 10.7.0.1 dev x1 onlink; sleep 0.5
	ip route del 10.250.0.0/24; sleep 0.5; done'
echo 0 > $X_TR/events/workqueue/enable
read -r XT XG XM <<< "$(python3 -I -c '
import re
run, runs = {}, {}
for l in open("/sys/kernel/tracing/trace"):
    m = re.search(r" (\d+\.\d+): workqueue_execute_(start|end): work struct ([0-9a-fx]+)", l)
    if not m:
        continue
    t, w = float(m[1]), m[3]
    if m[2] == "start":
        if "arp_gw_sync_work" in l:
            run[w] = t
    elif w in run:
        s = run.pop(w)
        runs.setdefault(w, []).append((s, t - s))
xl = max(runs.values(), key=lambda v: max(d for s, d in v), default=[])
most = max((d for s, d in xl), default=0)
walks = [s for s, d in xl if d > most / 4]
gaps = [b - a for a, b in zip(walks, walks[1:])]
print(int(most * 1e6), int(min(gaps, default=0) * 1000), len(walks))')"
echo "$X_CLK" > $X_TR/trace_clock
say "T79 126000 nexthops, a route changing for 25 s: $XM walks of up to ${XT}us, at least ${XG}ms apart"
check 79 "walks of a large table are further apart than a second" \
	test "$XM" -ge 2 -a "$XG" -ge 3000
else
	say "T79 skipped: needs CONFIG_EVENT_TRACING"
fi
for n in xs xl; do
	ip -n $n route add default via 10.0.0.1
	# The gateways are not to ask for these two by themselves: any packet
	# of theirs puts a moved entry right, and nothing is left to fail.
	for g in g1 g2; do
		ip -n $g neigh replace "$(ip -n $n -4 -br addr show eth0 | awk '{sub("/.*", "", $3); print $3}')" \
			lladdr "$(nsmac $n)" dev eth0 nud permanent
	done
done
i=0
for f in arp_project_enable ignore_gw_update_by_request; do
	sleep 11
	i=$((i + 1))
	ip -n xl route add 10.252.$i.0/24 via 10.7.0.1 dev x1 onlink metric $i
	for n in xs xl; do ip netns exec $n ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; done
	sleep 1.2
	XQ=$(x_moved xs $f)
	XR=$(x_moved xl $f)
	say "T79c T79d $f on again: moved entry failed after ${XQ}ms in a small namespace, ${XR}ms in a large one (-1 never)"
	if [ $f = arp_project_enable ]; then
		check 79c "a moved entry in a large namespace is failed soon after arp_project_enable is on" \
			test "$XR" -ge 0 -a "$XR" -le 1500
	elif [ "$XQ" -lt 0 ]; then
		say "T79d skipped: $f rechecks nothing here"
	else
		check 79d "and soon after ignore_gw_update_by_request is on" \
			test "$XR" -ge 0 -a "$XR" -le 1500
	fi
done

# x_off NS SETTING MODE HOLD WATCH ROUTE...: ROUTE is added for a walk, and
# half a second later SETTING is turned off with work still queued and the
# gateway's entry is moved. Prints how long after that it is failed, -1 for
# not within WATCH seconds, and the same for turning the setting on again.
# MODE toggle: the setting went off and on HOLD seconds before. MODE new: a
# route through a new gateway was just added.
x_off() {
	ip netns exec "$1" python3 -I -c '
import subprocess, sys, time
name, mode, hold, watch = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
gw = "10.0.0.1" if mode == "toggle" else "10.0.0.254"
def put(v):
    with open("/proc/sys/net/ipv4/arp_project/" + name, "w") as o:
        o.write(v)
def dropped():
    lines = open("/proc/net/netstat").read().splitlines()
    for names, vals in zip(lines[::2], lines[1::2]):
        d = dict(zip(names.split(), vals.split()))
        if "ArpGwEntryDropped" in d:
            return int(d["ArpGwEntryDropped"])
def ip(c):
    subprocess.run(["ip"] + c.split(), check=True)
def move():
    ip("neigh replace %s lladdr 02:00:00:00:00:7c dev eth0 nud stale" % gw)
    return dropped()
def failed(n):
    t = time.time()
    while time.time() < t + watch:
        if dropped() > n:
            return int((time.time() - t) * 1000)
        time.sleep(0.02)
    return -1
ip("route add " + " ".join(sys.argv[5:]))
time.sleep(0.5)
if mode == "toggle":
    put("0")
    put("1")
    time.sleep(hold)
else:
    ip("route add 10.251.0.0/24 via " + gw)
put("0")
off = failed(move())
n = move()
put("1")
print(off, failed(n))
if mode == "new":
    ip("route del 10.251.0.0/24 via " + gw)' "${@:2}"
}
sleep 11
ip netns exec xl ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
read -r XA XB <<< "$(x_off xl arp_project_enable toggle 2 12 10.252.9.0/24 via 10.7.0.1 dev x1 onlink metric 9)"
say "T79e T79g entry moved with arp_project_enable off again: failed after ${XA}ms, after ${XB}ms once it is on (-1 never)"
check 79e "an entry written with arp_project_enable off again is left alone" \
	test "$XA" = -1
R=1 G=1 L=
i=0
for f in arp_project_enable ignore_gw_update_by_request ignore_gw_update_by_reply new; do
	sleep 2
	i=$((i + 1))
	ip netns exec xs ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
	XF=$f XM=toggle
	[ $f = new ] && XF=arp_project_enable XM=new
	read -r XC XD <<< "$(x_off xs $XF $XM 0 3 10.252.$i.0/24 via 10.0.0.1 metric $i)"
	L="$L $f $XC/$XD"
	[ "$XC" = -1 ] || R=0
	[ "$XD" -ge 0 ] || G=0
done
[ "$XB" -ge 0 ] || G=0
say "T79f T79g failed with the setting off / once it is on, ms:$L"
check 79f "and so is one written just after a setting went off" [ $R = 1 ]
check 79g "control: each is failed once the setting is on" [ $G = 1 ]
for g in g1 g2; do
	for a in 10.0.0.79 10.0.0.80; do ip -n $g neigh del $a dev eth0; done
done
ip netns del xl
ip netns del xs
reset_state
resolve 10.0.0.1
sleep 0.3
say "after task X protected $(prot 10.0.0.1)"
