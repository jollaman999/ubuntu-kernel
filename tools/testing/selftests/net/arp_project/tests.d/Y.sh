# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task D of 4.4 (2026-12-29): a proxied request held for proxy_delay counts
# once in the ArpGw* counters, a sysctl write that carries no value does
# nothing, and /sys/kernel/arp_project asks for CAP_NET_ADMIN. The checks
# marked control pass on the kernel with the defects too. Sourced by
# arp_project_tests.sh with ARPT=Y.
SC=/proc/sys/net/ipv4/arp_project
NOCAP="setpriv --bounding-set=-net_admin --inh-caps=-net_admin"
y_cnt() { ip netns exec v nstat -asz "TcpExt$1" | awk -v c="TcpExt$1" '$1 == c {print $2}'; }

# y_write FILE DATA [POS]: one write() of DATA (may be empty) from v at
# offset POS. Prints what write() returned.
y_write() {
	ip netns exec v python3 -I -c '
import os, sys
fd = os.open(sys.argv[1], os.O_WRONLY)
try:
    if len(sys.argv) > 3:
        print(os.pwrite(fd, sys.argv[2].encode(), int(sys.argv[3])))
    else:
        print(os.write(fd, sys.argv[2].encode()))
except OSError as e:
    print("errno", e.errno)' "$@"
}

# y_block MAC: get MAC blocked on v by answering for the gateway.
y_block() {
	local p
	setmac "$1"
	ip netns exec at $SEND answer eth0 10.0.0.1 60 10.0.0.2 >/dev/null &
	p=$!
	answer_ready
	resolve 10.0.0.1
	wait_for 30 blocked "$1"
	stop $p
}

# T80 one refused request for a proxied address counts once, whether it is
# answered at once or held for proxy_delay, and it is answered either way.
clearlog
reset_state
resolve 10.0.0.1
ip netns exec v sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.eth0.proxy_arp=1
ip -n v link add dm0 type veth peer name dm1
ip -n v link set dm1 up
ip -n v link set dm0 up
ip -n v addr add 10.9.0.1/24 dev dm0
sleep 0.5
D0=$(ip netns exec v sysctl -n net.ipv4.neigh.eth0.proxy_delay)
# y_claim MAC: one request as the gateway from MAC for a proxied address.
# Prints the exit code of the wait for the answer and what the counters
# moved by, Refused then Blocked.
y_claim() {
	local r0 b0 rc
	r0=$(y_cnt ArpGwRefused); b0=$(y_cnt ArpGwBlocked)
	ip netns exec at $SEND send eth0 request "$1" 10.0.0.1 00:00:00:00:00:00 10.9.0.5 --expect-reply 2 >/dev/null
	rc=$?
	sleep 0.5
	echo "$rc $(($(y_cnt ArpGwRefused) - r0)) $(($(y_cnt ArpGwBlocked) - b0))"
}
A=02:00:00:00:00:80; setmac $A
C1=$(y_claim $A)
ip netns exec v sysctl -qw net.ipv4.neigh.eth0.proxy_delay=0
C0=$(y_claim $A)
ip netns exec v sysctl -qw net.ipv4.neigh.eth0.proxy_delay="$D0"
say "T80 proxy_delay=$D0: '$C1', =0: '$C0' (answered rc, Refused, Blocked)"
check 80 "a refused request held for proxy_delay counts once and is answered" test "$C1" = "0 1 0"
check 80a "control: the same with proxy_delay 0" test "$C0" = "0 1 0"
echo 0 > $AP/allow_multi_gw_hwaddr
A=02:00:00:00:00:81
y_block $A
BL=$(grep -c "$A" $AP/detected_attacker_hwaddr)
C1=$(y_claim $A)
say "T80b blocked $BL, claim '$C1'"
check 80b "one from a blocked address counts once in ArpGwBlocked too" \
	test "$BL" = 1 -a "$C1" = "0 1 1"
ip netns exec v sysctl -qw net.ipv4.conf.eth0.proxy_arp=0 net.ipv4.ip_forward=0
ip -n v link del dm0

# T81 a write to clear_gw_hwaddr or clear_attacker_hwaddr that carries no
# value, empty or past the start of the file, clears and logs nothing.
clearlog
P0=$(prot 10.0.0.1)
W1=$(y_write $SC/clear_gw_hwaddr "")
P1=$(prot 10.0.0.1)
resolve 10.0.0.1
W2=$(y_write $SC/clear_gw_hwaddr 1 1)
P2=$(prot 10.0.0.1)
resolve 10.0.0.1
W3=$(y_write $SC/clear_attacker_hwaddr "")
B1=$(grep -c "$A" $AP/detected_attacker_hwaddr)
W4=$(y_write $SC/clear_attacker_hwaddr 1 1)
B2=$(grep -c "$A" $AP/detected_attacker_hwaddr)
L=$(klog | grep -c 'are cleared in namespace')
say "T81 protected '$P0', empty write $W1 -> '$P1', at offset 1 $W2 -> '$P2'; blocked empty $W3 -> $B1, offset 1 $W4 -> $B2; log lines $L"
check 81a "an empty or offset write to clear_gw_hwaddr keeps the protected address" \
	test "$P0" = "$G1" -a "$P1" = "$G1" -a "$P2" = "$G1"
check 81b "an empty or offset write to clear_attacker_hwaddr keeps the block" \
	test "$B1" = 1 -a "$B2" = 1
check 81c "neither logs a clear" test "$L" = 0
clearlog
W0=$(y_write $SC/clear_gw_hwaddr 0)
W1=$(y_write $SC/clear_gw_hwaddr 1)
P1=$(prot 10.0.0.1)
W2=$(y_write $SC/clear_attacker_hwaddr 1)
B1=$(grep -c "$A" $AP/detected_attacker_hwaddr)
L=$(klog | grep -c 'are cleared in namespace')
say "T81d write 0: $W0, write 1: $W1 -> '$P1', $W2 -> blocked $B1, log lines $L"
check 81d "control: 1 still clears and logs, 0 is still refused" \
	test "$W0" = "errno 22" -a "$W1" = 1 -a -z "$P1" -a "$W2" = 1 -a "$B1" = 0 -a "$L" = 2
resolve 10.0.0.1

# T82 the same for attacker_timeout: the clocks of the blocked addresses
# are not started again and nothing is logged. The flags keep their value.
# y_clock MAC: set attacker_timeout to 6, look for MAC on the block list
# after 4 s, make both writes, look again after 8 s: past the 6 s from the
# first write, short of the 6 s from the ignored ones. One process does it
# all and times it, so that a slow machine is noticed instead of taken for
# an entry that ran out. Prints what the ignored writes returned, whether
# MAC was there each time, and ok, or late when a look came too close to
# the time the entry may run out to tell anything.
y_clock() {
	ip netns exec v python3 -I -c '
import os, sys, time
path, addr = sys.argv[1:]
now = time.monotonic
def look(at):
    time.sleep(max(0, at - now()))
    begin = now()
    with open("/proc/net/arp_project/detected_attacker") as f:
        found = int(addr in f.read())
    return begin, found, now()
fd = os.open(path, os.O_WRONLY)
set0 = now()
os.pwrite(fd, b"6", 0)
set1 = now()
_, first, end1 = look(set1 + 4)
ign0 = now()
w1 = os.pwrite(fd, b"", 0)
w2 = os.pwrite(fd, b"9", 1)
begin2, second, end2 = look(set1 + 8)
ok = end1 < set0 + 5.5 and begin2 > set1 + 6.5 and end2 < ign0 + 5.5
print(w1, w2, first, second, "ok" if ok else "late")' "$SC/attacker_timeout" "$1"
}
T0=$(ip netns exec v cat $SC/attacker_timeout)
W1=; W2=; B1=; B2=; M=
for i in 1 2 3 4 5; do
	ip netns exec v sysctl -qw net.ipv4.arp_project.attacker_timeout=0
	# or the address stays refused from the last time and is not blocked
	[ $i = 1 ] || { echo 1 > $AP/clear_gw_hwaddr; resolve 10.0.0.1; }
	y_block $A
	# there is nothing to time without a block, which takes the answer of
	# at to a broadcast of v
	grep -q "$A" $AP/detected_attacker_hwaddr || { say "T82 try $i: $A was not blocked, again"; continue; }
	clearlog
	read -r W1 W2 B1 B2 M <<< "$(y_clock $A)"
	[ "$M" = ok ] && break
	say "T82 try $i: '$W1 $W2 $B1 $B2 $M', again"
done
V1=$(ip netns exec v cat $SC/attacker_timeout)
# the write that set it logs one line
L=$(($(klog | grep -c 'attacker_timeout: .* seconds in namespace') - 1))
F0=$(ip netns exec v cat $SC/allow_multi_gw_hwaddr)
W3=$(y_write $SC/allow_multi_gw_hwaddr "")
W4=$(y_write $SC/allow_multi_gw_hwaddr $((1 - F0)) 1)
F1=$(ip netns exec v cat $SC/allow_multi_gw_hwaddr)
say "T82 writes $W1 $W2, value $V1, log lines $L, blocked at 4 s $B1, at 8 s $B2, $M; flag $F0, writes $W3 $W4 -> $F1"
check 82a "an empty or offset write to attacker_timeout does not start the clocks again" \
	test "$M" = ok -a "$B1" = 1 -a "$B2" = 0 -a "$V1" = 6
check 82b "and logs nothing" test "$L" = 0
check 82c "control: a flag keeps its value over the same writes" test "$F0" = "$F1"
clearlog
W1=$(y_write $SC/attacker_timeout 7)
V1=$(ip netns exec v cat $SC/attacker_timeout)
W2=$(y_write $SC/attacker_timeout 4294967295)
V2=$(ip netns exec v cat $SC/attacker_timeout)
W3=$(y_write $SC/allow_multi_gw_hwaddr $((1 - F0)))
F1=$(ip netns exec v cat $SC/allow_multi_gw_hwaddr)
W4=$(y_write $SC/allow_multi_gw_hwaddr -1)
F2=$(ip netns exec v cat $SC/allow_multi_gw_hwaddr)
L=$(klog | grep -c 'attacker_timeout: 7 seconds in namespace')
say "T82d 7: $W1 -> $V1, 4294967295: $W2 -> $V2, flag $((1 - F0)): $W3 -> $F1, -1: $W4 -> $F2, log lines $L"
check 82d "control: values in range are still taken, the rest refused" \
	test "$W1" = 1 -a "$V1" = 7 -a "$W2" = "errno 22" -a "$V2" = 7 -a "$W3" = 1 -a "$F1" = $((1 - F0)) -a "$W4" = "errno 22" -a "$F2" = "$F1" -a "$L" = 1
# T82e the second write on one descriptor is past the start of the file and
# is ignored: what was set or learnt between the two writes stays.
# y_twice FILE DATA CMD: write DATA, run CMD, write DATA again on the same
# descriptor. Prints what both writes returned.
y_twice() {
	ip netns exec v python3 -I -c '
import os, subprocess, sys
fd = os.open(sys.argv[1], os.O_WRONLY)
a = os.write(fd, sys.argv[2].encode())
subprocess.run(sys.argv[3], shell=True, stdout=subprocess.DEVNULL)
print(a, os.write(fd, sys.argv[2].encode()))' "$@"
}
reset_state
resolve 10.0.0.1
clearlog
W1=$(y_twice $SC/clear_gw_hwaddr 1 "ping -c1 -W1 10.0.0.1")
P1=$(prot 10.0.0.1)
W2=$(y_twice $SC/attacker_timeout 50 "echo 60 > $SC/attacker_timeout")
V1=$(ip netns exec v cat $SC/attacker_timeout)
W3=$(y_twice $SC/ignore_gw_redirect 0 "echo 1 > $SC/ignore_gw_redirect")
F1=$(ip netns exec v cat $SC/ignore_gw_redirect)
LC=$(klog | grep -c 'gateway addresses are cleared in namespace')
LT=$(klog | grep -c 'attacker_timeout: .* seconds in namespace')
say "T82e clear_gw_hwaddr $W1 -> '$P1' ($LC lines), attacker_timeout $W2 -> $V1 ($LT lines), flag $W3 -> $F1"
check 82e "the second write on one descriptor changes and logs nothing" \
	test "$W1" = "1 1" -a "$P1" = "$G1" -a "$LC" = 1 -a "$W2" = "2 2" -a "$V1" = 60 -a "$LT" = 2 -a "$W3" = "1 1" -a "$F1" = 1

# T82f ignored writes running beside a real one do not put the value from
# before it back. Prints how many of N values set were gone 1 ms later.
y_race() { # y_race FILE VALUE VALUE N
	ip netns exec v python3 -I -c '
import os, signal, sys, time
path, vals, n = sys.argv[1], sys.argv[2:4], int(sys.argv[4])
kids = []
for _ in range(3):
    pid = os.fork()
    if not pid:
        fd = os.open(path, os.O_WRONLY)
        end = time.time() + 60
        while time.time() < end:
            os.pwrite(fd, vals[0].encode(), 1)
        os._exit(0)
    kids.append(pid)
time.sleep(0.2)
lost = 0
for i in range(n):
    v = vals[i % 2]
    with open(path, "w") as f:
        f.write(v)
    time.sleep(0.001)
    with open(path) as f:
        lost += f.read().strip() != v
for pid in kids:
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
print(lost)' "$@"
}
clearlog
R1=$(y_race $SC/ignore_gw_redirect 0 1 1000)
R2=$(y_race $SC/attacker_timeout 100 200 1000)
clearlog
say "T82f values put back: flag $R1 of 1000, attacker_timeout $R2 of 1000"
check 82f "an ignored write does not put back a flag another write changed" test "$R1" = 0
check 82g "nor attacker_timeout" test "$R2" = 0
ip netns exec v sysctl -qw net.ipv4.arp_project.ignore_gw_redirect="$(cat $AP/ignore_gw_redirect)"
ip netns exec v sysctl -qw net.ipv4.arp_project.attacker_timeout="$T0"
reset_state
resolve 10.0.0.1

# T83 uid 0 without CAP_NET_ADMIN writes nothing in /sys/kernel/arp_project
# and does not read the three lists; the rest reads as its mode says.
clearlog
FLAGS="arp_project_enable print_arp_info ignore_gw_update_by_request
ignore_gw_update_by_reply ignore_proxy_arp ignore_gw_redirect
allow_gw_hwaddr_change allow_multi_gw_hwaddr"
LISTS="protected_gw_hwaddr alt_gw_hwaddr detected_attacker_hwaddr"
CLEARS="clear_gw_hwaddr clear_attacker_hwaddr"
INFO="how_to_use how_to_use_ko arp_project_version"
say "T83 $($NOCAP sh -c 'id -u; grep CapEff /proc/self/status' | tr '\n' ' ')"
y_vals() { for f in $FLAGS attacker_timeout; do echo "$f $(cat $AP/$f)"; done; }
y_vals > /tmp/y83.before
NW=0; NR=0; NI=0
for f in $FLAGS attacker_timeout $CLEARS; do
	case $f in
	attacker_timeout) v=77 ;;
	clear_*) v=1 ;;
	*) v=$((1 - $(cat $AP/$f))) ;;
	esac
	$NOCAP bash -c "echo $v > $AP/$f" 2>/tmp/y83.err
	grep -q 'Operation not permitted' /tmp/y83.err && NW=$((NW + 1)) || say "T83 write $f: '$(cat /tmp/y83.err)'"
done
y_vals > /tmp/y83.after
P=$(prot 10.0.0.1)
L=$(klog | grep -cE ': (Enabled|Disabled)$| are cleared\.$|: 77 seconds$')
while read -r f v; do echo "$v" > $AP/$f; done < /tmp/y83.before
resolve 10.0.0.1
for f in $LISTS; do
	$NOCAP cat $AP/$f 2>&1 >/dev/null | grep -q 'Operation not permitted' && NR=$((NR + 1)) || say "T83 read $f went through"
done
for f in $FLAGS attacker_timeout $INFO; do
	$NOCAP cat $AP/$f >/dev/null 2>&1 && NI=$((NI + 1)) || say "T83 read $f failed"
done
say "T83 writes refused $NW of 11, lists refused $NR of 3, other reads $NI of 12, protected '$P', log lines $L"
check 83a "without CAP_NET_ADMIN uid 0 writes none of the sysfs files" \
	bash -c "[ $NW = 11 ] && [ '$P' = '$G1' ] && [ $L = 0 ] && cmp -s /tmp/y83.before /tmp/y83.after"
check 83b "nor reads the three lists" test "$NR" = 3
check 83c "control: values, version and manual still read" test "$NI" = 12

# T84 root with CAP_NET_ADMIN keeps every use it had.
clearlog
NW=0; NR=0
for f in $FLAGS; do
	v=$(cat $AP/$f)
	echo $((1 - v)) > $AP/$f && [ "$(cat $AP/$f)" = $((1 - v)) ] && echo "$v" > $AP/$f &&
		[ "$(cat $AP/$f)" = "$v" ] && NW=$((NW + 1))
done
v=$(cat $AP/attacker_timeout)
echo 77 > $AP/attacker_timeout && [ "$(cat $AP/attacker_timeout)" = 77 ] && echo "$v" > $AP/attacker_timeout && NW=$((NW + 1))
resolve 10.0.0.1
P0=$(prot 10.0.0.1)
for f in $LISTS; do cat $AP/$f >/dev/null && NR=$((NR + 1)); done
for f in $CLEARS; do echo 1 > $AP/$f && NW=$((NW + 1)); done
P1=$(prot 10.0.0.1)
E=$(bash -c "echo 2 > $AP/arp_project_enable" 2>&1)
say "T84 writes $NW of 11, lists $NR of 3, protected '$P0' -> '$P1', bad value: $E"
check 84 "control: root with CAP_NET_ADMIN writes and reads them all" \
	bash -c "[ $NW = 11 ] && [ $NR = 3 ] && [ '$P0' = '$G1' ] && [ -z '$P1' ] && echo '$E' | grep -q 'Invalid argument'"
reset_state
resolve 10.0.0.1
sleep 0.3
say "after task Y protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1)"
