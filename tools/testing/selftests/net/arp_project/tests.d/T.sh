# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=bash
# Task G of 4.4, first part (2026-12-29): T90 ignore_gw_update_by_* going
# back on, T91 and T92 a request held for proxy_delay that is counted and
# logged once whichever pass refuses it, T93 the time of the last request
# in a cleared record, T94 what a namespace flooding the log takes from
# the others, T95 who may write net.ipv4.arp_project.*. The checks marked
# control pass on the kernel with the defects too.
# Sourced by arp_project_tests.sh with ARPT=T.
SC=/proc/sys/net/ipv4/arp_project
TNS=$(ip netns exec v readlink /proc/self/ns/net | tr -dc 0-9)
t_cnt() { ip netns exec v nstat -asz "TcpExt$1" | awk -v c="TcpExt$1" '$1 == c {print $2}'; }
t_set() { ip netns exec v sh -c "echo $2 > $SC/$1"; }
t_lines() { klog | grep -c -- "$1"; }

# t_block MAC: at claims the gateway as MAC until v blocks it.
# allow_multi_gw_hwaddr must be off.
t_block() {
	local p rc
	setmac "$1"
	ip netns exec at $SEND answer eth0 10.0.0.1 60 >/dev/null &
	p=$!
	answer_ready
	resolve 10.0.0.1
	wait_for 30 blocked "$1"
	rc=$?
	stop $p
	[ $rc = 0 ] || echo "t_block: $1 not blocked"
	return $rc
}

# T90 an entry moved while ignore_gw_update_by_* was 0 does not stay when
# that goes back to 1.
# t_moved KIND MAC: send one packet as the gateway from MAC, prints the
# address the table has after it.
t_moved() {
	setmac "$2"
	if [ "$1" = reply ]; then
		ip netns exec at $SEND send eth0 reply "$2" 10.0.0.1 "$VMAC" 10.0.0.2 "$VMAC"
	else
		ip netns exec at $SEND send eth0 request "$2" 10.0.0.1 00:00:00:00:00:00 10.0.0.2 >/dev/null
	fi
	sleep 0.3
	neighmac 10.0.0.1
}
# g1 asks for v by itself five seconds after a ping, and that request would
# put the entry right
ip -n g1 neigh replace 10.0.0.2 lladdr "$VMAC" dev eth0 nud permanent
for k in reply request; do
	[ $k = reply ] && { n=90a; m=02:00:00:00:90:01; } || { n=90b; m=02:00:00:00:90:02; }
	clearlog
	reset_state
	resolve 10.0.0.1
	sleep 1.3	# past locktime
	t_set ignore_gw_update_by_$k 0
	M0=$(t_moved $k $m)
	t_set ignore_gw_update_by_$k 1
	sleep 1.6
	M1=$(neighmac 10.0.0.1)
	L=$(t_lines "gateway entry held $m while unguarded, dropped")
	ip netns exec v ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; R=$?
	say "T$n by_$k: table while 0 $M0, after 1 '$M1', dropped lines $L, ping rc=$R, then $(neighmac 10.0.0.1), protected $(prot 10.0.0.1)"
	check $n "an entry moved while ignore_gw_update_by_$k was 0 is dropped when it is 1 again" \
		bash -c "[ '$M0' = $m ] && [ '$M1' != $m ] && [ $L = 1 ] && [ $R = 0 ] && [ '$(neighmac 10.0.0.1)' = '$G1' ] && [ '$(prot 10.0.0.1)' = '$G1' ]"
done
clearlog
reset_state
resolve 10.0.0.1
sleep 1.3
m=02:00:00:00:90:03
echo 0 > $AP/ignore_gw_update_by_reply
M0=$(t_moved reply $m)
echo 1 > $AP/ignore_gw_update_by_reply
sleep 1.6
M1=$(neighmac 10.0.0.1)
say "T90c through sysfs: $M0, then '$M1'"
check 90c "the same through /sys/kernel/arp_project" \
	bash -c "[ '$M0' = $m ] && [ '$M1' != $m ]"

# with arp_project_enable off the entry is nobody's business, until it is on
reset_state
resolve 10.0.0.1
sleep 1.3
m=02:00:00:00:90:04
t_set arp_project_enable 0
t_set ignore_gw_update_by_reply 0
M0=$(t_moved reply $m)
t_set ignore_gw_update_by_reply 1
sleep 1.6
M1=$(neighmac 10.0.0.1)
t_set arp_project_enable 1
sleep 1.6
M2=$(neighmac 10.0.0.1)
say "T90d arp_project off: $M0, ignore 1 $M1, enable 1 '$M2'"
check 90d "control: with arp_project_enable off the entry stays, and goes when that is on" \
	bash -c "[ '$M0' = $m ] && [ '$M1' = $m ] && [ '$M2' != $m ]"
resolve 10.0.0.1
D0=$(t_cnt ArpGwEntryDropped)
for k in reply request; do t_set ignore_gw_update_by_$k 0; t_set ignore_gw_update_by_$k 1; done
sleep 1.6
D1=$(t_cnt ArpGwEntryDropped)
check 90e "control: an entry on the protected address stays" \
	test "$(neighmac 10.0.0.1)" = "$G1" -a "$D0" = "$D1"

ip -n g1 neigh del 10.0.0.2 dev eth0

# T91 requests let through when they came in and refused when they are
# answered, as arp_project_enable went on in between.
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
# t_late MAC: 16 proxied requests as the gateway with arp_project off, on
# again 0.3 s later. Prints how many were answered before and after that.
t_late() {
	setmac "$1"
	t_set arp_project_enable 0
	ip netns exec v sysctl -qw net.ipv4.neigh.eth0.proxy_delay=300
	python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
def enter(n):
    with open("/run/netns/" + n) as ns:
        os.setns(ns.fileno(), os.CLONE_NEWNET)
enter("v")
c = open("/proc/sys/net/ipv4/arp_project/arp_project_enable", "w")
enter("at")
s = send.sock("eth0")
s.settimeout(0.02)
me, z = send.mac(sys.argv[1]), bytes(6)
f = send.frame(send.BCAST, me, 1, me, send.ip("10.0.0.1"), z, send.ip("10.9.0.5"))
def replies(secs):
    n, end = 0, time.time() + secs
    while time.time() < end:
        try:
            p = send.parse(s.recv(2048))
        except OSError:
            continue
        n += bool(p and p["op"] == 2 and p["tha"] == me and p["spa"] == send.ip("10.9.0.5"))
    return n
for _ in range(16):
    s.send(f)
before = replies(0.3)
c.write("1")
c.close()
print(before, replies(4))' "$1"
	ip netns exec v sysctl -qw net.ipv4.neigh.eth0.proxy_delay="$D0"
}
R0=$(t_cnt ArpGwRefused)
read -r B N <<< "$(t_late 02:00:00:00:91:01)"
R=$(($(t_cnt ArpGwRefused) - R0))
say "T91a answered before $B, after $N; ArpGwRefused moved by $R"
check 91a "a request only refused when it is answered is counted then" \
	bash -c "[ ${N:-0} -ge 5 ] && [ $((R - N)) -ge -1 ] && [ $((R - N)) -le 1 ]"
reset_state
echo 0 > $AP/allow_multi_gw_hwaddr
A=02:00:00:00:91:02
t_block $A
R0=$(t_cnt ArpGwRefused); K0=$(t_cnt ArpGwBlocked)
read -r B N <<< "$(t_late $A)"
R=$(($(t_cnt ArpGwRefused) - R0)); K=$(($(t_cnt ArpGwBlocked) - K0))
say "T91b answered before $B, after $N; ArpGwRefused moved by $R, ArpGwBlocked by $K"
check 91b "the same for ArpGwBlocked" \
	bash -c "[ ${N:-0} -ge 5 ] && [ $((K - N)) -ge -1 ] && [ $((K - N)) -le 1 ] && [ $R = $K ]"

# T92 one held request is one line of each kind in the log.
sleep 5.5	# rate limit windows of their own
clearlog
t_set print_arp_info 1
ip netns exec at $SEND send eth0 request $A 10.0.0.1 00:00:00:00:00:00 10.9.0.5 --expect-reply 2 >/dev/null
R=$?
sleep 0.3
t_set print_arp_info 0
P=$(t_lines "received request on eth0 .* sender $A 10.0.0.1")
G=$(t_lines "gateway 10.0.0.1 on eth0, sender $A")
K=$(t_lines "$A was detected as an attacker!")
say "T92a answered rc=$R, print_arp_info lines $P, gateway lines $G, refusal lines $K"
check 92a "print_arp_info prints a request held for proxy_delay once" test "$R" = 0 -a "$P" = 1 -a "$G" = 1
check 92b "and its refusal is logged once" test "$R" = 0 -a "$K" = 1

reset_state
resolve 10.0.0.1
A=02:00:00:00:92:02; setmac $A
ip netns exec at $SEND answer eth0 10.0.0.1 60 --bcast-only >/dev/null &
AT=$!
answer_ready
resolve 10.0.0.1
wait_for 30 logged "$A never answered for the gateway, blocking nobody"
stop $AT
V=$(t_lines "$A never answered for the gateway, blocking nobody")
clearlog
ip netns exec at $SEND send eth0 request $A 10.0.0.1 00:00:00:00:00:00 10.9.0.5 --expect-reply 2 >/dev/null
R=$?
sleep 0.3
K=$(t_lines "$A stays refused for the gateway")
say "T92c verdict lines $V, answered rc=$R, stays refused lines $K"
check 92c "so is that of one refused by an earlier verdict" test "$V" = 1 -a "$R" = 0 -a "$K" = 1

# a request for the gateway from the address it is cached as, proxied on
# the same device
ip netns exec v sysctl -qw net.ipv4.conf.eth0.proxy_arp_pvlan=1
resolve 10.0.0.1
clearlog
python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
with open("/run/netns/at") as ns:
    os.setns(ns.fileno(), os.CLONE_NEWNET)
s = send.sock("eth0")
me, g1 = send.mac(sys.argv[1]), send.mac(sys.argv[2])
s.send(send.frame(send.BCAST, me, 1, g1, send.ip("10.0.0.77"), bytes(6), send.ip("10.0.0.1")))' $A "$G1"
sleep 1.5
K=$(t_lines "asked for the gateway it is cached as")
say "T92d lines about a request for the gateway $K"
check 92d "and the report of a request for the gateway" test "$K" = 1
ip netns exec v sysctl -qw net.ipv4.conf.eth0.proxy_arp_pvlan=0 net.ipv4.conf.eth0.proxy_arp=0 net.ipv4.ip_forward=0
ip -n v link del dm0

# T93 clear_gw_hwaddr also forgets that this host asked: an answer to a
# request from before it is not learnt. Without the clear in between it is.
# t_ask ORDER MAC: the gateway silent, ask for it and clear in that ORDER,
# then answer from MAC at once. Prints what is protected.
t_ask() {
	ip -n v neigh del 10.0.0.1 dev eth0 2>/dev/null
	python3 -I -c '
import os, subprocess, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
def enter(n):
    with open("/run/netns/" + n) as ns:
        os.setns(ns.fileno(), os.CLONE_NEWNET)
enter("v")
c = open("/proc/sys/net/ipv4/arp_project/clear_gw_hwaddr", "w")
enter("at")
s = send.sock("eth0")
s.settimeout(3)
me, v = send.mac(sys.argv[2]), send.mac(sys.argv[3])
gw = send.ip("10.0.0.1")
def clear():
    c.write("1")
    c.flush()
if sys.argv[1] == "clear-ask":
    clear()
p = subprocess.Popen(["ip", "netns", "exec", "v", "ping", "-c1", "-W1", "10.0.0.1"],
                     stdout=subprocess.DEVNULL)
while True:
    q = send.parse(s.recv(2048))
    if q and q["op"] == 1 and q["tpa"] == gw and q["dst"] == send.BCAST:
        break
if sys.argv[1] == "ask-clear":
    clear()
s.send(send.frame(v, me, 2, me, gw, v, send.ip("10.0.0.2")))
time.sleep(0.1)
print(open("/sys/kernel/arp_project/protected_gw_hwaddr").read())
p.wait()' "$1" "$2" "$VMAC" | awk '$2 == "10.0.0.1" {print $3}'
}
clearlog
reset_state
ip -n g1 link set eth0 arp off
A=02:00:00:00:93:01; setmac $A
P1=$(t_ask clear-ask $A)
echo 1 > $AP/clear_gw_hwaddr
sleep 1.2
P2=$(t_ask ask-clear $A)
ip -n g1 link set eth0 arp on
say "T93 asked after the clear: '$P1', before it: '$P2'"
check 93 "control: an answer to a request from before clear_gw_hwaddr is not learnt" \
	test "$P1" = $A -a -z "$P2"
reset_state
resolve 10.0.0.1

# T94 a namespace fills five places in the log, more than the total the
# others share, while v is attacked: v still logs that a verification
# opened and that an entry was thrown out.
clearlog
echo 0 > $AP/allow_multi_gw_hwaddr
ip netns add tsp
ip netns add tsg
ip link add sp0 netns tsp type veth peer name sg0 netns tsg
ip -n tsg link set sg0 address 02:00:00:00:05:01
ip -n tsg addr add 10.50.0.1/24 dev sg0
ip -n tsg link set sg0 up
ip -n tsp addr add 10.50.0.2/24 dev sp0
ip -n tsp link set sp0 up
ip -n tsp route add 192.168.1.0/24 via 10.50.0.1
sleep 1.5
ip netns exec tsp ping -c1 -W1 10.50.0.1 >/dev/null
SPNS=$(ip netns exec tsp readlink /proc/self/ns/net | tr -dc 0-9)
sleep 6
clearlog
python3 -I -c '
import os, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
def enter(n):
    with open("/run/netns/" + n) as ns:
        os.setns(ns.fileno(), os.CLONE_NEWNET)
enter("tsp")
me = send.mac(sys.argv[1])
c = [open("/proc/sys/net/ipv4/arp_project/" + n, "w")
     for n in ("ignore_gw_redirect", "attacker_timeout", "clear_attacker_hwaddr")]
enter("tsg")
s = send.sock("sg0")
g, x = send.mac("02:00:00:00:05:01"), send.mac("02:00:00:00:05:66")
gw, ip = send.ip("10.50.0.1"), send.ip("10.50.0.2")
i = 0
while not os.path.exists("/tmp/t94.stop"):
    i ^= 1
    for f, val in zip(c, (str(i), "600", "1")):
        f.seek(0)
        f.write(val)
        f.flush()
    s.send(send.frame(me, x, 2, x, gw, me, ip))
    s.send(send.frame(me, x, 1, g, send.ip("10.50.0.77"), bytes(6), gw))
    time.sleep(0.005)' "$(ip -n tsp -br link show sp0 | awk '{print $3}')" &
SPAM=$!
sleep 6
O94=0; H94=0
for i in 1 2 3; do
	X=02:00:00:00:94:0$i
	t_block $X
	[ "$(t_lines "$X is claiming the gateway, probing both (eth0, gateway 10.0.0.1) in namespace $TNS")" = 1 ] && O94=$((O94 + 1))
done
# as in T90, or a request of g1's own puts the entry right before
# arp_project_enable is back on, and there is nothing to throw out
ip -n g1 neigh replace 10.0.0.2 lladdr "$VMAC" dev eth0 nud permanent
for i in 4 5 6; do
	X=02:00:00:00:94:0$i
	resolve 10.0.0.1
	sleep 1.2
	t_set arp_project_enable 0
	M=$(t_moved reply $X)
	t_set arp_project_enable 1
	sleep 1.4
	[ "$M" = $X ] || say "T94 entry on '$M', not moved to $X"
	[ "$M" = $X ] && [ "$(t_lines "gateway entry held $X while unguarded, dropped (eth0, gateway 10.0.0.1) in namespace $TNS")" = 1 ] && H94=$((H94 + 1))
done
ip -n g1 neigh del 10.0.0.2 dev eth0
N94=$(t_lines "in namespace $SPNS")
touch /tmp/t94.stop
wait $SPAM
rm -f /tmp/t94.stop
say "T94 lines about the flooding namespace $N94; verifications logged as opened $O94 of 3, entries logged as dropped $H94 of 3"
check 94a "that a verification opened is logged while another namespace floods the log" \
	test "$N94" -ge 100 -a $O94 = 3
check 94b "and that an entry was thrown out" test "$N94" -ge 100 -a $H94 = 3
ip netns del tsp
ip netns del tsg

# T94c 60 claimants, each opening a verification with one answer to one
# request of v: the line stays within the budget of its place
reset_state
resolve 10.0.0.1
sleep 6
clearlog
T0=$(date +%s)
python3 -I -c '
import os, subprocess, sys, time
sys.path.insert(0, os.environ["ARPT_DIR"])
import send
with open("/run/netns/at") as ns:
    os.setns(ns.fileno(), os.CLONE_NEWNET)
s = send.sock("eth0")
s.settimeout(3)
v, gw, ip = send.mac(sys.argv[1]), send.ip("10.0.0.1"), send.ip("10.0.0.2")
subprocess.run(["ip", "-n", "v", "neigh", "del", "10.0.0.1", "dev", "eth0"])
p = subprocess.Popen(["ip", "netns", "exec", "v", "ping", "-c1", "-W1", "10.0.0.1"],
                     stdout=subprocess.DEVNULL)
while True:
    q = send.parse(s.recv(2048))
    if q and q["op"] == 1 and q["tpa"] == gw and q["dst"] == send.BCAST:
        break
for i in range(60):
    x = send.mac("02:00:00:94:01:%02x" % i)
    s.send(send.frame(v, x, 2, x, gw, v, ip))
p.wait()' "$VMAC"
sleep 1
N=$(t_lines "is claiming the gateway, probing both")
MAX=$(((($(date +%s) - T0) / 5 + 2) * 10))
say "T94c lines $N, at most $MAX"
check 94c "control: the lines about opened verifications stay within a budget" \
	test "$N" -ge 5 -a "$N" -le $MAX
sleep 5
reset_state
resolve 10.0.0.1

# T95 who may write net.ipv4.arp_project.*
clearlog
TF="arp_project_enable print_arp_info ignore_gw_update_by_request
ignore_gw_update_by_reply ignore_proxy_arp ignore_gw_redirect
allow_gw_hwaddr_change allow_multi_gw_hwaddr"
cat > /tmp/t95.sh <<'EOF'
# t95.sh w|r: try every file, print how many went through, how many were
# refused with EPERM and how many with EACCES. What it wrote it puts back.
D=/proc/sys/net/ipv4/arp_project
ok=0; perm=0; acc=0; odd=
t() {
	if e=$( { "$@"; } 2>&1 >/dev/null ); then ok=$((ok + 1)); return 0; fi
	case $e in
	*"not permitted"*) perm=$((perm + 1)) ;;
	*"ermission denied"*) acc=$((acc + 1)) ;;
	*) odd="$odd $e" ;;
	esac
	return 1
}
w() { echo "$2" > $D/$1; }
for f in $TF attacker_timeout; do
	if [ "$1" = r ]; then t cat $D/$f; continue; fi
	v=$(cat $D/$f)
	[ $f = attacker_timeout ] && n=77 || n=$((1 - v))
	t w $f $n && { [ "$(cat $D/$f)" = $n ] || odd="$odd $f-kept"; w $f "$v"; }
	[ "$(cat $D/$f)" = "$v" ] || odd="$odd $f-changed"
done
[ "$1" = r ] || for f in clear_gw_hwaddr clear_attacker_hwaddr; do t w $f 1; done
echo "$ok $perm $acc$odd"
EOF
export TF
NOCAP="setpriv --bounding-set=-net_admin --inh-caps=-net_admin"
USER1="setpriv --reuid 1000 --regid 1000 --clear-groups"
t95() { # t95 N DESC WANT COMMAND...
	local n=$1 d=$2 want=$3 got; shift 3
	got=$("$@" 2>&1 | tail -1)
	say "T$n '$got', want '$want' (through, EPERM, EACCES)"
	check "$n" "$d" test "$got" = "$want"
}
sleep 5.5
clearlog
t95 95a "uid 0 without CAP_NET_ADMIN writes none of init_net's sysctls" "0 11 0" \
	in_init_net $NOCAP bash /tmp/t95.sh w
L=$(klog | grep -cE 'in namespace')
check 95b "and nothing is logged for it" test "$L" = 0
t95 95c "nor those of another namespace it is in" "0 11 0" \
	ip netns exec v $NOCAP bash /tmp/t95.sh w
if in_init_net unshare -Ur true 2>/dev/null; then
	t95 95d "nor does the host's uid 0 in a user namespace write init_net's" "0 11 0" \
		in_init_net unshare -Ur bash /tmp/t95.sh w
else
	say "T95d skipped: no user namespaces"
fi
t95 95e "control: reading them needs nothing, uid 0 without CAP_NET_ADMIN" "9 0 0" \
	in_init_net $NOCAP bash /tmp/t95.sh r
t95 95f "control: nor for a user" "9 0 0" in_init_net $USER1 bash /tmp/t95.sh r
t95 95g "control: a user writes none" "0 0 11" in_init_net $USER1 bash /tmp/t95.sh w
t95 95h "control: root writes init_net's" "11 0 0" in_init_net bash /tmp/t95.sh w
t95 95i "control: root writes those of another namespace" "11 0 0" \
	ip netns exec v bash /tmp/t95.sh w
t95 95j "control: a user with CAP_NET_ADMIN writes init_net's" "11 0 0" \
	in_init_net $USER1 --inh-caps=+net_admin --ambient-caps=+net_admin bash /tmp/t95.sh w
# some distributions leave a user without capabilities there
if $USER1 unshare -Urn ip link set lo up 2>/dev/null; then
	t95 95k "control: a user's root in namespaces of its own writes its own" "11 0 0" \
		$USER1 unshare -Urn bash /tmp/t95.sh w
else
	say "T95k skipped: a user gets no CAP_NET_ADMIN in namespaces of its own"
fi
# a container runtime writes the sysctls asked for before it drops what the
# container is not to have
t95 95l "a runtime sets those of a new namespace, what it starts without the capability does not" "1 0 11 0" \
	unshare -n bash -c "echo 44 > $SC/attacker_timeout && echo \$(grep -c 44 $SC/attacker_timeout) \$($NOCAP bash /tmp/t95.sh w)"
E95=$(ls /usr/lib/systemd/systemd-sysctl /lib/systemd/systemd-sysctl 2>/dev/null | head -1)
if [ -n "$E95" ]; then
V0=$(in_init_net cat $SC/attacker_timeout)
printf 'net.ipv4.arp_project.attacker_timeout = 55\nnet.ipv4.arp_project.ignore_gw_redirect = 0\n' > /tmp/t95.conf
in_init_net $E95 /tmp/t95.conf; R=$?
V1="$(in_init_net cat $SC/attacker_timeout) $(in_init_net cat $SC/ignore_gw_redirect)"
in_init_net sysctl -qw net.ipv4.arp_project.attacker_timeout="$V0" net.ipv4.arp_project.ignore_gw_redirect=1; R2=$?
say "T95m $E95 rc=$R set '$V1', sysctl -w rc=$R2 set '$(in_init_net cat $SC/attacker_timeout) $(in_init_net cat $SC/ignore_gw_redirect)'"
check 95m "control: systemd-sysctl and sysctl -w set them" \
	test "$R" = 0 -a "$V1" = "55 0" -a "$R2" = 0 -a "$(in_init_net cat $SC/ignore_gw_redirect)" = 1
else
	say "T95m skipped: no systemd-sysctl"
fi
W=$(sed -n 's/.*sysctl\.net\.ipv4\.arp_project\.attacker_timeout=\([0-9]*\).*/\1/p' /proc/cmdline)
# the line is from the boot, which a full log has dropped
if [ -n "$W" ] && dmesg | grep -q 'Linux version'; then
	check 95n "control: so does sysctl. on the kernel command line" \
		bash -c "dmesg | grep -q 'attacker_timeout: $W seconds in namespace'"
fi

clearlog
reset_state
resolve 10.0.0.1
sleep 0.3
say "after task T protected $(prot 10.0.0.1), table $(neighmac 10.0.0.1), v's settings $(ip netns exec v sh -c "cat $SC/[ap]*[!s] $SC/ignore*" 2>/dev/null | tr '\n' ' ')"
