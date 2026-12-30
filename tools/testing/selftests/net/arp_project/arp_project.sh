#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# arp_project: keeping the gateways a host routes through from being taken
# over by ARP spoofing (Documentation/networking/arp_project.rst).
#
# arp_project_tests.sh builds a link of network namespaces on a bridge and
# plays the gateway, a second gateway port and the attacker against a
# host under test. It writes /sys/kernel/arp_project, which sets every
# namespace of the machine, and clears the protected and blocked
# addresses there, so run it on a test machine or in a VM, not on a host
# whose own gateway protection matters. The settings are put back to
# their defaults afterwards. V and T of tests.d/ also write the settings of
# the initial network namespace, and V adds a veth pair there for a while.
# All of it takes 40 to 60 minutes.
#
# ARPT="A B" runs only those of tests.d/ after the basic ones.

KSFT_SKIP=4
HERE=$(cd "$(dirname "$0")" && pwd)
AP=/sys/kernel/arp_project
NAMESPACES="v g1 g2 at gm gb fx fg fa gx sv sa sw1 sw2 sw3 nq nn qn
	ri1 ri2 ri3 rj1 rj2 rj3 tsp tsg vsp vsg xf xn xh xm xs xl $(seq -s ' ' -f 'xw%g' 30)"
FAILSLAB=/sys/kernel/debug/failslab

if [ "$(id -u)" != 0 ]; then
	echo "SKIP: needs root"
	exit $KSFT_SKIP
fi
if [ ! -d $AP ]; then
	echo "SKIP: this kernel has no arp_project"
	exit $KSFT_SKIP
fi
for t in ip nsenter nstat pgrep ping python3 setpriv sysctl taskset; do
	if ! command -v $t >/dev/null; then
		echo "SKIP: $t not found"
		exit $KSFT_SKIP
	fi
done
for n in $NAMESPACES; do
	if [ -e /run/netns/$n ]; then
		echo "SKIP: network namespace $n already exists"
		exit $KSFT_SKIP
	fi
done

cleanup() {
	local n

	for n in $NAMESPACES; do
		[ -e /run/netns/$n ] && ip netns del $n
	done
	[ -e $FAILSLAB/probability ] && echo 0 > $FAILSLAB/probability
	echo 1 > $AP/arp_project_enable
	echo 0 > $AP/print_arp_info
	echo 1 > $AP/ignore_gw_update_by_request
	echo 1 > $AP/ignore_gw_update_by_reply
	echo 0 > $AP/ignore_proxy_arp
	echo 1 > $AP/ignore_gw_redirect
	echo 0 > $AP/allow_gw_hwaddr_change
	echo 1 > $AP/allow_multi_gw_hwaddr
	echo 0 > $AP/attacker_timeout
	echo 1 > $AP/clear_attacker_hwaddr
	echo 1 > $AP/clear_gw_hwaddr
}
trap cleanup EXIT

# The bridge and the claimant's own address live in a namespace of their
# own, not in the caller's.
OUT=$(mktemp)
unshare -n bash "$HERE/arp_project_tests.sh" | tee "$OUT"
RESULT=$(grep '^=== result:' "$OUT")
rm -f "$OUT"

case "$RESULT" in
"=== result: "*" pass, 0 fail")
	exit 0 ;;
*)
	exit 1 ;;
esac
