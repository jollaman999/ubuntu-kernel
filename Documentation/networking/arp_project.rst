.. SPDX-License-Identifier: GPL-2.0

============
arp_project
============

Keeps the gateways of a machine's routes from being pointed at somebody
else's hardware address.

Carried from jolla-kernel_bullhead and jolla-kernel_joan, where it
shipped on 3.10 and 4.4, and reworked so that a permanent block cannot
be turned against the gateway itself.

What it is for
==============

ARP asks the link "who has this address?" and whoever owns it answers
"I do, here is my hardware address". Nothing checks the answer.

So anything on the link that answers for the gateway, first or more
often than the gateway does, gets the ARP table pointed at itself, and
everything leaving the machine goes through it.

arp_project pins the gateway's hardware address and refuses attempts to
move it.

How it works
============

The whole path, in order. Each step has a section of its own below.

1. **The gateways come from the routing table.** When a nexthop joins
   or leaves a device, the FIB calls ``arp_gw_routes_changed()``, and
   ``ARP_GW_SYNC_DELAY`` later ``arp_gw_sync_work()`` walks the routes
   under RTNL and makes a record for every IPv4 gateway of the device.
   Changes that come in the meantime join that one walk. Records are
   made nowhere else. See `Limits`_ for which gateways, how many and how
   soon.

2. **The first address is learnt from this host's own question.** A
   record starts with nothing protected, and whatever the ARP table held
   for the gateway is failed when the record is made, a permanent, noarp
   or ``extern_valid`` entry aside. ``arp_gw_claim()`` fills it from the
   reply to this host's request for the gateway, or from a permanent or
   noarp entry the administrator set. Once the record is there no frame
   claiming the gateway reaches the ARP table until then.

3. **Every ARP packet from a gateway is judged first.** ``arp_process()``
   calls ``arp_gw_check()`` before it touches the ARP table. The
   protected address passes. A blocked sender is refused, and so is
   every other claim unless it answers this host's own broadcast for the
   gateway. A refused packet is still handled, so a request for this
   host gets its answer; only the ARP table is held back. See
   `How a packet is handled`_.

4. **That one kind of claim is verified.** Unicast probes go to the
   protected address and to the claimant, three rounds a second apart.
   ``arp_gw_verify_work()``, one per network namespace, runs the rounds
   on time and reads the verdict. See `Verification`_.

5. **The verdict is applied.** ``arp_gw_apply_verdict()`` accepts
   another port or refuses it when there is no room left, blocks the
   claimant, takes or refuses a replacement, or blocks nobody, and logs
   which.

6. **Blocks last until they are cleared or time out.** Blocked addresses
   go to the block list of the network namespace, which
   ``arp_is_attacker()`` checks in step 3. A protected address is never
   refused for being on it. The ``clear_*`` files in `sysfs`_ undo a
   block or a learnt address.

How a packet is handled
=======================

``arp_gw_check()`` in ``net/ipv4/arp.c`` runs ahead of every path that
can change the ARP table. Refusing a packet there keeps it off the ARP
table and does nothing more: the packet is still handled, and a request
for this host is answered, because a gateway that gets no answer can no
longer reach this host. That holds while ``ignore_gw_update_by_request``
and ``ignore_gw_update_by_reply`` are set, see `Switches`_::

  1) find the record of the gateway this packet
     claims to be                                   arp_gw_find()
  2) is there one?
       no  -> pass it on, done
  3) is the sender hardware address blocked?
       yes, and not protected -> refuse it, done
       yes, but protected     -> unblock it, go on
  4) judge it in arp_gw_claim()

``arp_gw_claim()``::

  nothing protected yet
     ARP table holds a permanent or noarp
     gateway entry                            -> protect that
     a reply to this host's request for the
     gateway, addressed to this host, within
     ARP_PROBE_WINDOW or the device's
     retrans_time, whichever is longer,
     from a unicast address                   -> protect its sender
     the same, but its link source is not its
     sender, or its target hardware address
     is not this host's                       -> refuse it, logged
     anything else                            -> refuse it quietly

  sender hardware address == protected?
     yes -> the gateway itself, pass it on

  sender hardware address accepted as another port of the gateway?
     a reply this host asked for   -> pass it on
     a reply nobody asked for, from the
     port's own link source        -> drop it from the accepted ports,
                                      leave the ARP table as it is
     a reply nobody asked for, from
     another link source           -> refuse it, the port stays
     a request                     -> answer it, keep the table as it is

  somebody else is claiming the gateway
     a reply to a broadcast request this host sent for the gateway,
     addressed to this host, within ARP_PROBE_WINDOW
                                   -> verify, and keep the ARP table
                                      out of it meanwhile
     anything else                 -> refuse it, nothing is probed

A reply nobody asked for is what a spoofing tool sends by default, and a
verification opened by one used to be how a live attacker proved itself
another port of the gateway. Now an attacker has to answer the moment
this host asks the whole link, which it only does to resolve the
gateway from scratch; refreshing an entry asks the address the table
already holds, and nobody else sees that. A port that got in that way
and then sprays replies is dropped on the first one, and a request
never moves the table to a port other than the protected one. Dropping
the port leaves the gateway's ARP entry alone. The reply that got it
dropped carries nothing but a source address anybody can write into a
frame, and failing the entry on it would let one forged reply throw out
a real port's entry and send this host back to broadcasting, which is
the race to answer first all over again. A real port proves itself
again on the next broadcast.

On Ethernet a packet only counts as coming from its sender hardware
address when the frame's link source is that same address. A frame that
says otherwise may not be the port's at all, so an unasked reply like
that does not cost the port its place; anybody on the link could send
one to throw a real port out. It is refused all the same, so whoever
sends it cannot hold the table on the port's address. The same rule
keeps such a frame from setting the first protected address, opening a
verification or counting as an answer to a probe.

When nothing is protected yet, the first address is taken from the
reply itself: on the reply that first resolves the gateway the neighbour
entry is still incomplete, so protection read off the table would only
appear on some later packet. Only that one reply can set it. Any
station can send a broadcast reply, a gratuitous one or a request from
the gateway's address before the gateway is first resolved, and taking
the address from it would protect the sender's and make the real
gateway the claimant. Until the address is set those frames are refused
without a log line, since the gateway itself may well ask for this host
before this host asks for it; it is answered, and the table learns the
gateway when this host asks. A unicast address here is one a station
can have: not all zeros and, on Ethernet, not multicast.

This host often asks before the record is there, since whatever adds a
route tends to send through it at once. When the record is made, or
consulted again after its route was away, and the gateway's entry is
still incomplete, that request counts from the time it went out, so its
answer is taken for as long as if the record had been there. With
``app_solicit`` set the first requests only go to a daemon in user
space, so none is counted then.

An answer to this host's own request that is refused only for its
framing, because its link source is not its sender address or its
target hardware address is not this host's, is logged as ``X answered
for the gateway but ..., not learnt``. Such a gateway, or a proxy
answering for it, is refused the same way on every retry and is never
learnt, and with ``ignore_gw_update_by_reply`` set this host cannot
reach it at all.

Of what the ARP table holds only a permanent or noarp entry is taken.
Anything else may have been put there by whoever sent the gateway's
address while there was no record to judge the packet: the record is
made ``ARP_GW_SYNC_DELAY`` or more after the route is added, and in
between a single request from the gateway's address writes its sender
into the table, over an entry that was already resolved as well.
``arp_gw_make()`` fails such an entry once the record is there, as
``clear_gw_hwaddr`` does, so the next packet to the gateway asks the
whole link. A packet that was already past ``arp_gw_check()`` can still
land in the table after it. So the entry is looked at once more when
every such packet is done, and failed again if one of them wrote it.

An entry flagged ``extern_valid`` (``NTF_EXT_EXT_VALIDATED``) was
validated by a control plane in user space, and the kernel is not to
invalidate it, so arp_project never fails one. Its address is not taken
as the protected one either, since any packet from the gateway's address
can move such an entry while nothing judges it. Where another entry
would be failed, this host asks the whole link for the gateway right
away instead: when the record is made, on ``clear_gw_hwaddr``, when the
gateway is guarded again and the entry holds neither the protected
address nor an accepted further port, and when it holds an address just
blocked. The gateway's answer is judged like any other and moves the
entry. Until then the entry stays as it is and this host goes on sending
to the address in it.

An answer can be missed, so the link is asked again after one second,
after two and after four more, and from there on about every eight
seconds (``ARP_GW_ASK_GAP_MAX``). That ends when the entry holds another
address, is gone or is made permanent or noarp, when its address is
accepted as the gateway's, and when the gateway is not guarded any more.
A block that times out or is cleared does not end it while another
address is protected, since that moves no entry. With nothing protected
and the address not blocked, the entry may well be right for a gateway
that does not answer, so that ends after ``ARP_GW_ASK_TRIES`` requests
and the entry stays. In the other cases a line in the log says once,
after about 15 seconds, that the gateway does not answer.

Verification
============

A competing claim is not judged on the spot. While it is being checked
the ARP table stays as it was, so nothing is lost by waiting. The
packets themselves are still handled: a gateway asking for this host's
address gets its answer, and needs it to go on reaching this host::

  three times, a second apart:
     send a unicast ARP request for the gateway address to the
     protected address, and another to the claimant

Unicast is the point. A switch delivers a frame addressed to one
hardware address only to the port behind it, so nobody else sees the
question.

The rounds run on time, not on the claimant's packets. The first goes
out with the reply that opens the verification; a work item of the
network namespace sends the other two and reads the verdict a second
after the last, about three seconds after the claim, and closes the
verification. The claimant does not have to say anything more for
that. If the work runs late, ``ARP_VERIFY_DEADLINE`` after the claim
the verdict is read off whatever the rounds collected. Until the
verdict every packet of the claimant is refused.

A reply counts as an answer only if it comes back to this machine within
``ARP_PROBE_WINDOW`` of that probe, and only one reply per probe is
counted.

===================  =================================  =========================
Outcome              Meaning                            Action
===================  =================================  =========================
both answer          one gateway with a second port,    accepted as another port
                     or an attacker live beside it;     with
                     ARP cannot tell which              allow_multi_gw_hwaddr,
                                                        blocked without it;
                                                        refused when all
                                                        ARP_GW_ALT_MACS further
                                                        ports are taken
only the claimant    the protected address is gone      replacement, taken only
                                                        when
                                                        allow_gw_hwaddr_change
                                                        is set, or on the first
                                                        verdict after the
                                                        gateway's route came
                                                        back; never when
                                                        another station
                                                        answered the broadcast
                                                        during the verification
claimant silent      the packet named somebody else     nobody is blocked
===================  =================================  =========================

The protected address has to answer once, a claimant two of the three.
A probe this host could not send, for want of memory or dropped by
``NF_ARP_OUT``, the device's egress or its qdisc, cannot be answered. When
the verdict would rest on the silence of the side it was for, nothing is
judged: the claimant is neither taken nor refused, and its next answer
to this host's broadcast opens another verification.

A second station that answers the same broadcast while a verification
is open starts it over on itself, so the probes only ever reach the
station that answered last, and any station can answer last. When the
protected address stays silent in such a verification, nobody is taken
and nobody is refused for ``ARP_VERIFY_HOLDOFF``: the protected address
stays as it was and the line ``more than one station claimed the
gateway`` is logged. A live protected address is judged as above.

A replacement that is taken moves the protection to the new address at
once. The ARP table follows on the new address's own answer: right
after the verdict this host sends it a unicast request, and the reply
comes from the protected address now, so it is taken the usual way.
A port accepted beside the gateway does not move the table. The
protected address is still answering and the table stays with it; the
new port is let through from then on.

Blocking a claimant also fails the gateway's ARP entry when that entry
holds the blocked address, so the next packet resolves the gateway
again. A permanent or noarp entry is left as it was set, and logged:
what the administrator pinned is not for a packet off the link to undo.
An ``extern_valid`` entry is left and logged too, and the whole link is
asked for the gateway, again and again until the entry moves, see `How a
packet is handled`_. Until then this host goes on sending to the blocked
address.

The two halves are not equally sound:

- **The protected address answering cannot be forged away.** Nothing on
  the wire stops a live gateway from replying to a request addressed to
  it, so an attacker cannot make it look dead and cannot reach the
  replacement verdict while it is answering.

- **A claimant answering can be manufactured.** See `Limits`_.

A refused claimant usually keeps talking, and every packet of it would
open another verification: the same two probes once a second, for as
long as it kept at it, and never a different verdict. So a refusal
stands for ``ARP_VERIFY_HOLDOFF`` before the claimant is put through a
verification again. That goes for a claimant that never answered, a
replacement that was refused and a further port with no room left. It
is refused throughout either way; only the probing waits. A gateway
that does come back is picked up on the first verification after that.
The refusal ends early when no route went through the gateway any more
and one does again, as the host may be on another network by then. While
any route through the gateway stays, it stands for its full time.

sysfs
=====

``/sys/kernel/arp_project/``

Every network namespace has its own copy of the settings, see
`Per namespace`_. A file written here sets the copy of every namespace,
one that changed its own since included, and is what a namespace made
later starts out with; reading it shows that value. The protected
addresses are remembered for each gateway of each device. Each network
namespace has a block list of its own, sixteen slots shared by its
devices; each entry belongs to the device it was caught on and blocks
the address only there. ``attacker_timeout``, ``clear_gw_hwaddr`` and
``clear_attacker_hwaddr`` written here act on every namespace at once.

Writing any file here, and reading the three lists, takes
``CAP_NET_ADMIN`` over the host. Being uid 0 is not enough, since a
container's root can be that too; without the capability the call fails
with ``EPERM``. The other files are read as their mode says.

Switches
--------

============================  =======  =====================================
File                          Default  Meaning
============================  =======  =====================================
arp_project_enable                  1  the whole thing on or off
print_arp_info                      0  dump ARP packets to the log, rate
                                       limited per packet
ignore_gw_update_by_request         1  keep refused requests off the ARP
                                       table
ignore_gw_update_by_reply           1  keep refused replies off the ARP
                                       table
ignore_proxy_arp                    0  send no proxy ARP answers; the
                                       request is handled as usual
ignore_gw_redirect                  1  ignore an ICMP redirect from a
                                       gateway to a next hop that is not
                                       one
allow_gw_hwaddr_change              0  take a new gateway address once the
                                       old one is proven gone
allow_multi_gw_hwaddr               1  accept a second address that proves
                                       itself another port of the gateway;
                                       0 blocks it instead
attacker_timeout                    0  seconds a block lasts, 0 means until
                                       it is cleared by hand
============================  =======  =====================================

``attacker_timeout`` takes at most 86400 (``ATTACKER_TIMEOUT_MAX``, a
day); a larger value is refused with ``EINVAL`` and the old one stays.
Writing a value other than 0 starts the count again for every address
already blocked in the namespaces it reaches: all of them through sysfs,
one through its sysctl.

``print_arp_info`` prints each packet on one line, so packets printed
on two CPUs at once cannot interleave. It has a rate limit of its own,
10 packets every 5 seconds in each namespace, checked once per packet;
a flood leaves a few packets in the log rather than thousands, does not
use up the ``net_ratelimit()`` budget that the rest of the network
stack's messages share, and leaves the packets of the other namespaces
in the log. The namespaces other than the host's (``init_net``) also
share 50 packets every 5 seconds between them, so that many of them
cannot fill the log together. The lines saying how many of their packets
were left out count against that as well.

``ignore_gw_update_by_request`` and ``ignore_gw_update_by_reply`` are
what makes a refusal hold. With one of them at 0, every packet of that
kind that arp_project refuses still reaches the ARP table: a blocked
address, a claimant under verification, and a frame from the gateway's
address before anything is protected, which can leave an entry behind
whose address is learnt as the gateway's once this host refreshes it.
The verdicts and log lines stay the same; only the table no longer
follows them. Setting it back to 1 has the gateways' entries checked
within about a second, as turning ``arp_project_enable`` on does, and
those that moved meanwhile are failed, see `Limits`_.

``allow_multi_gw_hwaddr`` is a choice between two failures. At 1, the
default, a live attacker that answers this host's broadcast for the
gateway within ``ARP_PROBE_WINDOW`` and then answers the probes
addressed to it is accepted as a further port, and from then on
whichever port answers a broadcast first gets the ARP table, the
attacker included. ``protected_gw_hwaddr`` still names the first
address, and a port is dropped on the first reply nobody asked for, but
one that only speaks when asked stays. At 0 that attacker is blocked,
and so is the real second port of an HA pair or a bonded link: its
answers never reach the ARP table, and a gateway that fails over to it
is cut off. Keep 1 where the gateway may answer from more than one
address, and set 0 where it is known to answer from one. Turning it to 0
drops every accepted further port in the namespaces it reaches, so each is judged
under the stricter rule on its next claim. A gateway taken in place of
the protected one, replaced or changed while its route was away, starts
with no further ports either: those were the old gateway's.

``allow_gw_hwaddr_change`` off still lets one replacement through: on
the first verdict after the gateway's route came back, see `Limits`_.
Neither lets one through when more than one station claimed the gateway
during the verification.

``ignore_gw_redirect`` covers a way around ARP altogether. An ICMP
redirect that claims to come from a gateway moves the traffic for a
destination to another next hop, and its source address is as easy to
forge as an ARP reply. With this set, a redirect from a gateway a route
of the device goes through, to a next hop that is not such a gateway,
is ignored and logged. One to another gateway of the device is taken as
usual. The kernel's own checks, ``accept_redirects`` among them, still
come first.

``ignore_proxy_arp`` defaults off here, unlike on the phone kernels.
Proxy ARP is a normal thing to run on a router or a container host.
Turned on, it stops only the answer given on another host's behalf.
The request is not dropped: it is handled like any other request for
an address that is not this host's, so an entry the table already
holds for the sender is still refreshed.

State
-----

========================  ====  ==================================
File                      Mode  Contents
========================  ====  ==================================
protected_gw_hwaddr       0400  ifindex, gateway address, the
                                protected hardware address and the
                                namespace inode, one line per
                                gateway a route goes through once
                                its address is learnt; one not
                                resolved yet is left out
alt_gw_hwaddr             0400  the further ports accepted for each
                                gateway, one line per port in the
                                same shape, up to eight per gateway
detected_attacker_hwaddr  0400  ifindex, hardware address and
                                namespace inode of every blocked
                                host, one line each, up to sixteen
                                per namespace, oldest evicted
clear_gw_hwaddr           0200  write 1 to forget those and learn
                                again
clear_attacker_hwaddr     0200  write 1 to unblock all of them
arp_project_version       0444  version
how_to_use                0444  this page, in short
how_to_use_ko             0444  the same in Korean
========================  ====  ==================================

The two clear files do different things. ``clear_attacker_hwaddr``
withdraws "this one is an attacker". ``clear_gw_hwaddr`` withdraws "the
gateway is this address", which is what a real router swap needs, and
what a machine that booted while an attack was already running needs. It
also fails the gateways' ARP entries, permanent, noarp and
``extern_valid`` ones aside; for the last kind it asks the whole link at
once. Otherwise this host would go on sending to whatever an entry still
held, the old router after a swap, and a refresh of the entry only asks
that address, so an old router still answering would be learnt again and
the new one refused all over again. The next packet to the gateway asks
the whole link instead, and the answer is learnt as at first.

The three read files list every network namespace, so they are for root
with ``CAP_NET_ADMIN`` over the host. They hold one page: when a list
does not fit, the lines that do are followed by one that says so and
names the file to read in ``/proc/net/arp_project`` instead.

Per namespace
-------------

``net.ipv4.arp_project.*`` holds the namespace's own copy of the
settings, under the same names as the files of the same kind above:
``arp_project_enable``, ``print_arp_info``,
``ignore_gw_update_by_request``, ``ignore_gw_update_by_reply``,
``ignore_proxy_arp``, ``ignore_gw_redirect``,
``allow_gw_hwaddr_change``, ``allow_multi_gw_hwaddr`` and
``attacker_timeout``, and the write-only ``clear_gw_hwaddr`` and
``clear_attacker_hwaddr``. Written there, a setting and a clear only
reach that namespace, so a container's root with ``CAP_NET_ADMIN`` can
turn arp_project off, forget its own protected addresses or unblock its
own block list without touching any other namespace. Values out of range
are refused the same way as in sysfs. ``sysctl`` in the initial
namespace sets only the initial namespace; the sysfs files are the way
to set every one.

Writing takes ``CAP_NET_ADMIN`` in the user namespace that owns the
network namespace, as ``net.ipv4.ip_forward`` does, and fails with
``EPERM`` without it, for uid 0 too. The write is what is checked, so a
process that opened the file and dropped the capability since cannot
write either. A container runtime that sets its sysctls before it drops
the capability is not affected. Reading goes by the mode. A write that
carries no value, an empty one or a second one on the same open file,
does nothing.

``/proc/net/arp_project/`` is the view from inside a network namespace,
a container's included. Like ``/proc/net/arp``, each namespace has its
own files and sees only its own gateways and blocks. The files are
0444, start with a header line and are never cut short.

=================  ===================================================
File               Contents
=================  ===================================================
protected_gw       device, gateway address and protected hardware
                   address, one line per gateway a route goes through
                   once its address is learnt
alt_gw             the further ports accepted, one line per port in
                   the same shape
detected_attacker  device and hardware address of every blocked host
=================  ===================================================

Using it
========

::

  # what is being protected
  cat /sys/kernel/arp_project/protected_gw_hwaddr
  # 2 192.0.2.1 aa:bb:cc:dd:ee:ff 4026531833

  # the same, seen from inside one namespace
  ip netns exec NAME cat /proc/net/arp_project/protected_gw
  # Device           Gateway         HWaddress
  # eth0             192.0.2.1       aa:bb:cc:dd:ee:ff

  # what is blocked
  cat /sys/kernel/arp_project/detected_attacker_hwaddr

  # what it decided
  dmesg | grep arp_project

  # the router really was replaced
  echo 1 > /sys/kernel/arp_project/clear_gw_hwaddr

  # let a wrongly blocked host back in
  echo 1 > /sys/kernel/arp_project/clear_attacker_hwaddr

  # the same for one namespace only, its other settings likewise
  ip netns exec NAME sysctl -w net.ipv4.arp_project.clear_gw_hwaddr=1
  ip netns exec NAME sysctl -w net.ipv4.arp_project.arp_project_enable=0

Log lines
---------

A line about one gateway ends with the device and the gateway it is
about, as in ``(eth0, gateway 192.0.2.1)``; the table leaves that out.
Each line prints at most ten times in five seconds. Of the host's lines
three kinds are not limited: what writing a setting or a clear logs,
``Deleted gateway from ARP table`` and ``N blocked address(es) timed
out``. A request held for ``proxy_delay`` is judged again when it is
answered, but its lines are printed once.

Any user can make a network namespace of their own and have it log, so
a line about a namespace other than the host's (``init_net``) also ends
with ``in namespace N``, N being the number ``readlink
/proc/PID/ns/net`` shows for it; a ``print_arp_info`` packet line has
it after ``arp_print_info -`` instead, so that the line still ends with
the packet. The host's lines are the ones without it, but for what a
``net.ipv4.arp_project.*`` write logs, which always names the
namespace::

  arp: arp_project: arp_gw_apply_verdict: ARP spoofing attacker detected as 02:00:00:00:00:03 (eth0, gateway 192.0.2.1)
  arp: arp_project: arp_gw_apply_verdict: ARP spoofing attacker detected as 02:00:00:00:00:03 (eth0, gateway 192.0.2.1) in namespace 4026532185
  arp: arp_project: arp_print_info - in namespace 4026532185: received request on eth0 (c6:b7:28:9b:b0:65): sender 02:00:00:00:00:22 192.0.2.66, target 00:00:00:00:00:00 192.0.2.99

The other namespaces' lines count against budgets of their own, which
they share however many of them there are, so they cannot use up what
the host's lines get. Each line prints at most ten times in five seconds
for all of them together. Lines about single packets,
``net.ipv4.arp_project.*`` writes and blocks that timed out also share a
total of 50 in five seconds. The lines about what arp_project did do not
count against that total: a verification it opened and the verdict, a
change to what is protected or blocked, a gateway left unprotected, a
gateway entry it dropped or left in place. So a namespace that fills the
total does not keep an attack on another one out of the log; it can
still use up the ten of a single line.

``print_arp_info`` packet lines have a total of 50 of their own. A line
saying how many were held back ends with ``in namespace N`` for those
and with ``in other namespaces`` for the rest. ``arp_project: other
namespaces: N callbacks suppressed`` says that one of the two totals ran
out.

==========================================================================  =====================
Line                                                                        Meaning
==========================================================================  =====================
X is claiming the gateway, probing both                                     verification began
ARP spoofing attacker detected as X                                         X is blocked
Deleted gateway from ARP table                                              the gateway's entry
                                                                            held the address
                                                                            just blocked and
                                                                            was failed
gateway entry holding X is static, left in place                            as above, but the
                                                                            entry is permanent
                                                                            or noarp and stays
gateway entry holding X is extern_valid, left in place                      the same for an
                                                                            extern_valid entry;
                                                                            the whole link is
                                                                            asked for the gateway
gateway entry still holds X, the gateway does not answer, asking on         for about 15 seconds
                                                                            no answer moved an
                                                                            extern_valid entry
                                                                            off X, which is not
                                                                            the gateway's; the
                                                                            link is asked on;
                                                                            logged once
not blocking X, it is the protected gateway                                 X is protected for
                                                                            a gateway of the
                                                                            device, so it is
                                                                            never blocked
X is a protected gateway, unblocked                                         X was on the block
                                                                            list but is
                                                                            protected for a
                                                                            gateway of the
                                                                            device; its packet
                                                                            passes and the
                                                                            entry goes
X also answers for the gateway, accepting it as another gateway port        both answered and
                                                                            allow_multi_gw_hwaddr
                                                                            is set, X is
                                                                            accepted as another
                                                                            port
X answers for the gateway too, but all 8 further ports are taken; refused   both answered but
                                                                            there is no room
                                                                            for another port,
                                                                            X is refused, not
                                                                            blocked
X was detected as an attacker!                                              a packet from a
                                                                            blocked X was kept
                                                                            off the table
X never answered for the gateway, blocking nobody                           the packet named
                                                                            somebody else
probes for the gateway did not go out, X neither taken nor refused          a probe the verdict
                                                                            would rest on was
                                                                            not sent, so
                                                                            nothing was judged
X was a gateway port but answered unasked, dropped                          X was accepted as
                                                                            another port and
                                                                            sent a reply
                                                                            nobody asked for,
                                                                            so it was dropped
                                                                            from the accepted
                                                                            ports; the ARP
                                                                            table keeps what
                                                                            it holds
X claims the gateway without being asked, ignored                           a reply nobody
                                                                            asked for, or a
                                                                            request for this
                                                                            host or a
                                                                            gratuitous one,
                                                                            was refused; a
                                                                            request for some
                                                                            other host is
                                                                            refused silently
X stays refused for the gateway, not verifying it again yet                 an earlier refusal
                                                                            still stands
gateway looks replaced by X, refused because allow_gw_hwaddr_change is off  a replacement was
                                                                            refused
gateway replaced, now protecting X                                          a replacement was
                                                                            taken
gateway changed while its route was away, now protecting X                  the first verdict
                                                                            after the route
                                                                            came back found
                                                                            the old address
                                                                            silent, so X was
                                                                            taken
more than one station claimed the gateway, last X, protected address kept   the old address
                                                                            was silent but
                                                                            another station
                                                                            had answered the
                                                                            broadcast beside
                                                                            X, so nobody was
                                                                            taken
gateway entry held X while unguarded, dropped                               the gateway is new,
                                                                            its route came back,
                                                                            or arp_project_enable
                                                                            or an
                                                                            ignore_gw_update_by_*
                                                                            setting went back on,
                                                                            and the entry held
                                                                            neither the protected
                                                                            address nor a further
                                                                            port; can come twice
                                                                            for one gateway
gateway entry took X as its protection moved on, dropped                    a packet from X was
                                                                            let through just as
                                                                            the protection moved
                                                                            to another address or
                                                                            clear_gw_hwaddr
                                                                            forgot it, and what
                                                                            it wrote was dropped
X answered for the gateway but REASON, not learnt                           X answered this
                                                                            host's request before
                                                                            any address was
                                                                            learnt, but its link
                                                                            source is not X or
                                                                            the answer is not
                                                                            addressed to this
                                                                            host's hardware
                                                                            address
DEV refused an ICMP redirect from protected gateway X to unprotected Y      a redirect off a
                                                                            gateway was
                                                                            ignored, see
                                                                            ignore_gw_redirect
X asked for the gateway it is cached as                                     reported only, see
                                                                            `Limits`_
X asked for the gateway it is cached as (link source does not match)        the same, from a
                                                                            frame whose link
                                                                            source is not X
DEV has more than 64 gateways, not protecting Y                             a route through a
                                                                            65th gateway is
                                                                            left unprotected;
                                                                            logged once, and
                                                                            again only after the
                                                                            device had room for
                                                                            all of its gateways
no memory for gateway Y of DEV, trying again later                          the namespace's
                                                                            memory cgroup is at
                                                                            its limit, or the
                                                                            host is out of
                                                                            memory; Y is
                                                                            unprotected until
                                                                            there is some, see
                                                                            `Limits`_
no room for any of 256 new gateways, not protecting Y of DEV ...            the new gateways one
                                                                            walk takes in were
                                                                            all past their
                                                                            devices' 64, so Y and
                                                                            those after it are
                                                                            unprotected until a
                                                                            route changes, see
                                                                            `Limits`_
N blocked address(es) timed out                                             blocked addresses
                                                                            older than
                                                                            attacker_timeout
                                                                            were let go, found by
                                                                            a packet, a new block
                                                                            or a read of the list
all 16 slots were taken, dropped the oldest                                 the block list was
                                                                            full, so the oldest
                                                                            address made room
Ignoring proxy ARP...                                                       a proxy answer was
                                                                            held back, see
                                                                            ignore_proxy_arp
==========================================================================  =====================

Tracepoints
-----------

Every verdict is also a tracepoint, without the rate limit of the log
lines. ``arp_project:arp_gw_verdict`` carries the namespace cookie, the
device, the gateway, the hardware address and the verdict: one of the
``ARP_GW_*`` names without the prefix (``NOTHING`` for a packet passed
on, ``PROBING``, ``ATTACKER``, ``COGATEWAY``, ``EVICTED`` and so on),
``BLOCKED`` for a packet from a blocked address, or ``ENTRY_DROPPED``
when arp_project failed a gateway's ARP entry.
``arp_project:arp_gw_redirect`` is a redirect refused by
``ignore_gw_redirect``::

  echo 1 > /sys/kernel/tracing/events/arp_project/enable
  cat /sys/kernel/tracing/trace_pipe

A request held for ``proxy_delay`` comes up twice here, when it arrives
and when it is answered.

Counters
--------

Each namespace counts the verdicts in ``/proc/net/netstat``, on the
``TcpExt`` lines where the kernel keeps ``ArpFilter`` too, so
``nstat -az 'TcpExtArpGw*'`` shows them:

====================  =================================================
ArpGwRefused          packets from a gateway's address refused
ArpGwBlocked          of those, packets from a blocked address
ArpGwAttacker         verifications that blocked the claimant
ArpGwPortAccepted     claimants accepted as further ports
ArpGwPortDropped      further ports dropped for an unasked reply
ArpGwReplaced         gateways taken in place of the protected one
ArpGwReplaceRefused   replacements refused
ArpGwRedirectRefused  ICMP redirects refused by ignore_gw_redirect
ArpGwEntryDropped     gateway ARP entries arp_project failed
====================  =================================================

A request held for ``proxy_delay`` is counted once.

Limits
======

Most of these cannot be closed at the ARP layer.

**The first address learnt is trusted.** Protection starts from the
first answer to this host's broadcast for the gateway, or from a
permanent or noarp ARP table entry. An attacker that answers that
broadcast before the gateway does is protected: a machine booted into
an attack that answers first protects the attacker. What the table held
from before the route existed is failed when the record is made and is
not taken. An entry the table took while arp_project was off, or while
the route was away, for a gateway whose address was never learnt is
failed the same way once protection or the route is back. For an
``extern_valid`` entry the link is asked instead, which is the same
race. A host that moves to another network runs it on the first verdict
after the route comes back, see below.
``protected_gw_hwaddr`` shows what was taken and ``clear_gw_hwaddr`` is
the only way out.

**A live attacker gets in as a further port** at the default
``allow_multi_gw_hwaddr``, if it answers this host's broadcast for the
gateway within ``ARP_PROBE_WINDOW`` and then answers its probes. From
then on whichever port answers a broadcast first gets the ARP table. See
`Switches`_ for what setting it to 0 costs instead.

**Framing another host is not fully closed.** The evidence for blocking,
that a claimant answered a probe, can be manufactured: ARP has nowhere
to carry a nonce, so a reply cannot be tied to the request that asked
for it, only to the moment it arrives. Measured against this code:

===================  ==================  ==================
Forged replies       Framing succeeded   Gateway protection
===================  ==================  ==================
two a second         0 of 10             held
fifty a second       5 of 5              held
===================  ==================  ==================

The gateway stayed protected either way, which is the guarantee worth
having. ``protected_gw_hwaddr`` is that guarantee, not the block list.
The first row still holds with the rounds running on time: measured
again, 0 of 10 framed, the verification opening in 6 of them. The rounds
start from the forged reply that opened the verification and run a
second apart, so an even stream of two a second keeps falling between
the windows. A stream timed to that schedule would land inside them,
and ARP has no way to tell it from a real answer.

**An attacker that can silence the gateway** reaches the replacement
verdict. With ``allow_gw_hwaddr_change`` clear the replacement is still
refused and only logged, except on the first verdict after the
gateway's route came back.

**The old address can be impersonated in a later verdict.** Whether a
claimant replaces the gateway, joins it as a further port or is blocked
turns on whether the protected address answers its probe, and that
answer is only a reply from the protected address, link source included,
landing within ``ARP_PROBE_WINDOW``. Anyone on the link can send one.
After a real router swap, forged answers from the old router turn the
verdict on the new router: at the default ``allow_multi_gw_hwaddr`` it
is taken as a further port, at 0 it is blocked, and either way the old
address stays protected. Nothing at the ARP layer tells those answers
from the old router's own; ``clear_gw_hwaddr`` is the way out.

**Asking may not bring an extern_valid entry back.**
A gateway that answers requests sent to it alone but not those sent to
the whole link does not get its entry back by being asked. What does
answer is judged as after any other broadcast. So once the gateway's
route came back and while the gateway stays silent, an address that
alone answers can pass the verification and become the protected one,
see below.

**With ignore_gw_update_by_request or ignore_gw_update_by_reply at 0**
the refusals of that kind of packet are log lines only, and the ARP
table takes the packet anyway. See `Switches`_.

**A request for the gateway from the address the table holds for it**
cannot have come from the gateway, which does not ask for its own
address. Either the table holds somebody else's address or the request
was forged, and the packet alone cannot tell which, so it is only
reported, as ``X asked for the gateway it is cached as``. Check
``protected_gw_hwaddr`` against the real router; if the table was
taken, ``clear_gw_hwaddr`` fails the entry and learns again.

**IEEE 1394 (firewire)** ARP carries no target hardware address, so
there a reply counts as addressed to this host by its target IP alone.
That is enough to take the first protected address from the reply to
this host's own request. On Ethernet the target hardware address is
written by the sender too and proves nothing more; what guards the first
answer is the window after the request and the race to answer first.
Everything else still needs a target hardware address that is this
host's, so a claim never opens a verification there, and neither a
replacement nor a further port is ever taken.

**Which gateways.** Every IPv4 gateway a route of the device goes
through, in any table, the default route's and every other one's alike,
and the gateway of every ``ip nexthop`` object, whether a route uses it
yet or not. A backup default route behind a lower metric is protected
before it is ever used.

The records follow the routing table, not the packets. The FIB calls
``arp_gw_routes_changed()`` whenever a nexthop joins or leaves a device,
the nexthop notifier does the same for nexthop objects, and a work item
then walks the routes under RTNL ``ARP_GW_SYNC_DELAY`` later and brings
every device's records in line. Changes that come in the meantime join
that walk, so filling a table with many routes costs a few walks rather
than one per route. Records are only made there, so the receive path
allocates nothing and nothing arriving on the wire can make the list
grow.

**How soon.** RTNL is shared by every namespace, and a namespace with a
great many routes changing one of them over and over would otherwise
keep it from everybody else. So a walk goes through the routes once, and
a namespace's walks start at least ``ARP_GW_SYNC_GAP`` apart. In a
namespace other than the host's, the next walk also waits
``ARP_GW_SYNC_SHARE`` times as long as the last one took, up to
``ARP_GW_SYNC_GAP_MAX``: 500 times, up to 10 seconds. That is more than
``ARP_GW_SYNC_GAP`` as soon as a walk takes longer than about 2 ms. How
many nexthops that is depends on the machine; on the one it was measured
on, 25,600 of them made the wait about 1.6 seconds and 32,000 about 3.8.
A change after a quiet spell is still followed ``ARP_GW_SYNC_DELAY``
later, and no namespace waits for the walks of another one.

Until the next walk has run, a new gateway is unprotected, one that had
no route at the last walk stays unguarded though its route is back, and
one whose last route went away is still judged and listed. Under a
stream of changes that lasts up to ``ARP_GW_SYNC_GAP``, and up to about
10 seconds in a namespace other than the host's with a large table. One
walk takes in at most ``ARP_GW_PENDING_MAX`` new gateways, so of a great
many added at once every further 256 wait for one more walk, up to 10
seconds each time.
Nothing limits what the walks of all namespaces take together: the time
they hold RTNL grows with the number of namespaces.

**Room.** A device has room for ``ARP_GW_ROUTED_MAX`` routed gateways.
A gateway past that is left unprotected, and the device is logged once,
and again only after it had room for all of its gateways. Such a gateway
neither keeps another device's new gateway out of the walk nor has the
walk run again while the routes stay as they are. The exception is the
gateways of ``ip nexthop`` objects, which a walk comes to after every
device's routes. Four or more devices that are full already and have 64
more such gateways each can use up the ``ARP_GW_PENDING_MAX`` of a walk.
The new gateways after those stay unprotected until a route changes, and
``no room for any of 256 new gateways`` is logged.

**Memory.** A record is charged to the memory cgroup of whoever made the
namespace. What is not to be had at once is asked for again without
RTNL, so that nobody waits for the memory of one container, and the
routes are walked a second time right after. When there is nothing left
to reclaim either, the gateway stays unprotected and the next walk tries
again, until there is memory. ``no memory for gateway`` is logged with
the first gateway of the walk that went without. No process of the
container is killed for a record.

While ``arp_project_enable`` is 0 the routes are not followed at all and
the lists show what they held when it went off. Turning it on again has
the routes of each namespace it was turned on in walked, but no sooner
after that namespace's last walk than a route change would, so turning
it off and on over and over walks no more often than a stream of route
changes does.

A gateway whose last route goes away keeps its record, but it is no
longer consulted and no longer listed. Routes come and go with the
link, and a gateway that comes back finds its protected address still
there instead of learning it again, unguarded.

Nothing judges the gateway's packets while its route is away or while
``arp_project_enable`` is 0, and while ``ignore_gw_update_by_request``
or ``ignore_gw_update_by_reply`` is 0 what is refused reaches the table
all the same. So in that time a single request or reply from the
gateway's address can move its ARP entry. When the route comes back, and
for every routed gateway when one of these settings goes back on, an
entry that holds neither the protected address nor an accepted further
port is failed, and the next packet to the gateway asks for it again.
Turning ``arp_project_enable`` or ``ignore_gw_update_by_*`` back on does
not wait for the next walk: the entries of the gateways that had a route
at the last walk and have one at that moment are checked within about a
second. One that had none at the last walk and got one back since, also
while ``arp_project_enable`` was 0, is checked at the next walk, and so
is one whose route comes back later. With a large table its entry can
hold what it held for up to about 10 seconds until then. While
``arp_project_enable`` is 0, no gateway's entry is failed because of a
route change or an earlier change of a setting.

A packet that was being handled at that moment can still write the entry
afterwards, so the entries are looked at once more when all of those are
done, a new gateway's included. That is why ``gateway entry held X while
unguarded, dropped`` can come twice. A permanent or noarp entry is the
administrator's and is left as it is. An ``extern_valid`` one is left
too, and the whole link is asked for the gateway.

A host that moved to another network can find a different router at the
same gateway address, and the old protected address then never answers
again. So a record whose route comes back is judged once on the link it
came back on. That goes for a route that was gone and back between two
walks as well, since the nexthops of each gateway are counted as they
join and leave. As long as another nexthop of the device goes through
the gateway, nothing changes. When the first verdict after that finds
the claimant answering and the old address silent, the claimant is taken
whatever ``allow_gw_hwaddr_change`` says. After a link flap the old
address answers and keeps the gateway. The exception ends with that
verdict, or as soon as the old address answers something this host
asked. An attacker that answers the broadcast and its probes while the
old address is silent is taken just the same, so it is the same race as
the first address learnt. When the new network's gateway and somebody
else both answer the broadcast, the verdict is contested and the old
address stays protected; the exception then holds for the next verdict,
so the gateway is taken once it answers alone. While both keep
answering, write ``clear_gw_hwaddr`` to learn the gateway afresh, which
is the first-address race again.

**Sizes.** Up to 64 routed gateways per device; a route through a 65th
is left unprotected and the device logged once. Up to 256 new gateways
per walk; the rest wait for the next one. Up to 8 records of gateways
that lost their routes; past that the oldest goes. Up to 8 further ports
per gateway; past that one more port that proves itself is refused for
``ARP_VERIFY_HOLDOFF``, not blocked. Sixteen blocked addresses per
network namespace, shared by its devices and gateways; past that the
oldest entry of that namespace gives way, and the lists of other
namespaces are not touched.

**An attacker working through hardware addresses** only fills the block
list. The lasting defence is the protected address.

Source
======

=============================  =====================================
File                           Contents
=============================  =====================================
include/net/arp_project.h      version, log prefix, and what the FIB,
                               the nexthop code and the redirect path
                               call
net/ipv4/arp.c                 protection, verification, block list,
                               sysfs and /proc/net/arp_project
net/ipv4/fib_semantics.c       ip_fib_for_each_gw(), the gateways of
                               a device's nexthops, and the calls to
                               arp_gw_routes_changed(),
                               arp_gw_nexthop_joined() and
                               arp_gw_nexthop_left()
net/ipv4/nexthop.c             the last two calls for ``ip nexthop``
                               objects
include/net/ip_fib.h           its declaration
net/ipv4/route.c               the call to arp_gw_redirect_refused()
                               in __ip_do_redirect()
include/trace/events/          the tracepoints
arp_project.h
net/core/neighbour.c           NEIGH_UPDATE_F_IF_LLADDR, failing an
                               entry only while it holds what was
                               judged
net/ipv4/arp_project_kunit.c   KUnit tests of the verdicts,
                               CONFIG_ARP_PROJECT_KUNIT_TEST
tools/testing/selftests/net/   the tests on a link of namespaces:
arp_project/                   ``make -C tools/testing/selftests
                               TARGETS=net/arp_project run_tests``
=============================  =====================================

Constants in ``net/ipv4/arp.c``:

======================  =======  ==================================
Name                    Value    Meaning
======================  =======  ==================================
ARP_ATTACKER_SLOTS           16  block list entries per namespace
ARP_VERIFY_ROUNDS             3  probe rounds
ARP_VERIFY_INTERVAL          1s  between rounds, and from the last
                                 round to the verdict
ARP_VERIFY_DEADLINE          4s  the verdict at the latest, when the
                                 rounds run late
ARP_PROBE_WINDOW          300ms  how late a reply may be; the
                                 first address learnt may come as
                                 late as the device's retrans_time
                                 (1s by default) when that is longer
ARP_VERIFY_HOLDOFF          60s  how long a refusal stands unasked
ARP_PROTECTED_ANSWERS         1  answers the protected address owes
ARP_CLAIMANT_ANSWERS          2  answers a claimant owes
ARP_GW_ROUTED_MAX            64  routed gateways per device
ARP_GW_UNROUTED_MAX           8  records kept after the route went
ARP_GW_ALT_MACS               8  further ports per gateway
ARP_GW_SYNC_DELAY         100ms  how long route changes gather
                                 before one sync
ARP_GW_SYNC_GAP              1s  least time between two syncs of
                                 a namespace
ARP_GW_SYNC_SHARE           500  how many times as long as its last
                                 sync took a namespace other than
                                 the host's waits for the next one
ARP_GW_SYNC_GAP_MAX         10s  the most that wait can be
ARP_GW_PENDING_MAX          256  new gateways one sync takes in
ARP_GW_ASK_GAP               1s  from the first request for an
                                 extern_valid entry to the second;
                                 doubles with each one after
ARP_GW_ASK_GAP_MAX           8s  the most that time grows to
ARP_GW_ASK_TRIES              4  requests before giving up, with
                                 nothing protected and the address
                                 not blocked
======================  =======  ==================================
