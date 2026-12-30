#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""ARP frames for the arp_project tests, sent and answered with AF_PACKET.

  send.py send IFACE OP SHA SPA THA TPA [DST] [--expect-reply SECS]
      OP is request or reply. DST is the Ethernet destination, broadcast
      when left out. With --expect-reply, wait that long for a reply
      addressed to SHA from TPA and exit 0 only if one came.

  send.py answer IFACE GW SECS [NUDGE_IP] [--bcast-only]
      For SECS seconds, answer every request for GW (broadcast or not)
      with this interface's own hardware address, the way a host
      claiming GW would. With NUDGE_IP, also ask for NUDGE_IP as GW once
      a second, which is the traffic a live claimant keeps sending and
      what lets a verification reach its verdict. With --bcast-only,
      answer only broadcast requests and leave the ones addressed to
      this interface alone, the way a claimant that never answers a
      probe of its own would.
"""
import os
import socket
import struct
import sys
import time

ETH_P_ARP = 0x0806
BCAST = b"\xff" * 6


def mac(s):
    return bytes(int(x, 16) for x in s.split(":"))


def ip(s):
    return socket.inet_aton(s)


def frame(dst, src, op, sha, spa, tha, tpa):
    eth = dst + src + struct.pack("!H", ETH_P_ARP)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + sha + spa + tha + tpa
    return eth + arp


def parse(buf):
    if len(buf) < 42 or struct.unpack("!H", buf[12:14])[0] != ETH_P_ARP:
        return None
    op = struct.unpack("!H", buf[20:22])[0]
    return {"dst": buf[0:6], "src": buf[6:12], "op": op,
            "sha": buf[22:28], "spa": buf[28:32],
            "tha": buf[32:38], "tpa": buf[38:42]}


def sock(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
    s.bind((iface, 0))
    return s


def ready():
    """Tell the test the socket is up: arp_project_tests.sh answer_ready waits for this."""
    open(f"/tmp/answer.ready.{os.getpid()}", "w").close()


def own_mac(iface):
    with open(f"/sys/class/net/{iface}/address") as f:
        return mac(f.read().strip())


def cmd_send(a):
    expect = None
    if "--expect-reply" in a:
        i = a.index("--expect-reply")
        expect = float(a[i + 1])
        a = a[:i] + a[i + 2:]
    iface, op, sha, spa, tha, tpa = a[:6]
    dst = mac(a[6]) if len(a) > 6 else BCAST
    s = sock(iface)
    opn = 1 if op == "request" else 2
    s.send(frame(dst, mac(sha), opn, mac(sha), ip(spa), mac(tha), ip(tpa)))
    if expect is None:
        return 0
    s.settimeout(0.1)
    end = time.time() + expect
    while time.time() < end:
        try:
            p = parse(s.recv(2048))
        except socket.timeout:
            continue
        if p and p["op"] == 2 and p["tha"] == mac(sha) and p["spa"] == ip(tpa):
            print("got reply from", ":".join(f"{b:02x}" for b in p["sha"]))
            return 0
    print("no reply")
    return 1


def cmd_answer(a):
    bcast_only = "--bcast-only" in a
    a = [x for x in a if x != "--bcast-only"]
    iface, gw, secs = a[0], ip(a[1]), float(a[2])
    nudge = ip(a[3]) if len(a) > 3 else None
    s = sock(iface)
    me = own_mac(iface)
    s.settimeout(0.05)
    ready()
    end = time.time() + secs
    next_nudge = time.time() + 1
    answered = 0
    while time.time() < end:
        if nudge and time.time() >= next_nudge:
            s.send(frame(BCAST, me, 1, me, gw, b"\0" * 6, nudge))
            next_nudge += 1
        try:
            p = parse(s.recv(2048))
        except socket.timeout:
            continue
        if not p or p["op"] != 1 or p["tpa"] != gw or p["sha"] == me:
            continue
        if p["dst"] not in ((BCAST,) if bcast_only else (BCAST, me)):
            continue
        s.send(frame(p["sha"], me, 2, me, gw, p["sha"], p["spa"]))
        answered += 1
    print("answered", answered)
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1]
    sys.exit(cmd_send(sys.argv[2:]) if cmd == "send" else cmd_answer(sys.argv[2:]))
