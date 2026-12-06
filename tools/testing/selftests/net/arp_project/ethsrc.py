#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""One ARP frame whose Ethernet source differs from its sender address.

  ethsrc.py IFACE OP ETHSRC SHA SPA THA TPA [DST]
      OP is request or reply. DST is the Ethernet destination, broadcast
      when left out.
"""
import socket
import struct
import sys

ETH_P_ARP = 0x0806


def mac(s):
    return bytes(int(x, 16) for x in s.split(":"))


def main(a):
    iface, op, src, sha, spa, tha, tpa = a[:7]
    dst = mac(a[7]) if len(a) > 7 else b"\xff" * 6
    opn = 1 if op == "request" else 2
    eth = dst + mac(src) + struct.pack("!H", ETH_P_ARP)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, opn) + mac(sha) + \
        socket.inet_aton(spa) + mac(tha) + socket.inet_aton(tpa)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
    s.bind((iface, 0))
    s.send(eth + arp)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
