/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * arp_project
 *
 * Keep the gateways the routes go through from being taken over by ARP
 * spoofing.
 *
 * Copyright (C) 2017-2026 jollaman999 <admin@jollaman999.com>
 */
#ifndef _ARP_PROJECT_H
#define _ARP_PROJECT_H

#include <linux/types.h>

#define ARP_PROJECT		"arp_project: "
#define ARP_PROJECT_VERSION	"4.3"

struct fib_nh_common;
struct net;
struct net_device;

/*
 * The gateway records of a device, one for every gateway its routes go
 * through. The set hangs off the in_device, allocated with it and freed
 * with it. What it holds is private to net/ipv4/arp.c.
 */
struct arp_gw_dev;

struct arp_gw_dev *arp_gw_dev_alloc(void);
void arp_gw_dev_free(struct arp_gw_dev *gd);

/*
 * Called from the FIB whenever a nexthop joins or leaves a device's
 * nexthop list, so the gateway records can be brought in line with the
 * routes. Any context.
 */
void arp_gw_routes_changed(struct net *net);

/*
 * Called beside it for every nexthop that joins or leaves, one of a route
 * or one made with "ip nexthop". A new one is reported before the one it
 * replaces. Callers hold RTNL.
 */
void arp_gw_nexthop_joined(const struct fib_nh_common *nhc);
void arp_gw_nexthop_left(const struct fib_nh_common *nhc);

/*
 * Called from __ip_do_redirect() before an ICMP redirect is taken. True
 * when the redirect would move traffic off a protected gateway of dev to
 * a next hop that is not one, and should be ignored.
 */
bool arp_gw_redirect_refused(struct net_device *dev, __be32 old_gw,
			     __be32 new_gw);

#endif	/* _ARP_PROJECT_H */
