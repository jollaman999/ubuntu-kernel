/* SPDX-License-Identifier: GPL-2.0 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM arp_project

#if !defined(_TRACE_ARP_PROJECT_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_ARP_PROJECT_H

#include <linux/netdevice.h>
#include <linux/tracepoint.h>
#include <net/net_namespace.h>

/*
 * What arp_project made of something about one gateway: a packet from
 * the gateway's address, the end of a verification, or an ARP entry it
 * dropped. Unlike the log lines this is not rate-limited.
 */
TRACE_EVENT(arp_gw_verdict,

	TP_PROTO(const struct net_device *dev, __be32 gw,
		 const unsigned char *hwaddr, const char *verdict),

	TP_ARGS(dev, gw, hwaddr, verdict),

	TP_STRUCT__entry(
		__field(u64, netns_cookie)
		__field(int, ifindex)
		__string(dev, dev->name)
		__array(u8, gw, 4)
		__field(u8, addr_len)
		__array(u8, hwaddr, MAX_ADDR_LEN)
		__string(verdict, verdict)
	),

	TP_fast_assign(
		__entry->netns_cookie = dev_net(dev)->net_cookie;
		__entry->ifindex = dev->ifindex;
		__assign_str(dev);
		memcpy(__entry->gw, &gw, 4);
		__entry->addr_len = min_t(u8, dev->addr_len, MAX_ADDR_LEN);
		memset(__entry->hwaddr, 0, MAX_ADDR_LEN);
		memcpy(__entry->hwaddr, hwaddr, __entry->addr_len);
		__assign_str(verdict);
	),

	TP_printk("netns_cookie=%llu ifindex=%d dev=%s gw=%pI4 hwaddr=%*phC verdict=%s",
		  __entry->netns_cookie, __entry->ifindex, __get_str(dev),
		  __entry->gw, (int)__entry->addr_len, __entry->hwaddr,
		  __get_str(verdict))
);

/* An ICMP redirect away from a gateway, refused by ignore_gw_redirect. */
TRACE_EVENT(arp_gw_redirect,

	TP_PROTO(const struct net_device *dev, __be32 old_gw, __be32 new_gw),

	TP_ARGS(dev, old_gw, new_gw),

	TP_STRUCT__entry(
		__field(u64, netns_cookie)
		__field(int, ifindex)
		__string(dev, dev->name)
		__array(u8, old_gw, 4)
		__array(u8, new_gw, 4)
	),

	TP_fast_assign(
		__entry->netns_cookie = dev_net(dev)->net_cookie;
		__entry->ifindex = dev->ifindex;
		__assign_str(dev);
		memcpy(__entry->old_gw, &old_gw, 4);
		memcpy(__entry->new_gw, &new_gw, 4);
	),

	TP_printk("netns_cookie=%llu ifindex=%d dev=%s old_gw=%pI4 new_gw=%pI4",
		  __entry->netns_cookie, __entry->ifindex, __get_str(dev),
		  __entry->old_gw, __entry->new_gw)
);

#endif /* _TRACE_ARP_PROJECT_H */

/* This part must be outside protection */
#include <trace/define_trace.h>
