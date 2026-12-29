// SPDX-License-Identifier: GPL-2.0-or-later
/* linux/net/ipv4/arp.c
 *
 * Copyright (C) 1994 by Florian  La Roche
 *
 * arp_project, the gateway spoofing defence in this file:
 * Copyright (C) 2017-2026 jollaman999 <admin@jollaman999.com>
 *
 * This module implements the Address Resolution Protocol ARP (RFC 826),
 * which is used to convert IP addresses (or in the future maybe other
 * high-level addresses) into a low-level hardware address (like an Ethernet
 * address).
 *
 * Fixes:
 *		Alan Cox	:	Removed the Ethernet assumptions in
 *					Florian's code
 *		Alan Cox	:	Fixed some small errors in the ARP
 *					logic
 *		Alan Cox	:	Allow >4K in /proc
 *		Alan Cox	:	Make ARP add its own protocol entry
 *		Ross Martin     :       Rewrote arp_rcv() and arp_get_info()
 *		Stephen Henson	:	Add AX25 support to arp_get_info()
 *		Alan Cox	:	Drop data when a device is downed.
 *		Alan Cox	:	Use init_timer().
 *		Alan Cox	:	Double lock fixes.
 *		Martin Seine	:	Move the arphdr structure
 *					to if_arp.h for compatibility.
 *					with BSD based programs.
 *		Andrew Tridgell :       Added ARP netmask code and
 *					re-arranged proxy handling.
 *		Alan Cox	:	Changed to use notifiers.
 *		Niibe Yutaka	:	Reply for this device or proxies only.
 *		Alan Cox	:	Don't proxy across hardware types!
 *		Jonathan Naylor :	Added support for NET/ROM.
 *		Mike Shaver     :       RFC1122 checks.
 *		Jonathan Naylor :	Only lookup the hardware address for
 *					the correct hardware type.
 *		Germano Caronni	:	Assorted subtle races.
 *		Craig Schlenter :	Don't modify permanent entry
 *					during arp_rcv.
 *		Russ Nelson	:	Tidied up a few bits.
 *		Alexey Kuznetsov:	Major changes to caching and behaviour,
 *					eg intelligent arp probing and
 *					generation
 *					of host down events.
 *		Alan Cox	:	Missing unlock in device events.
 *		Eckes		:	ARP ioctl control errors.
 *		Alexey Kuznetsov:	Arp free fix.
 *		Manuel Rodriguez:	Gratuitous ARP.
 *              Jonathan Layes  :       Added arpd support through kerneld
 *                                      message queue (960314)
 *		Mike Shaver	:	/proc/sys/net/ipv4/arp_* support
 *		Mike McLagan    :	Routing by source
 *		Stuart Cheshire	:	Metricom and grat arp fixes
 *					*** FOR 2.1 clean this up ***
 *		Lawrence V. Stefani: (08/12/96) Added FDDI support.
 *		Alan Cox	:	Took the AP1000 nasty FDDI hack and
 *					folded into the mainstream FDDI code.
 *					Ack spit, Linus how did you allow that
 *					one in...
 *		Jes Sorensen	:	Make FDDI work again in 2.1.x and
 *					clean up the APFDDI & gen. FDDI bits.
 *		Alexey Kuznetsov:	new arp state machine;
 *					now it is in net/core/neighbour.c.
 *		Krzysztof Halasa:	Added Frame Relay ARP support.
 *		Arnaldo C. Melo :	convert /proc/net/arp to seq_file
 *		Shmulik Hen:		Split arp_send to arp_create and
 *					arp_xmit so intermediate drivers like
 *					bonding can change the skb before
 *					sending (e.g. insert 8021q tag).
 *		Harald Welte	:	convert to make use of jenkins hash
 *		Jesper D. Brouer:       Proxy ARP PVLAN RFC 3069 support.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/types.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <linux/capability.h>
#include <linux/socket.h>
#include <linux/sockios.h>
#include <linux/errno.h>
#include <linux/hex.h>
#include <linux/in.h>
#include <linux/mm.h>
#include <linux/inet.h>
#include <linux/inetdevice.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/fddidevice.h>
#include <linux/if_arp.h>
#include <linux/skbuff.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/stat.h>
#include <linux/init.h>
#include <linux/net.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#ifdef CONFIG_SYSCTL
#include <linux/sysctl.h>
#endif

#include <net/net_namespace.h>
#include <net/ip.h>
#include <net/icmp.h>
#include <net/route.h>
#include <net/protocol.h>
#include <net/tcp.h>
#include <net/sock.h>
#include <net/arp.h>
#include <net/ax25.h>
#include <net/dst_metadata.h>
#include <net/ip_tunnels.h>

#include <linux/uaccess.h>

#include <linux/netfilter_arp.h>

/* arp_project */
#include <linux/kobject.h>
#include <linux/memcontrol.h>
#include <linux/sched/cputime.h>
#include <linux/sched/mm.h>
#include <net/ip_fib.h>
#include <net/arp_project.h>
#include <net/netns/generic.h>
#include <net/nexthop.h>

#define CREATE_TRACE_POINTS
#include <trace/events/arp_project.h>

/* One of the ArpGw* counters of the device's namespace, /proc/net/netstat. */
static void arp_gw_count(const struct net_device *dev, int item)
{
	NET_INC_STATS(dev_net(dev), item);
}

static bool arp_project_enable = true;
static bool print_arp_info;
static bool ignore_gw_update_by_request = true;
static bool ignore_gw_update_by_reply = true;
/*
 * Proxy ARP is a normal thing to run on a router or a container host, so
 * unlike the phone kernel this is off by default here.
 */
static bool ignore_proxy_arp;

/*
 * An ICMP redirect claiming to come from a protected gateway moves the
 * traffic for a destination to another next hop without any ARP being
 * involved, and its source address is as easy to forge as an ARP reply.
 * With this set such a redirect is only taken when the new next hop is a
 * protected gateway of the same device as well.
 */
static bool ignore_gw_redirect = true;

/*
 * Seconds a blocked hardware address stays blocked. 0, the default,
 * keeps it until clear_attacker_hwaddr is written.
 */
static unsigned int attacker_timeout;
#define ATTACKER_TIMEOUT_MAX 86400

/*
 * The variables above, and allow_gw_hwaddr_change and
 * allow_multi_gw_hwaddr below, are what /sys/kernel/arp_project shows
 * and the values a new network namespace starts out with. What decides
 * is the namespace's own copy: writing a file in /sys/kernel/arp_project
 * sets it in every namespace, and a namespace changes its own with
 * net.ipv4.arp_project.*, see arp_gw_sysctl_init(). Read with
 * ARP_CFG(), written with WRITE_ONCE().
 */
struct arp_gw_cfg {
	int		enable;
	int		print_info;
	int		ignore_by_request;
	int		ignore_by_reply;
	int		ignore_proxy;
	int		ignore_redirect;
	int		allow_change;
	int		allow_multi;
	unsigned int	attacker_timeout;
};

static struct arp_gw_cfg *arp_cfg(const struct net *net);
#define ARP_CFG(net, field)	READ_ONCE(arp_cfg(net)->field)

/*
 * Any user can make a network namespace of their own and have it log:
 * write its sysctls as often as they like, turn print_arp_info on for
 * it, claim the gateway on a link of its own. Its lines must neither
 * pass for the host's nor push the host's out of the log.
 *
 * So a line about a namespace other than init_net ends with
 * arp_log_tag(), " in namespace N" with N its inode number as
 * /proc/PID/ns/net shows it, and init_net's lines stay as they were. A
 * device name and an address can be made to look like the host's, the
 * end of the line cannot.
 *
 * And at each call site the namespaces other than init_net take their
 * rate limit from a budget of their own, which they share, rather than
 * from the one init_net's lines take theirs from. However much they
 * log, the host's lines keep their budget; however many namespaces a
 * user makes, the site prints no more than one budget for all of them.
 *
 * One namespace can log from many sites at once, though, and as fast as
 * it writes its sysctls or is sent forged packets. So what the sites
 * print for those namespaces also takes from arp_ns_rs, one total for
 * all sites.
 *
 * arp_ns_info_verdict() and arp_ns_warn_verdict() leave that total out.
 * They are for what arp_project did about a gateway: a verification it
 * opened and what that ended in, a change to what is protected or
 * blocked, a gateway left without a record, an entry it threw out of the
 * ARP table. One namespace filling five sites uses up the total, and the
 * others would be attacked without a word in the log. A line about a
 * packet that was only refused, or about a setting that was written, does
 * not belong there.
 *
 * Whoever runs a namespace can bring those about as well, over and over,
 * on links of its own. What bounds the lines is not that they are rare
 * but that there are fewer than thirty such sites, each printing at most
 * ten lines and one saying how many it held back in five seconds,
 * whatever the namespaces do.
 *
 * A namespace can still use up what the other namespaces get at a site.
 * Giving each its own would need a budget per site in every namespace.
 *
 * Both kinds rate limit init_net as pr_*_ratelimited() does.
 * arp_ns_info() leaves init_net alone, for the lines that were not rate
 * limited there before, such as those of its sysctls, which only its
 * administrator writes.
 */
static const char *arp_log_tag(const struct net *net);

/*
 * ___ratelimit() for a line about a namespace other than init_net, which
 * takes from rs and from the budget shared behind it. ___ratelimit()
 * prints how many lines rs held back past every budget, so with one rs
 * in each namespace that is a line from each of them, however many a
 * user makes. rs has RATELIMIT_MSG_ON_RELEASE set to keep it quiet, and
 * the line is printed here, out of the shared budget like any other. A
 * count there is no room for is kept for the next time. What the shared
 * budget held back is still printed by ___ratelimit(), once an interval,
 * under a name that cannot be taken for a line about init_net. The
 * budgets of the call sites in arp_ns_printk() work the same way, with
 * arp_ns_rs behind them, or with shared NULL for a verdict, which has
 * only rs to take from.
 */
static bool arp_ns_ratelimit(struct ratelimit_state *rs,
			     struct ratelimit_state *shared,
			     const char *func, const char *tag)
{
	static const char others[] = "arp_project: other namespaces";
	int missed;

	if (!___ratelimit(rs, func) ||
	    (shared && !___ratelimit(shared, others)))
		return false;

	if (ratelimit_state_get_miss(rs) &&
	    (!shared || ___ratelimit(shared, others))) {
		missed = ratelimit_state_reset_miss(rs);
		if (missed)
			pr_warn(ARP_PROJECT "%s: %d callbacks suppressed%s\n",
				func, missed, tag);
	}

	return true;
}

static DEFINE_RATELIMIT_STATE(arp_ns_rs, DEFAULT_RATELIMIT_INTERVAL,
			      5 * DEFAULT_RATELIMIT_BURST);

/* Whether the line was printed is the value, for one to be logged once. */
#define arp_ns_printk(net, limit_init, shared, fmt, ...)		\
({									\
	static DEFINE_RATELIMIT_STATE(_init_rs,				\
				      DEFAULT_RATELIMIT_INTERVAL,	\
				      DEFAULT_RATELIMIT_BURST);		\
	static struct ratelimit_state _ns_rs =				\
		RATELIMIT_STATE_INIT_FLAGS(_ns_rs,			\
					   DEFAULT_RATELIMIT_INTERVAL,	\
					   DEFAULT_RATELIMIT_BURST,	\
					   RATELIMIT_MSG_ON_RELEASE);	\
	bool _ok = net_eq((net), &init_net) ?				\
		   (!(limit_init) || __ratelimit(&_init_rs)) :		\
		   arp_ns_ratelimit(&_ns_rs, shared, __func__,		\
				    " in other namespaces");		\
									\
	if (_ok)							\
		printk(fmt, ##__VA_ARGS__);				\
	_ok;								\
})

#define arp_ns_info_ratelimited(net, fmt, ...)				\
	arp_ns_printk(net, true, &arp_ns_rs, KERN_INFO pr_fmt(fmt),	\
		      ##__VA_ARGS__)
#define arp_ns_warn_ratelimited(net, fmt, ...)				\
	arp_ns_printk(net, true, &arp_ns_rs, KERN_WARNING pr_fmt(fmt),	\
		      ##__VA_ARGS__)
#define arp_ns_info(net, fmt, ...)					\
	arp_ns_printk(net, false, &arp_ns_rs, KERN_INFO pr_fmt(fmt),	\
		      ##__VA_ARGS__)
#define arp_ns_info_verdict(net, fmt, ...)				\
	arp_ns_printk(net, true, NULL, KERN_INFO pr_fmt(fmt),		\
		      ##__VA_ARGS__)
#define arp_ns_warn_verdict(net, fmt, ...)				\
	arp_ns_printk(net, true, NULL, KERN_WARNING pr_fmt(fmt),	\
		      ##__VA_ARGS__)

/*
 *	Interface to generic neighbour cache.
 */
static u32 arp_hash(const void *pkey, const struct net_device *dev, __u32 *hash_rnd);
static bool arp_key_eq(const struct neighbour *n, const void *pkey);
static int arp_constructor(struct neighbour *neigh);
static void arp_solicit(struct neighbour *neigh, struct sk_buff *skb);
static void arp_gw_asked(struct net_device *dev, __be32 target,
			 const u8 *dst_hw);	/* arp_project */
static void arp_error_report(struct neighbour *neigh, struct sk_buff *skb);
static void parp_redo(struct sk_buff *skb);
static int arp_is_multicast(const void *pkey);

static const struct neigh_ops arp_generic_ops = {
	.family =		AF_INET,
	.solicit =		arp_solicit,
	.error_report =		arp_error_report,
	.output =		neigh_resolve_output,
	.connected_output =	neigh_connected_output,
};

static const struct neigh_ops arp_hh_ops = {
	.family =		AF_INET,
	.solicit =		arp_solicit,
	.error_report =		arp_error_report,
	.output =		neigh_resolve_output,
	.connected_output =	neigh_resolve_output,
};

static const struct neigh_ops arp_direct_ops = {
	.family =		AF_INET,
	.output =		neigh_direct_output,
	.connected_output =	neigh_direct_output,
};

static struct neigh_table arp_tbl = {
	.family		= AF_INET,
	.key_len	= 4,
	.protocol	= cpu_to_be16(ETH_P_IP),
	.hash		= arp_hash,
	.key_eq		= arp_key_eq,
	.constructor	= arp_constructor,
	.proxy_redo	= parp_redo,
	.is_multicast	= arp_is_multicast,
	.id		= "arp_cache",
	.parms		= {
		.tbl			= &arp_tbl,
		.reachable_time		= 30 * HZ,
		.data	= {
			[NEIGH_VAR_MCAST_PROBES] = 3,
			[NEIGH_VAR_UCAST_PROBES] = 3,
			[NEIGH_VAR_RETRANS_TIME] = 1 * HZ,
			[NEIGH_VAR_BASE_REACHABLE_TIME] = 30 * HZ,
			[NEIGH_VAR_DELAY_PROBE_TIME] = 5 * HZ,
			[NEIGH_VAR_INTERVAL_PROBE_TIME_MS] = 5 * HZ,
			[NEIGH_VAR_GC_STALETIME] = 60 * HZ,
			[NEIGH_VAR_QUEUE_LEN_BYTES] = SK_WMEM_DEFAULT,
			[NEIGH_VAR_PROXY_QLEN] = 64,
			[NEIGH_VAR_ANYCAST_DELAY] = 1 * HZ,
			[NEIGH_VAR_PROXY_DELAY]	= (8 * HZ) / 10,
			[NEIGH_VAR_LOCKTIME] = 1 * HZ,
		},
	},
	.gc_interval	= 30 * HZ,
	.gc_thresh1	= 128,
	.gc_thresh2	= 512,
	.gc_thresh3	= 1024,
};

int arp_mc_map(__be32 addr, u8 *haddr, struct net_device *dev, int dir)
{
	switch (dev->type) {
	case ARPHRD_ETHER:
	case ARPHRD_FDDI:
	case ARPHRD_IEEE802:
		ip_eth_mc_map(addr, haddr);
		return 0;
	case ARPHRD_INFINIBAND:
		ip_ib_mc_map(addr, dev->broadcast, haddr);
		return 0;
	case ARPHRD_IPGRE:
		ip_ipgre_mc_map(addr, dev->broadcast, haddr);
		return 0;
	default:
		if (dir) {
			memcpy(haddr, dev->broadcast, dev->addr_len);
			return 0;
		}
	}
	return -EINVAL;
}


static u32 arp_hash(const void *pkey,
		    const struct net_device *dev,
		    __u32 *hash_rnd)
{
	return arp_hashfn(pkey, dev, hash_rnd);
}

static bool arp_key_eq(const struct neighbour *neigh, const void *pkey)
{
	return neigh_key_eq32(neigh, pkey);
}

static int arp_constructor(struct neighbour *neigh)
{
	struct net_device *dev = neigh->dev;
	struct net *net = dev_net(dev);
	u32 inaddr_any = INADDR_ANY;
	struct neigh_parms *parms;
	struct in_device *in_dev;
	struct neigh_table *tbl;
	__be32 addr;

	tbl = arp_table(net);

	if (dev->flags & (IFF_LOOPBACK | IFF_POINTOPOINT))
		memcpy(neigh->primary_key, &inaddr_any, tbl->key_len);

	addr = *(__be32 *)neigh->primary_key;
	rcu_read_lock();
	in_dev = __in_dev_get_rcu(dev);
	if (!in_dev) {
		rcu_read_unlock();
		return -EINVAL;
	}

	neigh->type = inet_addr_type_dev_table(net, dev, addr);

	parms = in_dev->arp_parms;
	__neigh_parms_put(neigh->parms);
	neigh->parms = neigh_parms_clone(parms);
	rcu_read_unlock();

	if (!dev->header_ops) {
		neigh->nud_state = NUD_NOARP;
		neigh->ops = &arp_direct_ops;
		neigh->output = neigh_direct_output;
	} else {
		/* Good devices (checked by reading texts, but only Ethernet is
		   tested)

		   ARPHRD_ETHER: (ethernet, apfddi)
		   ARPHRD_FDDI: (fddi)
		   ARPHRD_IEEE802: (tr)
		   ARPHRD_METRICOM: (strip)
		   ARPHRD_ARCNET:
		   etc. etc. etc.

		   ARPHRD_IPDDP will also work, if author repairs it.
		   I did not it, because this driver does not work even
		   in old paradigm.
		 */

		if (neigh->type == RTN_MULTICAST) {
			neigh->nud_state = NUD_NOARP;
			arp_mc_map(addr, neigh->ha, dev, 1);
		} else if (dev->flags & (IFF_NOARP | IFF_LOOPBACK)) {
			neigh->nud_state = NUD_NOARP;
			memcpy(neigh->ha, dev->dev_addr, dev->addr_len);
		} else if (neigh->type == RTN_BROADCAST ||
			   (dev->flags & IFF_POINTOPOINT)) {
			neigh->nud_state = NUD_NOARP;
			memcpy(neigh->ha, dev->broadcast, dev->addr_len);
		}

		if (dev->header_ops->cache)
			neigh->ops = &arp_hh_ops;
		else
			neigh->ops = &arp_generic_ops;

		if (neigh->nud_state & NUD_VALID)
			neigh->output = neigh->ops->connected_output;
		else
			neigh->output = neigh->ops->output;
	}
	return 0;
}

static void arp_error_report(struct neighbour *neigh, struct sk_buff *skb)
{
	dst_link_failure(skb);
	kfree_skb_reason(skb, SKB_DROP_REASON_NEIGH_FAILED);
}

/*
 * arp_project
 *
 * Print ARP packet informations
 *
 * @dev - net device
 * @arp - arp header
 * @is_send - 0: Received ARP, 1: Sending ARP
 */
static void arp_print_info(struct net_device *dev, struct arphdr *arp,
			   int is_send)
{
	unsigned char *arp_ptr;
	unsigned char *sha, *tha = NULL;
	unsigned char *sip, *tip;
	const char *tag = arp_log_tag(dev_net(dev));
	const char *op;

	arp_ptr = (unsigned char *)(arp + 1);
	sha = arp_ptr;
	arp_ptr += dev->addr_len;
	sip = arp_ptr;
	arp_ptr += 4;
	switch (dev->type) {
#if IS_ENABLED(CONFIG_FIREWIRE_NET)
	case ARPHRD_IEEE1394:
		break;
#endif
	default:
		tha = arp_ptr;
		arp_ptr += dev->addr_len;
	}
	tip = arp_ptr;

	if (arp->ar_op == htons(ARPOP_REQUEST))
		op = "request";
	else if (arp->ar_op == htons(ARPOP_REPLY))
		op = "reply";
	else
		op = "other";

	/*
	 * One line per packet: separate lines from packets printed on two
	 * CPUs at once would interleave and could no longer be told apart.
	 * The namespace goes in front, after the function, as the line is
	 * looked for by what it ends with: "arp_print_info - in namespace
	 * N: received request on eth0 ...".
	 */
	if (tha)
		pr_info(ARP_PROJECT "%s -%s%s %s %s on %s (%*phC): sender %*phC %pI4, target %*phC %pI4\n",
			__func__, tag, *tag ? ":" : "",
			is_send ? "sending" : "received", op,
			dev->name, dev->addr_len, dev->dev_addr,
			dev->addr_len, sha, sip, dev->addr_len, tha, tip);
	else
		pr_info(ARP_PROJECT "%s -%s%s %s %s on %s (%*phC): sender %*phC %pI4, target none %pI4\n",
			__func__, tag, *tag ? ":" : "",
			is_send ? "sending" : "received", op,
			dev->name, dev->addr_len, dev->dev_addr,
			dev->addr_len, sha, sip, tip);
}

/*
 * print_arp_info has budgets of its own. Taking net_ratelimit()'s would
 * let a flood of ARP use up what every other networking message in the
 * kernel shares. Each namespace has its own, see arp_print_ok(), so a
 * namespace flooded with ARP leaves the packets of the others in the
 * log. The namespaces other than init_net also take from arp_print_rs,
 * which they share, so that many namespaces cannot fill the log between
 * them; it is larger than one namespace's, so a single namespace cannot
 * use it up. The lines saying how many packets were left out are taken
 * from it as well, see arp_ns_ratelimit().
 */
#define ARP_PRINT_INTERVAL	(5 * HZ)
#define ARP_PRINT_BURST		10
static DEFINE_RATELIMIT_STATE(arp_print_rs, ARP_PRINT_INTERVAL,
			      5 * ARP_PRINT_BURST);
static bool arp_print_ok(const struct net *net);

static int __arp_xmit(struct sk_buff *skb);

/*
 * Create and send an arp packet.
 *
 * arp_project: returns 0 once the packet is handed to the device, see
 * __arp_xmit().
 */
static int arp_send_dst(int type, int ptype, __be32 dest_ip,
			struct net_device *dev, __be32 src_ip,
			const unsigned char *dest_hw,
			const unsigned char *src_hw,
			const unsigned char *target_hw,
			struct dst_entry *dst)
{
	struct sk_buff *skb;

	/* arp on this interface. */
	if (dev->flags & IFF_NOARP)
		return -EINVAL;

	skb = arp_create(type, ptype, dest_ip, dev, src_ip,
			 dest_hw, src_hw, target_hw);
	if (!skb)
		return -ENOMEM;

	/*
	 * arp_project
	 *
	 * One rate limit check per packet, so a flood of ARP leaves a few
	 * packets in the log rather than thousands.
	 */
	if (ARP_CFG(dev_net(dev), enable) && ARP_CFG(dev_net(dev), print_info) &&
	    arp_print_ok(dev_net(dev)))
		arp_print_info(dev, arp_hdr(skb), 1);

	skb_dst_set(skb, dst_clone(dst));
	return __arp_xmit(skb);
}

void arp_send(int type, int ptype, __be32 dest_ip,
	      struct net_device *dev, __be32 src_ip,
	      const unsigned char *dest_hw, const unsigned char *src_hw,
	      const unsigned char *target_hw)
{
	arp_send_dst(type, ptype, dest_ip, dev, src_ip, dest_hw, src_hw,
		     target_hw, NULL);
}
EXPORT_SYMBOL(arp_send);

static void arp_solicit(struct neighbour *neigh, struct sk_buff *skb)
{
	__be32 saddr = 0;
	u8 dst_ha[MAX_ADDR_LEN], *dst_hw = NULL;
	struct net_device *dev = neigh->dev;
	__be32 target = *(__be32 *)neigh->primary_key;
	int probes = atomic_read(&neigh->probes);
	struct in_device *in_dev;
	struct dst_entry *dst = NULL;

	rcu_read_lock();
	in_dev = __in_dev_get_rcu(dev);
	if (!in_dev) {
		rcu_read_unlock();
		return;
	}
	switch (IN_DEV_ARP_ANNOUNCE(in_dev)) {
	default:
	case 0:		/* By default announce any local IP */
		if (skb && inet_addr_type_dev_table(dev_net(dev), dev,
					  ip_hdr(skb)->saddr) == RTN_LOCAL)
			saddr = ip_hdr(skb)->saddr;
		break;
	case 1:		/* Restrict announcements of saddr in same subnet */
		if (!skb)
			break;
		saddr = ip_hdr(skb)->saddr;
		if (inet_addr_type_dev_table(dev_net(dev), dev,
					     saddr) == RTN_LOCAL) {
			/* saddr should be known to target */
			if (inet_addr_onlink(in_dev, target, saddr))
				break;
		}
		saddr = 0;
		break;
	case 2:		/* Avoid secondary IPs, get a primary/preferred one */
		break;
	}
	rcu_read_unlock();

	if (!saddr)
		saddr = inet_select_addr(dev, target, RT_SCOPE_LINK);

	probes -= NEIGH_VAR(neigh->parms, UCAST_PROBES);
	if (probes < 0) {
		if (!(READ_ONCE(neigh->nud_state) & NUD_VALID))
			pr_debug("trying to ucast probe in NUD_INVALID\n");
		neigh_ha_snapshot(dst_ha, neigh, dev);
		dst_hw = dst_ha;
	} else {
		probes -= NEIGH_VAR(neigh->parms, APP_PROBES);
		if (probes < 0) {
			neigh_app_ns(neigh);
			return;
		}
	}

	if (skb && !(dev->priv_flags & IFF_XMIT_DST_RELEASE))
		dst = skb_dst(skb);
	arp_gw_asked(dev, target, dst_hw);	/* arp_project */
	arp_send_dst(ARPOP_REQUEST, ETH_P_ARP, target, dev, saddr,
		     dst_hw, dev->dev_addr, NULL, dst);
}

static int arp_ignore(struct in_device *in_dev, __be32 sip, __be32 tip)
{
	struct net *net = dev_net(in_dev->dev);
	int scope;

	switch (IN_DEV_ARP_IGNORE(in_dev)) {
	case 0:	/* Reply, the tip is already validated */
		return 0;
	case 1:	/* Reply only if tip is configured on the incoming interface */
		sip = 0;
		scope = RT_SCOPE_HOST;
		break;
	case 2:	/*
		 * Reply only if tip is configured on the incoming interface
		 * and is in same subnet as sip
		 */
		scope = RT_SCOPE_HOST;
		break;
	case 3:	/* Do not reply for scope host addresses */
		sip = 0;
		scope = RT_SCOPE_LINK;
		in_dev = NULL;
		break;
	case 4:	/* Reserved */
	case 5:
	case 6:
	case 7:
		return 0;
	case 8:	/* Do not reply */
		return 1;
	default:
		return 0;
	}
	return !inet_confirm_addr(net, in_dev, sip, tip, scope);
}

static int arp_accept(struct in_device *in_dev, __be32 sip)
{
	struct net *net = dev_net(in_dev->dev);
	int scope = RT_SCOPE_LINK;

	switch (IN_DEV_ARP_ACCEPT(in_dev)) {
	case 0: /* Don't create new entries from garp */
		return 0;
	case 1: /* Create new entries from garp */
		return 1;
	case 2: /* Create a neighbor in the arp table only if sip
		 * is in the same subnet as an address configured
		 * on the interface that received the garp message
		 */
		return !!inet_confirm_addr(net, in_dev, sip, 0, scope);
	default:
		return 0;
	}
}

static int arp_filter(__be32 sip, __be32 tip, struct net_device *dev)
{
	struct rtable *rt;
	int flag = 0;
	/*unsigned long now; */
	struct net *net = dev_net(dev);

	rt = ip_route_output(net, sip, tip, 0, l3mdev_master_ifindex_rcu(dev),
			     RT_SCOPE_UNIVERSE);
	if (IS_ERR(rt))
		return 1;
	if (rt->dst.dev != dev) {
		__NET_INC_STATS(net, LINUX_MIB_ARPFILTER);
		flag = 1;
	}
	ip_rt_put(rt);
	return flag;
}

/*
 * Check if we can use proxy ARP for this path
 */
static inline int arp_fwd_proxy(struct in_device *in_dev,
				struct net_device *dev,	struct rtable *rt)
{
	struct in_device *out_dev;
	int imi, omi = -1;

	if (rt->dst.dev == dev)
		return 0;

	if (!IN_DEV_PROXY_ARP(in_dev))
		return 0;
	imi = IN_DEV_MEDIUM_ID(in_dev);
	if (imi == 0)
		return 1;
	if (imi == -1)
		return 0;

	/* place to check for proxy_arp for routes */

	out_dev = __in_dev_get_rcu(rt->dst.dev);
	if (out_dev)
		omi = IN_DEV_MEDIUM_ID(out_dev);

	return omi != imi && omi != -1;
}

/*
 * Check for RFC3069 proxy arp private VLAN (allow to send back to same dev)
 *
 * RFC3069 supports proxy arp replies back to the same interface.  This
 * is done to support (ethernet) switch features, like RFC 3069, where
 * the individual ports are not allowed to communicate with each
 * other, BUT they are allowed to talk to the upstream router.  As
 * described in RFC 3069, it is possible to allow these hosts to
 * communicate through the upstream router, by proxy_arp'ing.
 *
 * RFC 3069: "VLAN Aggregation for Efficient IP Address Allocation"
 *
 *  This technology is known by different names:
 *    In RFC 3069 it is called VLAN Aggregation.
 *    Cisco and Allied Telesyn call it Private VLAN.
 *    Hewlett-Packard call it Source-Port filtering or port-isolation.
 *    Ericsson call it MAC-Forced Forwarding (RFC Draft).
 *
 */
static inline int arp_fwd_pvlan(struct in_device *in_dev,
				struct net_device *dev,	struct rtable *rt,
				__be32 sip, __be32 tip)
{
	/* Private VLAN is only concerned about the same ethernet segment */
	if (rt->dst.dev != dev)
		return 0;

	/* Don't reply on self probes (often done by windowz boxes)*/
	if (sip == tip)
		return 0;

	if (IN_DEV_PROXY_ARP_PVLAN(in_dev))
		return 1;
	else
		return 0;
}

/*
 *	Interface to link layer: send routine and receive handler.
 */

/*
 *	Create an arp packet. If dest_hw is not set, we create a broadcast
 *	message.
 */
struct sk_buff *arp_create(int type, int ptype, __be32 dest_ip,
			   struct net_device *dev, __be32 src_ip,
			   const unsigned char *dest_hw,
			   const unsigned char *src_hw,
			   const unsigned char *target_hw)
{
	struct sk_buff *skb;
	struct arphdr *arp;
	unsigned char *arp_ptr;
	int hlen = LL_RESERVED_SPACE(dev);
	int tlen = dev->needed_tailroom;

	/*
	 *	Allocate a buffer
	 */

	skb = alloc_skb(arp_hdr_len(dev) + hlen + tlen, GFP_ATOMIC);
	if (!skb)
		return NULL;

	skb_reserve(skb, hlen);
	skb_reset_network_header(skb);
	skb_put(skb, arp_hdr_len(dev));
	skb->dev = dev;
	skb->protocol = htons(ETH_P_ARP);
	if (!src_hw)
		src_hw = dev->dev_addr;
	if (!dest_hw)
		dest_hw = dev->broadcast;

	/* Fill the device header for the ARP frame.
	 * Note: skb->head can be changed.
	 */
	if (dev_hard_header(skb, dev, ptype, dest_hw, src_hw, skb->len) < 0)
		goto out;

	arp = arp_hdr(skb);
	/*
	 * Fill out the arp protocol part.
	 *
	 * The arp hardware type should match the device type, except for FDDI,
	 * which (according to RFC 1390) should always equal 1 (Ethernet).
	 */
	/*
	 *	Exceptions everywhere. AX.25 uses the AX.25 PID value not the
	 *	DIX code for the protocol. Make these device structure fields.
	 */
	switch (dev->type) {
	default:
		arp->ar_hrd = htons(dev->type);
		arp->ar_pro = htons(ETH_P_IP);
		break;

#if IS_ENABLED(CONFIG_AX25)
	case ARPHRD_AX25:
		arp->ar_hrd = htons(ARPHRD_AX25);
		arp->ar_pro = htons(AX25_P_IP);
		break;

#if IS_ENABLED(CONFIG_NETROM)
	case ARPHRD_NETROM:
		arp->ar_hrd = htons(ARPHRD_NETROM);
		arp->ar_pro = htons(AX25_P_IP);
		break;
#endif
#endif

#if IS_ENABLED(CONFIG_FDDI)
	case ARPHRD_FDDI:
		arp->ar_hrd = htons(ARPHRD_ETHER);
		arp->ar_pro = htons(ETH_P_IP);
		break;
#endif
	}

	arp->ar_hln = dev->addr_len;
	arp->ar_pln = 4;
	arp->ar_op = htons(type);

	arp_ptr = (unsigned char *)(arp + 1);

	memcpy(arp_ptr, src_hw, dev->addr_len);
	arp_ptr += dev->addr_len;
	memcpy(arp_ptr, &src_ip, 4);
	arp_ptr += 4;

	switch (dev->type) {
#if IS_ENABLED(CONFIG_FIREWIRE_NET)
	case ARPHRD_IEEE1394:
		break;
#endif
	default:
		if (target_hw)
			memcpy(arp_ptr, target_hw, dev->addr_len);
		else
			memset(arp_ptr, 0, dev->addr_len);
		arp_ptr += dev->addr_len;
	}
	memcpy(arp_ptr, &dest_ip, 4);

	return skb;

out:
	kfree_skb(skb);
	return NULL;
}
EXPORT_SYMBOL(arp_create);

static int arp_xmit_finish(struct net *net, struct sock *sk, struct sk_buff *skb)
{
	return dev_queue_xmit(skb);
}

/*
 *	Send an arp packet.
 *
 *	arp_project: returns 0 once the packet is handed to the device, or
 *	what kept it from going out: NF_ARP_OUT dropping it, or the device's
 *	egress or qdisc. A probe that never went out cannot be answered.
 */
static int __arp_xmit(struct sk_buff *skb)
{
	int rc;

	rcu_read_lock();
	/* Send it off, maybe filter it using firewalling first.  */
	rc = NF_HOOK(NFPROTO_ARP, NF_ARP_OUT,
		     dev_net_rcu(skb->dev), NULL, skb, NULL, skb->dev,
		     arp_xmit_finish);
	rcu_read_unlock();

	return net_xmit_eval(rc);
}

void arp_xmit(struct sk_buff *skb)
{
	__arp_xmit(skb);
}
EXPORT_SYMBOL(arp_xmit);

static bool arp_is_garp(struct net *net, struct net_device *dev,
			int *addr_type, __be16 ar_op,
			__be32 sip, __be32 tip,
			unsigned char *sha, unsigned char *tha)
{
	bool is_garp = tip == sip;

	/* Gratuitous ARP _replies_ also require target hwaddr to be
	 * the same as source.
	 */
	if (is_garp && ar_op == htons(ARPOP_REPLY))
		is_garp =
			/* IPv4 over IEEE 1394 doesn't provide target
			 * hardware address field in its ARP payload.
			 */
			tha &&
			!memcmp(tha, sha, dev->addr_len);

	if (is_garp) {
		*addr_type = inet_addr_type_dev_table(net, dev, sip);
		if (*addr_type != RTN_UNICAST)
			is_garp = false;
	}
	return is_garp;
}

/*
 *	Process an arp request.
 */

/*
 * arp_project
 *
 * The sender hardware address lives in the ARP payload, where whoever
 * sent the frame chose it. A packet whose Ethernet source disagrees
 * with it is never used as evidence about anybody.
 *
 * Link types whose header is not an Ethernet header are accepted as
 * before, since there is nothing to compare against.
 */
static bool arp_sha_matches_link(const struct sk_buff *skb,
				 const unsigned char *sha)
{
	const struct net_device *dev = skb->dev;

	if (dev->type != ARPHRD_ETHER)
		return true;

	if (!skb_mac_header_was_set(skb))
		return false;

	return !memcmp(eth_hdr(skb)->h_source, sha, dev->addr_len);
}

/*
 * arp_project
 *
 * Gateway records. One for every gateway the routes of a device go
 * through, kept on a list that hangs off the device's in_device.
 *
 * The protected address is the only hardware address a gateway is
 * allowed to have. It is taken from the first answer to this host's own
 * request for the gateway, or from an entry the administrator set, and
 * nothing arriving on the wire can move it.
 *
 * Which gateways a device has is for the routing table to say, so the
 * list follows the routes rather than the packets. The FIB calls
 * arp_gw_routes_changed() whenever a nexthop joins or leaves a device,
 * and so does the nexthop notifier for "ip nexthop" objects; a work item
 * then walks the routes and brings every list in line, at most once
 * every ARP_GW_SYNC_GAP. Records are only made there, in process context
 * under RTNL, so the receive path only ever finds records that are
 * already there and allocates nothing. Routes are set by whoever
 * administers the namespace, so nothing arriving on the wire can make a
 * list grow.
 *
 * A gateway whose last route goes away keeps its record, marked as no
 * longer routed and left out of every decision. Routes come and go with
 * the link, and a gateway that comes back finds what was learned about
 * it still there instead of being learned again, unguarded. Past
 * ARP_GW_UNROUTED_MAX of those on a device the oldest gives way. What
 * comes back is marked rejoined until its protected address answers
 * again, so that a host moved to another network can still take the
 * gateway it finds there.
 */
#define ARP_GW_ROUTED_MAX	64
#define ARP_GW_UNROUTED_MAX	8
#define ARP_GW_ALT_MACS		8
#define ARP_VERIFY_ROUNDS	3
#define ARP_VERIFY_INTERVAL	HZ

/*
 * The rounds run on time, not on the claimant's packets: a work item of
 * the namespace sends the next pair of probes once ARP_VERIFY_INTERVAL
 * has passed since the last, and reads the verdict ARP_VERIFY_INTERVAL
 * after the last round, so a claimant that goes quiet is judged all the
 * same. Work items run late under load; past this the verdict is read
 * off whatever the rounds did collect, however many of them went out.
 */
#define ARP_VERIFY_DEADLINE	((ARP_VERIFY_ROUNDS + 1) * ARP_VERIFY_INTERVAL)

/*
 * How long a refusal stands before the claimant is put through a
 * verification again. A refused claimant keeps talking, and every
 * packet of it would otherwise open a fresh verification, so the same
 * pair of probes would go out once an interval for as long as it kept
 * at it - without the verdict ever coming out differently. Long enough
 * that this stops costing probes, short enough that a gateway which
 * does come back is picked up without waiting for the link to change.
 */
#define ARP_VERIFY_HOLDOFF	(60 * ARP_VERIFY_INTERVAL)

/*
 * How long after a probe a reply is still taken as an answer to it.
 * ARP has nowhere to put a nonce, so this window is the only thing
 * tying a reply back to the request that asked for it.
 */
#define ARP_PROBE_WINDOW	msecs_to_jiffies(300)

/*
 * The protected address answering at all is enough: nothing on the wire
 * can stop a live gateway from replying to a request addressed to it.
 * A claimant has to answer more than once, because a reply that merely
 * looks like an answer can be manufactured.
 */
#define ARP_PROTECTED_ANSWERS	1
#define ARP_CLAIMANT_ANSWERS	2

/*
 * Every time a gateway record keeps is when something last happened,
 * never when something falls due, and 0 means it has not happened.
 * arp_stamp() is the time to write, which is never 0, and arp_within()
 * whether such a time is at most len ago.
 *
 * time_before() and time_after() only order two times less than
 * LONG_MAX jiffies apart. A 32-bit kernel goes past that in under 25
 * days at HZ=1000, after which a stale time reads as a future one, and
 * jiffies starts out five minutes short of wrapping, so for those five
 * minutes it reads as earlier than a 0 that was never written. Asking
 * only whether jiffies lies within len after the time keeps the answer
 * right however old the time is, except for len jiffies once in every
 * wrap of jiffies, which a 64-bit kernel never reaches.
 */
static inline unsigned long arp_stamp(void)
{
	return jiffies ?: 1;
}

static inline bool arp_within(unsigned long stamp, unsigned long len)
{
	return stamp && time_in_range(jiffies, stamp, stamp + len);
}

/*
 * The first jiffy at which arp_within(stamp, len) no longer holds, or
 * jiffies when that has already come. Always between now and len + 1
 * from now, so two of these can be ordered with time_before().
 */
static inline unsigned long arp_after(unsigned long stamp, unsigned long len)
{
	return arp_within(stamp, len) ? stamp + len + 1 : jiffies;
}

struct arp_gw_rec {
	struct list_head	list;		/* on arp_gw_dev.recs */
	struct rcu_head		rcu;

	/* The gateway. Fixed once the record is on the list. */
	__be32			gw;

	/*
	 * Whether a route still goes through gw. Written by the route sync
	 * under RTNL and read without a lock by the receive path, which
	 * only consults records that have it set.
	 */
	bool			routed;

	/*
	 * Route sync bookkeeping, under RTNL only. unrouted_at is only
	 * ever compared with another record's, so it is kept in 64 bits,
	 * where two of them stay in order however far apart they are.
	 */
	bool			seen;
	u64			unrouted_at;

	/*
	 * The gateway's entry is to be settled again after a grace period,
	 * see arp_gw_settle_late(). Used by the sync work only.
	 */
	bool			unsettled;

	/*
	 * Passed over by arp_gw_recheck_net() for want of a nexthop. The
	 * next walk makes up for it if a route is back by then. Under RTNL.
	 */
	bool			passed;

	/*
	 * How many nexthops go through gw, under RTNL only. Each walk of
	 * the routes counts them afresh, and in between they are counted
	 * as they join and leave, see arp_gw_nexthop_joined().
	 */
	unsigned int		nexthops;

	spinlock_t	lock;

	/*
	 * When this host last asked the whole link who the gateway is.
	 * arp_solicit() writes it without the lock, so it is kept out of
	 * the group below, whose memset() would race with that.
	 */
	unsigned long	asked_at;

	/*
	 * The link is being asked for the gateway's extern_valid entry, see
	 * arp_gw_ask_link(): the address the entry holds, when the last of
	 * the asks requests in a row went out, and whether the log has been
	 * told that they go unanswered. Under the lock. Not in the group
	 * below, so that writing clear_gw_hwaddr over and over does not
	 * send a request for each time.
	 */
	bool		asking;
	bool		ask_told;
	u8		asks;
	unsigned long	ask_at;
	unsigned char	ask_hwaddr[MAX_ADDR_LEN];

	/*
	 * Everything else the record knows about a gateway, grouped so that
	 * __arp_gw_reset() can clear it in one go without reaching the
	 * lock. The members are still named directly.
	 */
	struct_group(state,

	u8		addr_len;

	bool		protected;
	unsigned char	protected_hwaddr[MAX_ADDR_LEN];

	/*
	 * When and whom this host last asked alone. Written under the lock,
	 * so the time never goes with half of another address.
	 */
	unsigned long	asked_one_at;
	unsigned char	asked_one_hwaddr[MAX_ADDR_LEN];

	/*
	 * Verification of a competing claim. round_at is when the last
	 * round went out, 0 before the first.
	 */
	bool		verifying;
	u8		round;
	u8		protected_replies;
	u8		claimant_replies;
	unsigned long	round_at;
	/* When this verification started, for the deadline below. */
	unsigned long	verify_start;
	/* When the last probe went out, cleared once an answer is taken. */
	unsigned long	protected_probe_at;
	unsigned long	claimant_probe_at;
	unsigned char	claimant_hwaddr[MAX_ADDR_LEN];
	/*
	 * Set when another claimant answered the broadcast while this
	 * verification was open and it started over on the newer one.
	 * The probes then only ever reach whichever answered last, which
	 * an attacker can always arrange to be, so with the protected
	 * address silent the verdict cannot say which of them is the
	 * gateway. See ARP_GW_CONTESTED.
	 */
	bool		contested;
	/* A probe to that side did not go out, see arp_gw_probe_round(). */
	bool		protected_unsent;
	bool		claimant_unsent;

	/*
	 * Further hardware addresses accepted for this gateway, for a
	 * gateway that answers from more than one port (an HA pair sharing
	 * the address, a bonded link). Only filled when
	 * allow_multi_gw_hwaddr is set.
	 */
	u8		alt_count;
	unsigned char	alt_hwaddr[ARP_GW_ALT_MACS][MAX_ADDR_LEN];

	/*
	 * When the last pair of probes went out, kept across verification
	 * restarts as a rate limit. A claimant whose address changes with
	 * every packet resets the verification each time; without this the
	 * receive path would send a fresh pair of probes on every such
	 * packet. This bounds them to one pair per interval however often
	 * the claim restarts.
	 */
	unsigned long	probe_at;

	/*
	 * The claimant the last verification refused, and when. The
	 * refusal stands for ARP_VERIFY_HOLDOFF without asking again. The
	 * address is denied either way; this only keeps the verification
	 * from being run over and over on a claimant that has already been
	 * judged.
	 */
	bool		refused;
	unsigned long	refused_at;
	unsigned char	refused_hwaddr[MAX_ADDR_LEN];

	/*
	 * Set when a route goes through the gateway again after none did,
	 * cleared by the first verdict after that, other than a contested
	 * one, or by the protected address answering something this host
	 * asked it. A host that leaves a network and joins another one
	 * finds a gateway at the same address there often enough, and the
	 * address protected on the old network then never answers again.
	 * Until the protected address has shown itself alive on the link
	 * it came back on, a claimant that proves itself while the
	 * protected address stays silent is taken as the gateway of the
	 * new network, whatever allow_gw_hwaddr_change says; otherwise the
	 * host would refuse the new gateway until clear_gw_hwaddr is
	 * written. A gateway that is still there, as after a link flap,
	 * answers its probe and keeps its address.
	 */
	bool		rejoined;

	);	/* struct_group(state) */
};

struct arp_gw_dev {
	struct list_head	recs;	/* RCU; changed under RTNL only */

	/*
	 * Under RTNL only: whether the last walk found more gateways than
	 * ARP_GW_ROUTED_MAX, and whether that has been logged since the
	 * device last had room for all of them, see arp_gw_no_room().
	 */
	bool			full;
	bool			full_logged;
};

static bool allow_gw_hwaddr_change;

/*
 * Called from inetdev_init() in process context, and from
 * in_dev_free_rcu() once the grace period after the in_device left its
 * device is over, so nobody can still be walking the list when it goes.
 */
struct arp_gw_dev *arp_gw_dev_alloc(void)
{
	struct arp_gw_dev *gd = kzalloc(sizeof(*gd), GFP_KERNEL_ACCOUNT);

	if (gd)
		INIT_LIST_HEAD(&gd->recs);

	return gd;
}

void arp_gw_dev_free(struct arp_gw_dev *gd)
{
	struct arp_gw_rec *rec, *tmp;

	if (!gd)
		return;

	list_for_each_entry_safe(rec, tmp, &gd->recs, list)
		kfree(rec);
	kfree(gd);
}

/*
 * The records of a device. Callers are in the receive path or under
 * rcu_read_lock() otherwise, which is what reading ip_ptr needs.
 */
static struct arp_gw_dev *arp_gw_dev_of(const struct net_device *dev)
{
	struct in_device *in_dev = __in_dev_get_rcu(dev);

	return in_dev ? in_dev->arp_gw : NULL;
}

/* The same, for the route sync, which holds RTNL instead. */
static struct arp_gw_dev *arp_gw_dev_rtnl(const struct net_device *dev)
{
	struct in_device *in_dev = __in_dev_get_rtnl(dev);

	return in_dev ? in_dev->arp_gw : NULL;
}

/*
 * The record of a gateway this device's routes go through, or NULL when
 * no route goes through ip. Callers are under rcu_read_lock(), which is
 * what keeps the record there for as long as they use it.
 */
static struct arp_gw_rec *arp_gw_find(const struct net_device *dev,
				      __be32 ip)
{
	struct arp_gw_dev *gd = arp_gw_dev_of(dev);
	struct arp_gw_rec *rec;

	if (!gd || !ip)
		return NULL;

	list_for_each_entry_rcu(rec, &gd->recs, list)
		if (rec->gw == ip && READ_ONCE(rec->routed))
			return rec;

	return NULL;
}

/*
 * This host is about to ask who a gateway is: the whole link when dst_hw
 * is NULL, or only dst_hw, the address the ARP table holds, when an
 * entry is being refreshed. Called from arp_solicit().
 */
static void arp_gw_asked(struct net_device *dev, __be32 target,
			 const u8 *dst_hw)
{
	struct arp_gw_rec *rec;

	if (!ARP_CFG(dev_net(dev), enable))
		return;

	rcu_read_lock();
	rec = arp_gw_find(dev, target);
	if (rec && !dst_hw) {
		WRITE_ONCE(rec->asked_at, arp_stamp());
	} else if (rec) {
		spin_lock_bh(&rec->lock);
		memcpy(rec->asked_one_hwaddr, dst_hw, dev->addr_len);
		WRITE_ONCE(rec->asked_one_at, arp_stamp());
		spin_unlock_bh(&rec->lock);
	}
	rcu_read_unlock();
}

/*
 * An ICMP redirect from old_gw says new_gw is the better next hop. When
 * old_gw is a gateway the routes of dev go through and new_gw is not, it
 * would hand that traffic to a host nobody vouched for, so it is refused.
 * Moving to another gateway of dev is left to the kernel as usual. The
 * caller is in the ICMP receive path, under rcu_read_lock() as
 * arp_gw_find() wants.
 */
bool arp_gw_redirect_refused(struct net_device *dev, __be32 old_gw,
			     __be32 new_gw)
{
	bool refused;

	if (!ARP_CFG(dev_net(dev), enable) ||
	    !ARP_CFG(dev_net(dev), ignore_redirect))
		return false;

	refused = arp_gw_find(dev, old_gw) && !arp_gw_find(dev, new_gw);
	if (refused) {
		trace_arp_gw_redirect(dev, old_gw, new_gw);
		arp_gw_count(dev, LINUX_MIB_ARPGWREDIRECTREFUSED);
		arp_ns_info_ratelimited(dev_net(dev), ARP_PROJECT
			"%s: %s refused an ICMP redirect from protected gateway %pI4 to unprotected %pI4%s\n",
			__func__, dev->name, &old_gw, &new_gw,
			arp_log_tag(dev_net(dev)));
	}

	return refused;
}

/*
 * Did this host ask for the answer sha just gave, at most window ago?
 * Either it asked the whole link, or it asked sha alone. Callers hold
 * rec->lock.
 */
static bool __arp_gw_asked_within(const struct arp_gw_rec *rec,
				  const unsigned char *sha, u8 addr_len,
				  unsigned long window)
{
	if (arp_within(READ_ONCE(rec->asked_at), window))
		return true;

	return arp_within(READ_ONCE(rec->asked_one_at), window) &&
	       !memcmp(rec->asked_one_hwaddr, sha, addr_len);
}

static bool __arp_gw_asked_for(const struct arp_gw_rec *rec,
			       const unsigned char *sha, u8 addr_len)
{
	return __arp_gw_asked_within(rec, sha, addr_len, ARP_PROBE_WINDOW);
}

/*
 * How long after asking the answer that is first learnt may come. The
 * kernel asks again every retrans_time and gives up after a few tries,
 * so on a link slower than ARP_PROBE_WINDOW (a satellite hop, an L2
 * tunnel) an answer that only lands later would never be taken, and the
 * gateway never learnt. Until something is protected the window is the
 * device's retrans_time when that is longer. Nothing is being decided
 * against anyone yet: the first answer in wins either way, and the
 * verdicts keep ARP_PROBE_WINDOW. Called under rcu_read_lock().
 */
static unsigned long arp_gw_learn_window(const struct net_device *dev)
{
	struct in_device *in_dev = __in_dev_get_rcu(dev);
	unsigned long window = ARP_PROBE_WINDOW;

	if (in_dev)
		window = max_t(unsigned long, window,
			       NEIGH_VAR(in_dev->arp_parms, RETRANS_TIME));
	return window;
}

/*
 * Whether sha can be a station's address at all. A zero, broadcast or
 * multicast sender address is never one: an answer from it can only be
 * forged, and taken as the gateway it would send the gateway's traffic
 * to everyone on the link.
 */
static bool arp_gw_station_addr(const struct net_device *dev,
				const unsigned char *sha)
{
	return memchr_inv(sha, 0, dev->addr_len) &&
	       (dev->type != ARPHRD_ETHER || !is_multicast_ether_addr(sha));
}

/*
 * A gateway can legitimately answer from more than one hardware address:
 * an HA pair sharing the address, a bonded link. With this set, a second
 * address that proves itself live the same way the protected one does is
 * accepted as another of the gateway's ports rather than blocked. It is
 * on by default, because the alternative is to block a real gateway's
 * second port and cut the route it serves. Set it to 0 to keep the
 * stricter rule that a second live answer is an attack.
 *
 * ARP cannot tell an HA gateway from an attacker that is itself live at
 * the gateway address, so with this on such an attacker would be accepted
 * as a gateway port. protected_gw_hwaddr still pins the first address.
 */
static bool allow_multi_gw_hwaddr = true;

/*
 * The end of a line about one gateway, naming the device and the gateway
 * it is about: " (eth0, gateway 192.0.2.1)", followed by arp_log_tag()
 * outside init_net. It takes dev->name, &gw and arp_log_tag(dev_net(dev)).
 * The text before it stays the same whatever the device, so a line can
 * still be looked for by it.
 */
#define ARP_GW_WHERE		" (%s, gateway %pI4)%s"

enum arp_gw_verdict {
	ARP_GW_NOTHING,		/* nothing to say about this packet */
	ARP_GW_DENY,		/* competing claim, not judged yet */
	ARP_GW_PROBING,		/* as above, and this packet opened the
				 * verification */
	ARP_GW_ATTACKER,	/* claimant answers for the gateway and the
				 * protected address answers too */
	ARP_GW_REPLACED,	/* protected address stopped answering */
	ARP_GW_RELEARNED,	/* as above, and the address was taken */
	ARP_GW_MOVED,		/* as above, taken after a rejoin */
	ARP_GW_NOT_PROVEN,	/* claimant never answered a probe */
	ARP_GW_CONTESTED,	/* more than one claimant, nobody taken */
	ARP_GW_UNPROBED,	/* a probe did not go out, nothing judged */
	ARP_GW_REFUSED,		/* claimant already refused, hold-off running */
	ARP_GW_COGATEWAY,	/* claimant proved itself another gateway
				 * port and was accepted */
	ARP_GW_PORTS_FULL,	/* as above, but no room left; refused */
	ARP_GW_UNSOLICITED,	/* claimant answered nothing this host asked */
	ARP_GW_EVICTED,		/* an accepted further port answered nothing
				 * this host asked, and was dropped */
	ARP_GW_HOLD,		/* an accepted further port asking; answered,
				 * but the table is not moved by it */
	ARP_GW_UNPROTECTED,	/* nothing protected, nor may this set it */
};

/* For the arp_project:arp_gw_verdict tracepoint. */
static const char *arp_gw_verdict_name(enum arp_gw_verdict verdict)
{
	static const char * const names[] = {
		[ARP_GW_NOTHING]	= "NOTHING",
		[ARP_GW_DENY]		= "DENY",
		[ARP_GW_PROBING]	= "PROBING",
		[ARP_GW_ATTACKER]	= "ATTACKER",
		[ARP_GW_REPLACED]	= "REPLACED",
		[ARP_GW_RELEARNED]	= "RELEARNED",
		[ARP_GW_MOVED]		= "MOVED",
		[ARP_GW_NOT_PROVEN]	= "NOT_PROVEN",
		[ARP_GW_CONTESTED]	= "CONTESTED",
		[ARP_GW_UNPROBED]	= "UNPROBED",
		[ARP_GW_REFUSED]	= "REFUSED",
		[ARP_GW_COGATEWAY]	= "COGATEWAY",
		[ARP_GW_PORTS_FULL]	= "PORTS_FULL",
		[ARP_GW_UNSOLICITED]	= "UNSOLICITED",
		[ARP_GW_EVICTED]	= "EVICTED",
		[ARP_GW_HOLD]		= "HOLD",
		[ARP_GW_UNPROTECTED]	= "UNPROTECTED",
	};

	if ((unsigned int)verdict < ARRAY_SIZE(names) && names[verdict])
		return names[verdict];
	return "UNKNOWN";
}

/*
 * Forget everything the record holds. The lock is outside the group, so
 * it survives. Callers hold rec->lock, which arp_solicit() does not when
 * it writes asked_at.
 */
static void __arp_gw_reset(struct arp_gw_rec *rec)
{
	WRITE_ONCE(rec->asked_at, 0);
	memset(&rec->state, 0, sizeof(rec->state));
}

/*
 * A device whose hardware address length changes has nothing left to
 * say about the addresses it learned, so the record starts over rather
 * than comparing addresses of the wrong length. Callers hold rec->lock.
 *
 * A record bound to no length yet, new or just cleared, has learned
 * nothing. All it holds is when arp_solicit() asked for the gateway on
 * this same device, and wiping that would refuse the answers to the
 * very first broadcast as unasked.
 */
static void __arp_gw_bind(struct arp_gw_rec *rec, u8 addr_len)
{
	if (rec->addr_len == addr_len)
		return;

	if (rec->addr_len)
		__arp_gw_reset(rec);
	rec->addr_len = addr_len;
}

static void __arp_gw_verify_reset(struct arp_gw_rec *rec)
{
	rec->verifying = false;
	rec->round = 0;
	rec->protected_replies = 0;
	rec->claimant_replies = 0;
	rec->round_at = 0;
	rec->verify_start = 0;
	rec->protected_probe_at = 0;
	rec->claimant_probe_at = 0;
	memset(rec->claimant_hwaddr, 0, sizeof(rec->claimant_hwaddr));
	rec->contested = false;
	rec->protected_unsent = false;
	rec->claimant_unsent = false;
}

/* Is this address already accepted as one of the gateway's ports?
 * Callers hold rec->lock.
 */
static bool __arp_gw_alt_match(const struct arp_gw_rec *rec,
			       const unsigned char *sha, u8 addr_len)
{
	u8 i;

	for (i = 0; i < rec->alt_count; i++)
		if (!memcmp(rec->alt_hwaddr[i], sha, addr_len))
			return true;

	return false;
}

/*
 * Remember a further hardware address the gateway answers from. Returns
 * whether the address is now among the accepted ports, false when the
 * set is full and it could not be kept. Callers hold rec->lock.
 */
static bool __arp_gw_alt_store(struct arp_gw_rec *rec,
			       const unsigned char *sha, u8 addr_len)
{
	if (__arp_gw_alt_match(rec, sha, addr_len))
		return true;
	if (rec->alt_count >= ARP_GW_ALT_MACS)
		return false;

	memcpy(rec->alt_hwaddr[rec->alt_count], sha, addr_len);
	rec->alt_count++;
	return true;
}

/* Forget a further port again. Callers hold rec->lock. */
static void __arp_gw_alt_remove(struct arp_gw_rec *rec,
				const unsigned char *sha, u8 addr_len)
{
	u8 i;

	for (i = 0; i < rec->alt_count; i++) {
		if (memcmp(rec->alt_hwaddr[i], sha, addr_len))
			continue;

		rec->alt_count--;
		memmove(rec->alt_hwaddr[i], rec->alt_hwaddr[i + 1],
			(rec->alt_count - i) * sizeof(rec->alt_hwaddr[0]));
		memset(rec->alt_hwaddr[rec->alt_count], 0,
		       sizeof(rec->alt_hwaddr[0]));
		return;
	}
}

/*
 * The further ports were accepted as ports of the gateway that was
 * protected. Once another gateway is protected in its place they are
 * nobody's ports, and each proves itself again if it is one of the new
 * gateway's. Callers hold rec->lock.
 */
static void __arp_gw_alts_clear(struct arp_gw_rec *rec)
{
	rec->alt_count = 0;
	memset(rec->alt_hwaddr, 0, sizeof(rec->alt_hwaddr));
}

/*
 * A route goes through the gateway again after none did. A refusal from
 * before that is let go with it: it was judged without the rejoin, so
 * the new network's gateway, if it was already heard while the old route
 * was still there, would stay refused for the rest of ARP_VERIFY_HOLDOFF
 * without ever being judged on it. Callers hold RTNL.
 */
static void arp_gw_rejoin(struct arp_gw_rec *rec)
{
	spin_lock_bh(&rec->lock);
	if (rec->protected) {
		rec->rejoined = true;
		rec->refused = false;
	}
	spin_unlock_bh(&rec->lock);
}

static void arp_gw_forget_recs(struct arp_gw_dev *gd)
{
	struct arp_gw_rec *rec;

	list_for_each_entry_rcu(rec, &gd->recs, list) {
		spin_lock_bh(&rec->lock);
		__arp_gw_reset(rec);
		spin_unlock_bh(&rec->lock);
	}
}

/*
 * Clear the records of a device that is going away. They are freed with
 * the in_device; this only makes sure nothing is read off them in the
 * window before that happens.
 */
static void arp_gw_forget_dev(const struct net_device *dev)
{
	struct arp_gw_dev *gd;

	rcu_read_lock();
	gd = arp_gw_dev_of(dev);
	if (gd)
		arp_gw_forget_recs(gd);
	rcu_read_unlock();
}

/*
 * Whether the ARP entry n in state is not one to fail for having been
 * written while nothing judged the gateway's packets. A permanent or
 * noarp entry is the administrator's. An extern_valid one was validated
 * by a control plane in user space, and the kernel is not to invalidate
 * it, see NTF_EXT_EXT_VALIDATED.
 */
static bool arp_gw_entry_kept(const struct neighbour *n, u16 state)
{
	return (state & (NUD_PERMANENT | NUD_NOARP)) ||
	       (READ_ONCE(n->flags) & NTF_EXT_VALIDATED);
}

static void arp_gw_ask_link(struct net_device *dev, __be32 gw,
			    const unsigned char *hwaddr);

/*
 * Fail the ARP entry of a gateway that has nothing protected, because
 * its record was just made or its protected address just forgotten.
 * Whatever the entry holds was written while nothing judged the
 * gateway's packets: before the record there is no verdict at all, so
 * a single request from the gateway's address puts its sender there, and
 * after clear_gw_hwaddr it is, after a router swap, the old router. The
 * host would go on sending to that address, and only ever ask it alone
 * when the entry is refreshed, so its answer would be learnt as the
 * gateway's. With the entry failed the next packet to the gateway asks
 * the whole link and the answer is learnt the usual way. The entries
 * arp_gw_entry_kept() names stay, and for an extern_valid one the link is
 * asked right away, see arp_gw_ask_link().
 */
static void arp_gw_fail_entry(struct net_device *dev, __be32 gw)
{
	struct neighbour *n = ipv4_neigh_lookup(dev, &gw);
	unsigned char ha[MAX_ADDR_LEN];
	u16 state;

	if (!n)
		return;

	neigh_ha_snapshot(ha, n, dev);
	state = READ_ONCE(n->nud_state);
	if (!(state & NUD_VALID) || (state & (NUD_PERMANENT | NUD_NOARP)))
		goto out;

	if (arp_gw_entry_kept(n, state)) {
		arp_gw_ask_link(dev, gw, ha);
	} else if (!neigh_update(n, NULL, NUD_FAILED,
				 NEIGH_UPDATE_F_OVERRIDE, 0)) {
		trace_arp_gw_verdict(dev, gw, ha, "ENTRY_DROPPED");
		arp_gw_count(dev, LINUX_MIB_ARPGWENTRYDROPPED);
	}

out:
	neigh_release(n);
}

/*
 * Every device of a namespace, for clear_gw_hwaddr. The entries of the
 * gateways go with what was protected, see arp_gw_fail_entry().
 */
static void arp_gw_net_forget(struct net *net)
{
	struct net_device *dev;

	rcu_read_lock();
	for_each_netdev_rcu(net, dev) {
		struct arp_gw_dev *gd = arp_gw_dev_of(dev);
		struct arp_gw_rec *rec;

		if (!gd)
			continue;
		arp_gw_forget_recs(gd);
		list_for_each_entry_rcu(rec, &gd->recs, list)
			arp_gw_fail_entry(dev, rec->gw);
	}
	rcu_read_unlock();
}

static void arp_gw_forget_alts(struct arp_gw_dev *gd)
{
	struct arp_gw_rec *rec;

	list_for_each_entry_rcu(rec, &gd->recs, list) {
		spin_lock_bh(&rec->lock);
		rec->alt_count = 0;
		memset(rec->alt_hwaddr, 0, sizeof(rec->alt_hwaddr));
		spin_unlock_bh(&rec->lock);
	}
}

/*
 * allow_multi_gw_hwaddr has just been turned off in a namespace. The
 * further ports it let in would otherwise stay accepted, every answer
 * from them passing as the gateway's, under a setting that says a second
 * live address is an attack. They are dropped, so the next claim from
 * one of them is verified and judged under the stricter rule.
 */
static void arp_gw_net_forget_alts(struct net *net)
{
	struct net_device *dev;

	rcu_read_lock();
	for_each_netdev_rcu(net, dev) {
		struct arp_gw_dev *gd = arp_gw_dev_of(dev);

		if (gd)
			arp_gw_forget_alts(gd);
	}
	rcu_read_unlock();
}

/* Entries in the block list of a namespace, see arp_set_attacker(). */
#define ARP_ATTACKER_SLOTS	16

/*
 * seen is when the address was blocked, which orders the entries for
 * eviction, and timed_from when its attacker_timeout started counting,
 * which writing attacker_timeout moves. Both are 64-bit jiffies, so an
 * entry kept for weeks is still ordered and timed right on a 32-bit
 * kernel, where jiffies itself only orders times 24 days apart.
 */
struct arp_attacker {
	int		ifindex;
	u8		addr_len;
	unsigned char	hwaddr[MAX_ADDR_LEN];
	u64		seen;
	u64		timed_from;
};

/*
 * arp_project
 *
 * Bringing the records in line with the routes.
 *
 * The FIB reports a change from wherever it happens, some of it with
 * locks held, so the report only queues the work. The work then looks
 * at every route of the namespace at once: doing it all in one place
 * means there is nothing to keep in step with the individual events and
 * nothing lost when several of them arrive together.
 *
 * That look costs a walk of every nexthop of the namespace under RTNL,
 * so it must not follow each change on its own. A table being filled
 * with tens of thousands of routes would pay one walk per route, the
 * cost growing with the square of the routes and holding RTNL from
 * every other namespace all the while. The work is queued
 * ARP_GW_SYNC_DELAY after the first change instead, and the changes
 * that come in the meantime join it.
 */
struct arp_gw_net {
	struct net		*net;
	struct delayed_work	sync_work;
	struct notifier_block	nh_nb;

	/*
	 * Runs the open verifications of the namespace, see
	 * arp_gw_verify_work(). The lock orders the callers of
	 * arp_gw_verify_arm(), so that one of them cannot move the work
	 * later than another one just asked for.
	 */
	struct delayed_work	verify_work;
	spinlock_t		verify_lock;	/* arp_gw_verify_arm() */

	/* The blocked hardware addresses of the namespace. */
	spinlock_t		attacker_lock;	/* attackers[] */
	struct arp_attacker	attackers[ARP_ATTACKER_SLOTS];

	/*
	 * ARP_GW_NET_RECHECK, ARP_GW_NET_RECHECK_REQUEST and
	 *	ARP_GW_NET_RECHECK_REPLY: see arp_gw_net_recheck()
	 * ARP_GW_NET_UNSETTLED: see arp_gw_settle_late()
	 */
	unsigned long		flags;

	/*
	 * When the last walk of the routes started, and how long after that
	 * the next one may, see arp_gw_sync_gap(). The gap is only used by
	 * the sync work, and so is when the records were last rechecked
	 * without a walk, see arp_gw_recheck_early().
	 */
	unsigned long		synced_at;
	unsigned long		sync_gap;
	unsigned long		rechecked_at;

	/* That walks leave gateways out has been logged, see arp_gw_stuck(). */
	bool			stuck_logged;

	/* The namespace's settings, see struct arp_gw_cfg. */
	struct arp_gw_cfg	cfg;
	struct ctl_table_header	*sysctl_hdr;

	/*
	 * The memory cgroup of whoever made the namespace. The records are
	 * made by the sync work, which runs in a kworker and would charge
	 * nobody, so a container could make gateways outside its limit.
	 */
	struct mem_cgroup	*memcg;

	/* What arp_log_tag() and arp_print_ok() give for the namespace. */
	char			log_tag[sizeof(" in namespace 4294967295")];
	struct ratelimit_state	print_rs;
};

#define ARP_GW_NET_RECHECK	0
#define ARP_GW_NET_UNSETTLED	1
#define ARP_GW_NET_RECHECK_REQUEST	2
#define ARP_GW_NET_RECHECK_REPLY	3

#define ARP_GW_NET_RECHECK_ANY	(BIT(ARP_GW_NET_RECHECK) |		\
				 BIT(ARP_GW_NET_RECHECK_REQUEST) |	\
				 BIT(ARP_GW_NET_RECHECK_REPLY))

static unsigned int arp_gw_net_id __read_mostly;

static struct arp_gw_cfg *arp_cfg(const struct net *net)
{
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);

	return &agn->cfg;
}

static const char *arp_log_tag(const struct net *net)
{
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);

	return agn->log_tag;
}

/* Whether print_arp_info may print a packet of net, see arp_print_rs. */
static bool arp_print_ok(const struct net *net)
{
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);

	if (net_eq(net, &init_net))
		return __ratelimit(&agn->print_rs);

	return arp_ns_ratelimit(&agn->print_rs, &arp_print_rs, __func__,
				agn->log_tag);
}

static int arp_gw_sysctl_init(struct net *net, struct arp_gw_net *agn);
static void arp_gw_sysctl_exit(struct arp_gw_net *agn);

static void arp_gw_verify_work(struct work_struct *work);
static void arp_gw_recheck_entry(struct net_device *dev,
				 struct arp_gw_rec *rec);
static int arp_gw_proc_init(struct net *net);
static void arp_gw_proc_exit(struct net *net);

#define ARP_GW_SYNC_DELAY	(HZ / 10)

/*
 * The least time from one walk of a namespace's routes to its next. The
 * walk holds RTNL, which every namespace shares, for as long as it takes
 * to go through the routes. Whoever runs a namespace with a great many
 * routes could otherwise change one of them every ARP_GW_SYNC_DELAY and
 * keep RTNL from everybody else, the host's own "ip" included.
 */
#define ARP_GW_SYNC_GAP		HZ

/*
 * One walk every ARP_GW_SYNC_GAP still holds RTNL for longer the larger
 * the table is, and each further namespace adds its own. So one other
 * than init_net also waits ARP_GW_SYNC_SHARE times as long as its last
 * walk took, which leaves it that small a part of the time. That is more
 * than ARP_GW_SYNC_GAP once a walk takes over 2 ms. Only its own walk
 * counts, so no namespace waits for what another one does. A new gateway
 * is not protected before the next walk, so past ARP_GW_SYNC_GAP_MAX
 * nothing is added for a yet longer one.
 *
 * took is the CPU time of the walk, in ns. The walk never sleeps, and
 * the time it was preempted for says how busy the host is, not how large
 * the table.
 */
#define ARP_GW_SYNC_SHARE	500
#define ARP_GW_SYNC_GAP_MAX	(10 * HZ)

static unsigned long arp_gw_sync_gap(const struct net *net, u64 took)
{
	if (net_eq(net, &init_net))
		return ARP_GW_SYNC_GAP;

	return clamp(nsecs_to_jiffies(took * ARP_GW_SYNC_SHARE),
		     ARP_GW_SYNC_GAP, ARP_GW_SYNC_GAP_MAX);
}

/*
 * How long from now to queue the sync work: the least it is to wait, or
 * until ARP_GW_SYNC_GAP after the walk that started at synced_at when
 * that is later. A namespace whose gap is longer than that has the work
 * wait for the rest of it when it runs, see arp_gw_sync_work().
 */
static unsigned long arp_gw_sync_wait(unsigned long synced_at,
				      unsigned long least)
{
	if (!arp_within(synced_at, ARP_GW_SYNC_GAP))
		return least;

	return max(least, arp_after(synced_at, ARP_GW_SYNC_GAP) - jiffies);
}

/*
 * Have the records of the namespace brought in line with its routes
 * ARP_GW_SYNC_DELAY from now, or the gap of the namespace after the last
 * walk when that is later, see arp_gw_sync_gap(). queue_delayed_work()
 * leaves a work that is already pending alone, so a change arriving while
 * one is queued is taken in by that one rather than adding a walk of its
 * own.
 *
 * With arp_project_enable off the records decide nothing, so the routes
 * are not followed at all and the lists only show what they held when
 * it went off. Turning it back on syncs every namespace once, see
 * arp_gw_net_recheck().
 */
static void arp_gw_sync_later(struct arp_gw_net *agn)
{
	if (!READ_ONCE(agn->cfg.enable))
		return;

	schedule_delayed_work(&agn->sync_work,
			      arp_gw_sync_wait(READ_ONCE(agn->synced_at),
					       ARP_GW_SYNC_DELAY));
}

void arp_gw_routes_changed(struct net *net)
{
	arp_gw_sync_later(net_generic(net, arp_gw_net_id));
}

/* The record of the gateway nhc goes through. Callers hold RTNL. */
static struct arp_gw_rec *arp_gw_nexthop_rec(const struct fib_nh_common *nhc)
{
	struct arp_gw_dev *gd;
	struct arp_gw_rec *rec;

	ASSERT_RTNL();

	if (nhc->nhc_gw_family != AF_INET || !nhc->nhc_gw.ipv4 ||
	    !nhc->nhc_dev)
		return NULL;

	gd = arp_gw_dev_rtnl(nhc->nhc_dev);
	if (!gd)
		return NULL;

	list_for_each_entry(rec, &gd->recs, list)
		if (rec->gw == nhc->nhc_gw.ipv4)
			return rec;

	return NULL;
}

/*
 * A nexthop is there now. The walk of the routes only sees what they are
 * when it runs, so a gateway whose last nexthop left and came back since
 * the last walk would look as if it had been routed all along, and a host
 * moved to another network in that time would refuse the gateway it finds
 * there. The count tells the two apart. It is kept rather than looking
 * for another nexthop of the gateway as one leaves, since the device's
 * list can hold a great many of other gateways ahead of it, and a flush
 * would go through them again for every nexthop it removes.
 *
 * A record that is not routed is left to the walk, which marks it
 * rejoined itself, see arp_gw_mark().
 */
void arp_gw_nexthop_joined(const struct fib_nh_common *nhc)
{
	struct arp_gw_rec *rec = arp_gw_nexthop_rec(nhc);

	if (rec && !rec->nexthops++ && rec->routed)
		arp_gw_rejoin(rec);
}

void arp_gw_nexthop_left(const struct fib_nh_common *nhc)
{
	struct arp_gw_rec *rec = arp_gw_nexthop_rec(nhc);

	if (rec && rec->nexthops)
		rec->nexthops--;
}

/*
 * arp_project_enable has just been turned on in a namespace. Whatever
 * the routes did while it was off went unfollowed, so the namespace is
 * synced right away rather than at its next route change.
 *
 * Nothing judged the gateways' packets while it was off either, so
 * the sync also fails every gateway entry that was moved away from the
 * protected address meanwhile, see arp_gw_recheck_entry(). The same goes
 * for ignore_gw_update_by_request and _by_reply: while one is off the
 * packets are judged, but what is refused reaches the table all the same,
 * see arp_gw_by_request_changed().
 *
 * Right away is still no sooner than the gap of the namespace after the
 * last walk, as for a route change: whoever runs the namespace could
 * otherwise turn the setting off and on over and over and have a walk
 * under RTNL for each time. That can be ARP_GW_SYNC_GAP_MAX, too long to
 * leave an entry where a claimant put it. So the records that are there
 * are rechecked ahead of the walk, which takes no look at the routes. The
 * walk settles the entries of the records it brings in line itself, so it
 * does not look at all of them once more: that could be long after the
 * setting was turned off again. A walk already queued may be further away
 * than the recheck, so the work is moved forward. That puts no walk off,
 * as none is ever queued for sooner than this.
 *
 * bit is the one of the setting: ARP_GW_NET_RECHECK for
 * arp_project_enable, ARP_GW_NET_RECHECK_REQUEST and _REPLY for the other
 * two. The setting can be off again by the time the recheck is made, and
 * what the entries hold then is not to be undone, see
 * arp_gw_recheck_due() and arp_gw_recheck_entry().
 *
 * Callers either walk net_namespace_list under net_rwsem, which a
 * namespace is only on between the end of its pernet init and the start
 * of its teardown (setup_net() and cleanup_net() in
 * net/core/net_namespace.c), or write the namespace's own sysctl, which
 * is gone before its exit runs. Either way this never queues the work of
 * a namespace whose exit has already disabled it.
 */
static void arp_gw_net_recheck(struct net *net, int bit)
{
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);

	/*
	 * A packet that begins after the grace period in arp_gw_settle_late()
	 * must find the setting on. The work waits for that grace period
	 * once it has found the bit set, so the setting has to be out
	 * before the bit is.
	 */
	smp_mb__before_atomic();
	/* Already set, the work is due for it. */
	if (!test_and_set_bit(bit, &agn->flags))
		mod_delayed_work(system_percpu_wq, &agn->sync_work,
				 arp_gw_sync_wait(READ_ONCE(agn->synced_at),
						  0));
}

/*
 * A gateway a route goes through that has no record yet, kept by the walk
 * until every record still routed has been counted, see arp_gw_mark().
 */
struct arp_gw_pending {
	struct net_device	*dev;
	__be32			gw;
	unsigned int		nexthops;	/* seen so far */
};

/*
 * At most this many new gateways are taken from one walk. A device only
 * has gateways noted while it has room for them under ARP_GW_ROUTED_MAX,
 * so this only bounds what one walk can allocate when routes through new
 * gateways appear on many devices at once.
 */
#define ARP_GW_PENDING_MAX	256

/*
 * The gateways noted by the walk that is running. There is only ever one,
 * since it holds RTNL, so nothing has to be allocated for a note. They
 * are looked through for every nexthop without a record, so they are kept
 * small and together.
 */
static struct arp_gw_pending arp_gw_pending[ARP_GW_PENDING_MAX];

struct arp_gw_walk {
	/* Of the walk that is running, cleared when it starts. */
	unsigned int		npending;	/* used of arp_gw_pending[] */
	bool			incomplete;	/* a gateway left for later */
	struct net_device	*left_dev;	/* the first one left */
	__be32			left_gw;
	unsigned int		want;		/* gateways without memory */

	/* Kept from one walk to the next, see arp_gw_spare_fill(). */
	struct list_head	spare;		/* unused records */
	bool			filled;		/* spare ones were asked for */
	bool			dry;		/* and not all were to be had */
};

/*
 * A record is charged to the memory cgroup of whoever made the namespace.
 * With that cgroup at its limit a charge that may wait reclaims over and
 * over, and past memory.high it is put to sleep for up to two seconds.
 * The walk holds RTNL, so waiting there would have every namespace, the
 * host's included, wait for the memory of one container. The walk
 * therefore only takes what is to be had at once, and counts the gateways
 * it had no memory for in want. That many are allocated here, without
 * RTNL, and the routes are walked once more, see arp_gw_sync_work(). A
 * container at its limit mostly holds page cache that can be reclaimed,
 * so this is usually all it takes.
 *
 * With nothing left to reclaim it gives up rather than have a process of
 * the container killed for a record. The work is run again until there
 * is memory, and would have another one killed each time.
 */
static void arp_gw_spare_fill(struct arp_gw_walk *walk)
{
	struct arp_gw_rec *rec;
	unsigned int i;

	walk->filled = true;
	for (i = 0; i < walk->want; i++) {
		rec = kzalloc_obj(*rec, GFP_KERNEL_ACCOUNT |
					__GFP_RETRY_MAYFAIL | __GFP_NOWARN);
		if (!rec) {
			walk->dry = true;
			return;
		}
		list_add(&rec->list, &walk->spare);
	}
}

/* An empty record without waiting for memory. Callers hold RTNL. */
static struct arp_gw_rec *arp_gw_rec_get(struct arp_gw_walk *walk)
{
	struct arp_gw_rec *rec;

	rec = list_first_entry_or_null(&walk->spare, struct arp_gw_rec, list);
	if (rec) {
		list_del(&rec->list);
		return rec;
	}

	/* It failed for another gateway of this walk already. */
	if (walk->want)
		return NULL;

	return kzalloc_obj(*rec, GFP_NOWAIT | __GFP_ACCOUNT);
}

/*
 * gw gets no record on dev: the device's routed records and the gateways
 * already noted for it fill ARP_GW_ROUTED_MAX. Every walk finds the same
 * again for as long as the routes stay, so the device is logged once, and
 * again only after a walk that had room for all, see arp_gw_sweep(). A
 * line the rate limit held back does not count: the next walk tries
 * again, once for each walk however many of the gateways it comes by.
 */
static void arp_gw_no_room(struct net_device *dev, struct arp_gw_dev *gd,
			   __be32 gw)
{
	if (gd->full)
		return;

	gd->full = true;
	if (gd->full_logged)
		return;

	gd->full_logged = arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
		"%s: %s has more than %d gateways, not protecting %pI4%s\n",
		__func__, dev->name, ARP_GW_ROUTED_MAX, &gw,
		arp_log_tag(dev_net(dev)));
}

/* gw gets no record on dev for now, the walk is run again for it. */
static void arp_gw_no_memory(struct net_device *dev, __be32 gw)
{
	arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
		"%s: no memory for gateway %pI4 of %s, trying again later%s\n",
		__func__, &gw, dev->name, arp_log_tag(dev_net(dev)));
}

/*
 * The gateway of rec is judged from now on, and was not until now. Its
 * entry is settled again by arp_gw_settle_late(). Called by the sync work
 * only, under RTNL.
 */
static void arp_gw_unsettled(struct net_device *dev, struct arp_gw_rec *rec)
{
	struct arp_gw_net *agn = net_generic(dev_net(dev), arp_gw_net_id);

	rec->unsettled = true;
	set_bit(ARP_GW_NET_UNSETTLED, &agn->flags);
}

/*
 * A route on dev goes through gw. Called once per nexthop, so the same
 * gateway can come more than once. A record that is already there is
 * marked; a gateway without one is only noted, and the records are made
 * after the walk, once every record still routed has been counted, so
 * the routed limit counts the right ones. One walk of the routes does
 * both, where two used to, each under RTNL. Callers hold RTNL.
 */
static void arp_gw_mark(struct net_device *dev, __be32 gw, void *arg)
{
	struct arp_gw_dev *gd = arp_gw_dev_rtnl(dev);
	struct arp_gw_walk *walk = arg;
	struct arp_gw_pending *p;
	struct arp_gw_rec *rec;
	unsigned int taken = 0;
	unsigned int i;

	if (!gd)
		return;

	list_for_each_entry(rec, &gd->recs, list) {
		if (rec->gw != gw) {
			if (rec->seen)
				taken++;
			continue;
		}

		rec->seen = true;
		rec->nexthops++;
		if (!rec->routed)
			arp_gw_rejoin(rec);
		if (!rec->routed || rec->passed) {
			WRITE_ONCE(rec->routed, true);
			rec->passed = false;
			arp_gw_unsettled(dev, rec);
			arp_gw_recheck_entry(dev, rec);
		}
		return;
	}

	for (i = 0; i < walk->npending; i++) {
		p = &arp_gw_pending[i];
		if (p->dev != dev)
			continue;
		if (p->gw == gw) {
			p->nexthops++;
			return;
		}
		taken++;
	}

	/*
	 * The records counted so far only grow as the walk goes on, so a
	 * gateway the device has no room for now would not get a record
	 * after the walk either. Noting it anyway would take the place of
	 * another device's gateway, and leaving it for a later walk would
	 * have every walk find it again and ask for another one, with no
	 * route changing.
	 */
	if (taken >= ARP_GW_ROUTED_MAX) {
		arp_gw_no_room(dev, gd, gw);
		return;
	}

	if (walk->npending >= ARP_GW_PENDING_MAX) {
		if (!walk->incomplete) {
			walk->incomplete = true;
			walk->left_dev = dev;
			walk->left_gw = gw;
		}
		return;
	}

	p = &arp_gw_pending[walk->npending++];
	p->dev = dev;
	p->gw = gw;
	p->nexthops = 1;
}

/*
 * This host may have asked for the gateway before its record was there,
 * or routed, for arp_gw_asked() to note it on: whatever adds a route
 * often sends through it at once, and the record comes ARP_GW_SYNC_DELAY
 * later. The answer would then be refused as unasked and the gateway not
 * learnt until the next request, a retrans_time later. An entry that is
 * still incomplete says the host asked, and when: its updated is the time
 * of the first request, and any later one only came after that. The time
 * is noted as it was, so an answer is taken for no longer than if the
 * record had been there. With app_solicit set the first requests only go
 * to a daemon in user space, so nothing is noted then.
 *
 * Called once the record is where arp_gw_asked() finds it. A request
 * whose arp_solicit() looked before that had made the entry incomplete
 * by then, under n->lock. One noted since is newer and stays, also when
 * arp_gw_settle_late() comes here again. Callers hold RTNL or
 * rcu_read_lock().
 */
static void arp_gw_note_asked(struct net_device *dev, struct arp_gw_rec *rec)
{
	struct neighbour *n = ipv4_neigh_lookup(dev, &rec->gw);
	unsigned long old = READ_ONCE(rec->asked_at);
	unsigned long asked = 0;

	if (!n)
		return;

	read_lock_bh(&n->lock);
	if ((n->nud_state & NUD_INCOMPLETE) &&
	    !NEIGH_VAR(n->parms, APP_PROBES))
		asked = n->updated ?: 1;
	read_unlock_bh(&n->lock);
	neigh_release(n);

	if (asked && !arp_within(old, jiffies - asked))
		cmpxchg(&rec->asked_at, old, asked);
}

/*
 * Make the record of a gateway the walk found without one, unless the
 * device already has ARP_GW_ROUTED_MAX gateways routed. Returns whether
 * it was made. Callers hold RTNL.
 */
static bool arp_gw_make(const struct arp_gw_pending *p,
			struct arp_gw_walk *walk)
{
	struct arp_gw_dev *gd = arp_gw_dev_rtnl(p->dev);
	struct net_device *dev = p->dev;
	struct arp_gw_rec *rec;
	unsigned int seen = 0;
	__be32 gw = p->gw;

	if (!gd)
		return false;

	list_for_each_entry(rec, &gd->recs, list)
		if (rec->seen)
			seen++;

	if (seen >= ARP_GW_ROUTED_MAX) {
		arp_gw_no_room(dev, gd, gw);
		return false;
	}

	rec = arp_gw_rec_get(walk);
	if (!rec) {
		/*
		 * Not worth a line when it only takes asking again where
		 * that may wait, and one is enough for all that fail.
		 */
		if (walk->dry && !walk->want)
			arp_gw_no_memory(dev, gw);
		walk->want++;
		return false;
	}

	spin_lock_init(&rec->lock);
	rec->gw = gw;
	rec->nexthops = p->nexthops;
	rec->seen = true;
	rec->routed = true;
	list_add_tail_rcu(&rec->list, &gd->recs);
	arp_gw_unsettled(dev, rec);
	arp_gw_note_asked(dev, rec);

	/*
	 * Only now, with the record there to keep the next claim off the
	 * table. Failed any earlier, the entry could be written again in
	 * between. A packet that was past arp_gw_check() before the record
	 * was there can still write it, see arp_gw_settle_late(). With
	 * arp_project_enable off by now it is left alone, as in
	 * arp_gw_recheck_entry().
	 */
	if (ARP_CFG(dev_net(dev), enable))
		arp_gw_fail_entry(dev, gw);
	return true;
}

/*
 * The routes of dev have all been marked but for "ip nexthop" objects,
 * so its records counted now are all but final. The gateways noted for
 * dev during its walk are the last ones noted; those past the room the
 * records leave are let go here instead of after the walk, so that they
 * do not keep the gateways of the devices after dev out of the walk. The
 * newest routes come first on a device's list, so without this a device
 * already at ARP_GW_ROUTED_MAX would have the gateways of its newest
 * routes noted ahead of the records of its older ones. Callers hold RTNL.
 */
static void arp_gw_trim(struct net_device *dev, struct arp_gw_walk *walk)
{
	struct arp_gw_dev *gd = arp_gw_dev_rtnl(dev);
	struct arp_gw_rec *rec;
	unsigned int taken = 0, noted = 0;

	if (!gd)
		return;

	list_for_each_entry(rec, &gd->recs, list)
		if (rec->seen)
			taken++;

	while (noted < walk->npending &&
	       arp_gw_pending[walk->npending - noted - 1].dev == dev)
		noted++;

	while (noted && taken + noted > ARP_GW_ROUTED_MAX) {
		walk->npending--;
		noted--;
		arp_gw_no_room(dev, gd, arp_gw_pending[walk->npending].gw);
	}
}

/* Gateways of the nexthops made with "ip nexthop". Callers hold RTNL. */
static void arp_gw_mark_nexthops(struct net *net, void *arg)
{
	struct rb_node *node;

	for (node = rb_first(&net->nexthop.rb_root); node;
	     node = rb_next(node)) {
		struct nexthop *nh = rb_entry(node, struct nexthop, rb_node);
		struct nh_info *nhi;

		if (nh->is_group)
			continue;

		nhi = rtnl_dereference(nh->nh_info);
		if (nhi->family != AF_INET || nhi->fdb_nh ||
		    nhi->fib_nhc.nhc_gw_family != AF_INET ||
		    !nhi->fib_nhc.nhc_gw.ipv4 || !nhi->fib_nhc.nhc_dev)
			continue;

		arp_gw_mark(nhi->fib_nhc.nhc_dev, nhi->fib_nhc.nhc_gw.ipv4,
			    arg);
	}
}

/*
 * Whether hwaddr is one the gateway's entry may hold: the protected
 * address or an accepted further port. Callers hold rec->lock.
 */
static bool __arp_gw_entry_right(const struct arp_gw_rec *rec,
				 const struct net_device *dev,
				 const unsigned char *hwaddr)
{
	return rec->protected &&
	       (rec->addr_len != dev->addr_len ||
		!memcmp(rec->protected_hwaddr, hwaddr, dev->addr_len) ||
		__arp_gw_alt_match(rec, hwaddr, dev->addr_len));
}

/*
 * Fail the gateway's ARP entry n if it holds neither the protected
 * address nor an accepted further port, and always when nothing is
 * protected yet: that entry was written while nothing judged the
 * gateway's packets, and refreshing it would only ask the address it
 * holds, whose answer would then be learnt as the gateway's. The update
 * compares again under the entry's lock, so an entry that moved on to the
 * protected address in the meantime stays. Returns whether the entry was
 * failed, with what it held in ha.
 *
 * The entries arp_gw_entry_kept() names are not failed. For an
 * extern_valid one the whole link is asked instead, but not with heard
 * set: a packet of the gateway was just let through then, and asking for
 * every one of those would not end. It may have left the entry as it was,
 * for having changed less than locktime ago, so the entry is moved to the
 * protected address, if there is one.
 */
static bool arp_gw_settle_entry(struct net_device *dev,
				struct arp_gw_rec *rec, struct neighbour *n,
				unsigned char *ha, bool heard)
{
	unsigned char protected[MAX_ADDR_LEN];
	bool have, keep;
	u16 state;

	neigh_ha_snapshot(ha, n, dev);
	state = READ_ONCE(n->nud_state);
	if (!(state & NUD_VALID) || (state & (NUD_PERMANENT | NUD_NOARP)))
		return false;

	spin_lock_bh(&rec->lock);
	have = rec->protected;
	memcpy(protected, rec->protected_hwaddr, dev->addr_len);
	keep = __arp_gw_entry_right(rec, dev, ha);
	spin_unlock_bh(&rec->lock);

	if (keep)
		return false;

	if (arp_gw_entry_kept(n, state)) {
		if (!heard)
			arp_gw_ask_link(dev, rec->gw, ha);
		else if (have)
			neigh_update(n, protected, NUD_STALE,
				     NEIGH_UPDATE_F_OVERRIDE, 0);
		return false;
	}

	if (neigh_update(n, ha, NUD_FAILED,
			 NEIGH_UPDATE_F_OVERRIDE | NEIGH_UPDATE_F_IF_LLADDR, 0))
		return false;

	trace_arp_gw_verdict(dev, rec->gw, ha, "ENTRY_DROPPED");
	arp_gw_count(dev, LINUX_MIB_ARPGWENTRYDROPPED);
	return true;
}

/*
 * Settle the gateway's entry where the gateway was unguarded for a
 * while: its route was away, or arp_project_enable or one of
 * ignore_gw_update_by_* was off, and in that time a request or reply from
 * the gateway's address could move the entry. Without this the entry
 * stays where the claimant put it once protection is back, since nothing
 * judges an entry, only the packets that would change it. Callers hold
 * RTNL or rcu_read_lock().
 *
 * With arp_project_enable off by now the entry is left alone, whoever
 * wrote it. Turning that on has every gateway looked at again: the work
 * finds the bit set only after the setting is on, so none is missed for
 * having been passed over here.
 */
static void arp_gw_recheck_entry(struct net_device *dev,
				 struct arp_gw_rec *rec)
{
	unsigned char ha[MAX_ADDR_LEN];
	struct neighbour *n;

	arp_gw_note_asked(dev, rec);

	if (!ARP_CFG(dev_net(dev), enable))
		return;

	n = ipv4_neigh_lookup(dev, &rec->gw);
	if (!n)
		return;

	if (arp_gw_settle_entry(dev, rec, n, ha, false))
		arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
			"%s: gateway entry held %*phC while unguarded, dropped"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, ha,
			dev->name, &rec->gw, arp_log_tag(dev_net(dev)));
	neigh_release(n);
}

/*
 * Records no route went through this time stop being consulted, and the
 * oldest of them go once there are too many. A walk that saw every
 * gateway and had room for all of the device's has the next one past
 * ARP_GW_ROUTED_MAX logged again. Callers hold RTNL.
 */
static void arp_gw_sweep(struct arp_gw_dev *gd, bool all_seen)
{
	struct arp_gw_rec *rec, *oldest;
	unsigned int unrouted = 0;

	if (all_seen && !gd->full)
		gd->full_logged = false;

	list_for_each_entry(rec, &gd->recs, list) {
		if (!rec->seen && rec->routed) {
			WRITE_ONCE(rec->routed, false);
			rec->unrouted_at = get_jiffies_64();
		}
		if (!rec->routed)
			unrouted++;
	}

	while (unrouted > ARP_GW_UNROUTED_MAX) {
		oldest = NULL;
		list_for_each_entry(rec, &gd->recs, list)
			if (!rec->routed &&
			    (!oldest ||
			     time_before64(rec->unrouted_at,
					   oldest->unrouted_at)))
				oldest = rec;

		list_del_rcu(&oldest->list);
		kfree_rcu(oldest, rcu);
		unrouted--;
	}
}

/*
 * The walk noted ARP_GW_PENDING_MAX new gateways, none of which got a
 * record, and left out the ones after them, which nothing looks at again
 * before a route changes. Logged once, and again only after a walk that
 * left none out or made some record, or when the rate limit held the line
 * back. Callers hold RTNL.
 */
static void arp_gw_stuck(struct net *net, const struct arp_gw_walk *walk)
{
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);

	if (agn->stuck_logged)
		return;

	agn->stuck_logged = arp_ns_warn_verdict(net, ARP_PROJECT
		"%s: no room for any of %d new gateways, not protecting %pI4 of %s and those after it until a route changes%s\n",
		__func__, ARP_GW_PENDING_MAX, &walk->left_gw,
		walk->left_dev->name, arp_log_tag(net));
}

static void arp_gw_sync_net(struct net *net, struct arp_gw_walk *walk)
{
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);
	struct net_device *dev;
	struct arp_gw_dev *gd;
	struct arp_gw_rec *rec;
	bool made = false;
	unsigned int i;

	ASSERT_RTNL();

	walk->npending = 0;
	walk->incomplete = false;
	walk->want = 0;

	for_each_netdev(net, dev) {
		gd = arp_gw_dev_rtnl(dev);
		if (!gd)
			continue;
		gd->full = false;
		list_for_each_entry(rec, &gd->recs, list) {
			rec->seen = false;
			rec->nexthops = 0;
		}
	}

	for_each_netdev(net, dev) {
		ip_fib_for_each_gw(dev, arp_gw_mark, walk);
		arp_gw_trim(dev, walk);
	}
	arp_gw_mark_nexthops(net, walk);

	for (i = 0; i < walk->npending; i++)
		if (arp_gw_make(&arp_gw_pending[i], walk))
			made = true;

	/*
	 * Short of memory for a record, or past ARP_GW_PENDING_MAX new
	 * gateways in one walk, the rest are taken by another walk. The
	 * first walk short of memory is followed by one right away, see
	 * arp_gw_sync_work(), and only when that is short as well does the
	 * next wait. A full walk that made no record at all would only come
	 * out the same again, the routes being what they were: what it
	 * noted was all refused, which a device's routes through
	 * "ip nexthop" objects can still bring about, see arp_gw_trim().
	 * The next route change tries again instead.
	 */
	if (walk->want ? walk->filled : walk->incomplete && made)
		arp_gw_sync_later(agn);
	else if (walk->incomplete && !walk->want)
		arp_gw_stuck(net, walk);
	if (!walk->incomplete || made)
		agn->stuck_logged = false;

	for_each_netdev(net, dev) {
		gd = arp_gw_dev_rtnl(dev);
		if (gd)
			arp_gw_sweep(gd, !walk->want && !walk->incomplete);
	}
}

/*
 * Every routed record of the namespace, see arp_gw_net_recheck(). Ahead of
 * a walk that can include one whose last nexthop has left since the walk
 * before. Its address may be another host's by now, with an entry that is
 * right, so it is passed over, and left to the walk in case a route
 * through it comes back.
 */
static void arp_gw_recheck_net(struct net *net)
{
	struct net_device *dev;
	struct arp_gw_dev *gd;
	struct arp_gw_rec *rec;

	ASSERT_RTNL();

	for_each_netdev(net, dev) {
		gd = arp_gw_dev_rtnl(dev);
		if (!gd)
			continue;
		list_for_each_entry(rec, &gd->recs, list)
			if (rec->routed && rec->nexthops) {
				arp_gw_unsettled(dev, rec);
				arp_gw_recheck_entry(dev, rec);
			} else if (rec->routed) {
				rec->passed = true;
			}
	}
}

/*
 * Settle once more the entries of the gateways the sync just brought
 * under protection. A packet that found no record in arp_gw_check(), or
 * found arp_project_enable off, goes on to the table unjudged, and one
 * that was refused with ignore_gw_update_by_* off goes on as well. It can
 * get there after the record is out and the entry was settled, and the entry
 * then holds whatever that packet claimed, with nothing left to look at it
 * again: the host sends the gateway's traffic there, and with nothing
 * protected yet it learns the address as the gateway's when it refreshes
 * the entry.
 *
 * arp_process() goes from the verdict to the table within one RCU
 * read-side critical section. One that is still running when
 * synchronize_rcu() returns began after it was called, so it sees the
 * record and the setting; every earlier one is done, and what it wrote is
 * seen here. That orders both sides, so neither needs a barrier of its
 * own, and a packet pays nothing for this whether or not its device has a
 * gateway.
 *
 * Called without RTNL, which every namespace would otherwise wait for
 * through the grace period. rec->unsettled needs no lock: only the sync
 * work uses it, and that never runs twice at once.
 */
static void arp_gw_settle_late(struct net *net)
{
	struct net_device *dev;

	synchronize_rcu();

	rcu_read_lock();
	for_each_netdev_rcu(net, dev) {
		struct arp_gw_dev *gd = arp_gw_dev_of(dev);
		struct arp_gw_rec *rec;

		if (!gd)
			continue;

		list_for_each_entry_rcu(rec, &gd->recs, list) {
			if (!rec->unsettled)
				continue;
			rec->unsettled = false;
			arp_gw_recheck_entry(dev, rec);
		}
	}
	rcu_read_unlock();
}

/*
 * Take what arp_gw_net_recheck() asked for, and return whether the recheck
 * is still to be made. One for ignore_gw_update_by_request or _by_reply is
 * not once that is off again: the packets it lets through to the table
 * would have their entry failed. arp_project_enable is looked at for each
 * entry, see arp_gw_recheck_entry().
 */
static bool arp_gw_recheck_due(struct arp_gw_net *agn)
{
	bool due = test_and_clear_bit(ARP_GW_NET_RECHECK, &agn->flags);

	if (test_and_clear_bit(ARP_GW_NET_RECHECK_REQUEST, &agn->flags) &&
	    READ_ONCE(agn->cfg.ignore_by_request))
		due = true;
	if (test_and_clear_bit(ARP_GW_NET_RECHECK_REPLY, &agn->flags) &&
	    READ_ONCE(agn->cfg.ignore_by_reply))
		due = true;

	return due;
}

/*
 * Walk the routes of the namespace once and bring its records in line.
 * Returns the CPU time that took with RTNL held, see arp_gw_sync_gap().
 */
static u64 arp_gw_walk_routes(struct arp_gw_net *agn,
			      struct arp_gw_walk *walk)
{
	u64 start, took;

	rtnl_lock();
	start = task_sched_runtime(current);
	WRITE_ONCE(agn->synced_at, arp_stamp());
	arp_gw_sync_net(agn->net, walk);
	if (arp_gw_recheck_due(agn))
		arp_gw_recheck_net(agn->net);
	took = task_sched_runtime(current) - start;
	rtnl_unlock();

	if (test_and_clear_bit(ARP_GW_NET_UNSETTLED, &agn->flags))
		arp_gw_settle_late(agn->net);

	return took;
}

/*
 * The next walk is not due yet. If arp_gw_net_recheck() asked for it, look
 * at the entries of the gateways there are records of now, at most once
 * every ARP_GW_SYNC_GAP and as long after a walk. Returns how long the
 * work can wait, up to next.
 */
static unsigned long arp_gw_recheck_early(struct arp_gw_net *agn,
					  unsigned long next)
{
	unsigned long wait;

	if (!(READ_ONCE(agn->flags) & ARP_GW_NET_RECHECK_ANY))
		return next;

	wait = arp_gw_sync_wait(agn->synced_at, 0);
	wait = arp_gw_sync_wait(agn->rechecked_at, wait);
	if (wait)
		return min(wait, next);

	rtnl_lock();
	agn->rechecked_at = arp_stamp();
	if (arp_gw_recheck_due(agn))
		arp_gw_recheck_net(agn->net);
	rtnl_unlock();

	if (test_and_clear_bit(ARP_GW_NET_UNSETTLED, &agn->flags))
		arp_gw_settle_late(agn->net);

	return next;
}

static void arp_gw_sync_work(struct work_struct *work)
{
	struct arp_gw_net *agn = container_of(to_delayed_work(work),
					      struct arp_gw_net, sync_work);
	struct arp_gw_walk walk = {
		.spare = LIST_HEAD_INIT(walk.spare),
	};
	struct arp_gw_rec *rec, *tmp;
	struct mem_cgroup *old_memcg;
	unsigned long next;
	u64 took;

	/*
	 * Whatever queued the work, and however early, the walks of a
	 * namespace stay as far apart as arp_gw_sync_gap() says.
	 */
	if (arp_within(agn->synced_at, agn->sync_gap)) {
		next = arp_after(agn->synced_at, agn->sync_gap) - jiffies;
		schedule_delayed_work(&agn->sync_work,
				      arp_gw_recheck_early(agn, next));
		return;
	}

	old_memcg = set_active_memcg(agn->memcg);
	took = arp_gw_walk_routes(agn, &walk);
	if (walk.want) {
		arp_gw_spare_fill(&walk);
		took += arp_gw_walk_routes(agn, &walk);
	}
	set_active_memcg(old_memcg);
	agn->sync_gap = arp_gw_sync_gap(agn->net, took);

	list_for_each_entry_safe(rec, tmp, &walk.spare, list)
		kfree(rec);
}

static int arp_gw_nexthop_event(struct notifier_block *nb,
				unsigned long event, void *ptr)
{
	struct arp_gw_net *agn = container_of(nb, struct arp_gw_net, nh_nb);

	if (event == NEXTHOP_EVENT_REPLACE || event == NEXTHOP_EVENT_DEL)
		arp_gw_sync_later(agn);

	return NOTIFY_DONE;
}

static int __net_init arp_gw_net_init(struct net *net)
{
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);
	int err;

	agn->net = net;
	INIT_DELAYED_WORK(&agn->sync_work, arp_gw_sync_work);
	INIT_DELAYED_WORK(&agn->verify_work, arp_gw_verify_work);
	spin_lock_init(&agn->verify_lock);
	spin_lock_init(&agn->attacker_lock);
	agn->nh_nb.notifier_call = arp_gw_nexthop_event;
	agn->memcg = get_mem_cgroup_from_current();
	ratelimit_state_init(&agn->print_rs, ARP_PRINT_INTERVAL,
			     ARP_PRINT_BURST);
	if (!net_eq(net, &init_net)) {
		snprintf(agn->log_tag, sizeof(agn->log_tag),
			 " in namespace %u", net->ns.inum);
		ratelimit_set_flags(&agn->print_rs, RATELIMIT_MSG_ON_RELEASE);
	}

	/*
	 * A namespace starts out with what /sys/kernel/arp_project shows.
	 * One made while a file there is being written can miss that
	 * write; the file can simply be written again.
	 */
	agn->cfg = (struct arp_gw_cfg) {
		.enable			= READ_ONCE(arp_project_enable),
		.print_info		= READ_ONCE(print_arp_info),
		.ignore_by_request	= READ_ONCE(ignore_gw_update_by_request),
		.ignore_by_reply	= READ_ONCE(ignore_gw_update_by_reply),
		.ignore_proxy		= READ_ONCE(ignore_proxy_arp),
		.ignore_redirect	= READ_ONCE(ignore_gw_redirect),
		.allow_change		= READ_ONCE(allow_gw_hwaddr_change),
		.allow_multi		= READ_ONCE(allow_multi_gw_hwaddr),
		.attacker_timeout	= READ_ONCE(attacker_timeout),
	};

	err = register_nexthop_notifier(net, &agn->nh_nb, NULL);
	if (err)
		goto err_memcg;

	err = arp_gw_proc_init(net);
	if (err)
		goto err_notifier;

	err = arp_gw_sysctl_init(net, agn);
	if (err)
		goto err_proc;

	return 0;

err_proc:
	arp_gw_proc_exit(net);
err_notifier:
	unregister_nexthop_notifier(net, &agn->nh_nb);
err_memcg:
	mem_cgroup_put(agn->memcg);
	return err;
}

/*
 * The FIB of the namespace is gone by now, its pernet exit running ahead
 * of this one, the namespace is off the list the writers of
 * /sys/kernel/arp_project walk, and its sysctl went first below, so
 * nothing should queue the sync work again.
 *
 * So are the devices, so no packet opens a verification and arms
 * verify_work again, though the work re-arms itself at the end of a run.
 * Both works are disabled rather than cancelled: a disabled work refuses
 * to be queued for good, so nothing is left queued once this returns,
 * whatever order the rest of the teardown runs in.
 *
 * The block list needs nothing either. Each device took its entries
 * with it as it went (arp_attacker_forget_dev()), and the table is part
 * of this struct, so whatever might still be in it goes with it.
 */
static void __net_exit arp_gw_net_exit(struct net *net)
{
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);

	arp_gw_sysctl_exit(agn);
	arp_gw_proc_exit(net);
	unregister_nexthop_notifier(net, &agn->nh_nb);
	disable_delayed_work_sync(&agn->sync_work);
	disable_delayed_work_sync(&agn->verify_work);
	mem_cgroup_put(agn->memcg);
}

static struct pernet_operations arp_gw_net_ops = {
	.init = arp_gw_net_init,
	.exit = arp_gw_net_exit,
	.id   = &arp_gw_net_id,
	.size = sizeof(struct arp_gw_net),
};

/*
 * A unicast ARP request for the gateway's address, sent to one specific
 * hardware address. Nobody else on a switched link sees it, so an answer
 * to it is the one piece of evidence here that the sender of a packet
 * cannot write for somebody else.
 */
static bool arp_gw_probe(struct net_device *dev, __be32 gw,
			 const unsigned char *target_ha)
{
	__be32 saddr = inet_select_addr(dev, gw, RT_SCOPE_LINK);

	if (!saddr)
		return false;

	return !arp_send_dst(ARPOP_REQUEST, ETH_P_ARP, gw, dev, saddr,
			     target_ha, dev->dev_addr, NULL, NULL);
}

/*
 * Send the two probes of a round. A probe that did not go out, for want
 * of a source address or of memory, or dropped by NF_ARP_OUT or by the
 * device's egress or qdisc, cannot be answered, so it is noted for the
 * verdict, see __arp_gw_unprobed(). Nothing to answer, nothing taken as
 * an answer either. The note goes to the verification of the claimant
 * probed here; one opened on another claimant meanwhile is left alone.
 * Called under rcu_read_lock().
 */
static void arp_gw_probe_round(struct net_device *dev,
			       struct arp_gw_rec *rec,
			       const unsigned char *probe_protected,
			       const unsigned char *probe_claimant)
{
	bool protected_sent = arp_gw_probe(dev, rec->gw, probe_protected);
	bool claimant_sent = arp_gw_probe(dev, rec->gw, probe_claimant);

	if (protected_sent && claimant_sent)
		return;

	spin_lock_bh(&rec->lock);
	if (rec->verifying && rec->addr_len == dev->addr_len &&
	    !memcmp(rec->claimant_hwaddr, probe_claimant, dev->addr_len)) {
		if (!protected_sent) {
			rec->protected_unsent = true;
			rec->protected_probe_at = 0;
		}
		if (!claimant_sent) {
			rec->claimant_unsent = true;
			rec->claimant_probe_at = 0;
		}
	}
	spin_unlock_bh(&rec->lock);
}

/*
 * Start the next round of a verification if it is time for one: fewer
 * than ARP_VERIFY_ROUNDS have gone out, and the interval since both the
 * last round and the last pair of probes is up. Fills in the two
 * addresses to probe and returns true when it did. Callers hold
 * rec->lock.
 */
static bool __arp_gw_next_round(struct arp_gw_rec *rec, u8 addr_len,
				unsigned char *probe_protected,
				unsigned char *probe_claimant)
{
	unsigned long now = arp_stamp();

	if (rec->round >= ARP_VERIFY_ROUNDS ||
	    arp_within(rec->round_at, ARP_VERIFY_INTERVAL) ||
	    arp_within(rec->probe_at, ARP_VERIFY_INTERVAL))
		return false;

	memcpy(probe_protected, rec->protected_hwaddr, addr_len);
	memcpy(probe_claimant, rec->claimant_hwaddr, addr_len);
	rec->round++;
	rec->round_at = now;
	rec->probe_at = now;
	rec->protected_probe_at = now;
	rec->claimant_probe_at = now;

	return true;
}

/*
 * Is it time to read the verdict? The last round has had its interval to
 * be answered in, or the deadline has passed, the rounds done or not.
 * Callers hold rec->lock.
 */
static bool __arp_gw_judge_due(const struct arp_gw_rec *rec)
{
	return (rec->round >= ARP_VERIFY_ROUNDS &&
		!arp_within(rec->round_at, ARP_VERIFY_INTERVAL)) ||
	       !arp_within(rec->verify_start, ARP_VERIFY_DEADLINE);
}

/*
 * When the verification next has something to do: the next round once
 * the interval since both the last round and the last pair of probes
 * is up, or the verdict once the last round has had its interval, and
 * the deadline either way. Whatever is already due is due now.
 * Callers hold rec->lock.
 */
static unsigned long __arp_gw_next_event(const struct arp_gw_rec *rec)
{
	unsigned long deadline = arp_after(rec->verify_start,
					   ARP_VERIFY_DEADLINE);
	unsigned long next = arp_after(rec->round_at, ARP_VERIFY_INTERVAL);

	if (rec->round < ARP_VERIFY_ROUNDS) {
		unsigned long probe = arp_after(rec->probe_at,
						ARP_VERIFY_INTERVAL);

		if (time_after(probe, next))
			next = probe;
	}

	return time_before(next, deadline) ? next : deadline;
}

/*
 * Is the silence the verdict would rest on only this host's? Too few
 * answers from the claimant, or none from the protected address, say
 * nothing when a probe to that side never went out: read as a verdict
 * they would refuse a real new gateway for ARP_VERIFY_HOLDOFF, or move
 * the protected address to the claimant while the gateway is alive.
 * Callers hold rec->lock.
 */
static bool __arp_gw_unprobed(const struct arp_gw_rec *rec)
{
	if (rec->claimant_replies < ARP_CLAIMANT_ANSWERS)
		return rec->claimant_unsent;

	return rec->protected_replies < ARP_PROTECTED_ANSWERS &&
	       rec->protected_unsent;
}

/*
 * Read the verdict off the answers the rounds collected and close the
 * verification. The claimant is copied to claimant_out for whatever the
 * verdict calls for. Callers hold rec->lock.
 */
static enum arp_gw_verdict __arp_gw_judge(struct arp_gw_rec *rec,
					  const struct arp_gw_cfg *cfg,
					  u8 addr_len,
					  unsigned char *claimant_out)
{
	enum arp_gw_verdict verdict;

	memcpy(claimant_out, rec->claimant_hwaddr, addr_len);

	/*
	 * Nothing is judged: the claimant is neither refused nor taken,
	 * and a rejoin keeps its verdict for the next verification, which
	 * the claimant's next answer to this host's broadcast opens.
	 */
	if (__arp_gw_unprobed(rec)) {
		__arp_gw_verify_reset(rec);
		return ARP_GW_UNPROBED;
	}

	if (rec->claimant_replies < ARP_CLAIMANT_ANSWERS) {
		verdict = ARP_GW_NOT_PROVEN;
	} else if (rec->protected_replies >= ARP_PROTECTED_ANSWERS) {
		/*
		 * The protected address and the claimant each answer a probe
		 * addressed to it alone. That is a gateway with more than
		 * one port, or a live attacker beside the real gateway; ARP
		 * cannot tell the two apart. With allow_multi_gw_hwaddr the
		 * claimant is taken as another gateway port, otherwise the
		 * stricter rule stands and it is blocked.
		 *
		 * With every further port already taken there is nowhere to
		 * keep it, so it would still be refused on its next packet,
		 * and each broadcast it answered would open the verification
		 * again. It is refused for the hold-off instead, like a
		 * claimant that never proved itself. It is not blocked: it
		 * answered beside a live gateway exactly as a real further
		 * port does, and blocking it would cut a port that may well
		 * be live, where refusing it only keeps the table on the
		 * ports already accepted.
		 */
		if (!READ_ONCE(cfg->allow_multi))
			verdict = ARP_GW_ATTACKER;
		else if (__arp_gw_alt_store(rec, rec->claimant_hwaddr,
					    addr_len))
			verdict = ARP_GW_COGATEWAY;
		else
			verdict = ARP_GW_PORTS_FULL;
	} else if (rec->contested) {
		/*
		 * The protected address is silent and more than one station
		 * answered for the gateway. Only the last of them was probed,
		 * and being last is a matter of answering later, which any
		 * station on the link can do. Taking it would hand the
		 * gateway to whoever waits out the real one, so nothing is
		 * taken, however allow_gw_hwaddr_change is set and whether
		 * or not the route came back.
		 */
		verdict = ARP_GW_CONTESTED;
	} else if (READ_ONCE(cfg->allow_change)) {
		memcpy(rec->protected_hwaddr, rec->claimant_hwaddr, addr_len);
		__arp_gw_alts_clear(rec);
		verdict = ARP_GW_RELEARNED;
	} else if (rec->rejoined) {
		/*
		 * The route was away and the protected address has not
		 * answered anything since it came back: most likely another
		 * network with its gateway at the same address, see rejoined.
		 */
		memcpy(rec->protected_hwaddr, rec->claimant_hwaddr, addr_len);
		__arp_gw_alts_clear(rec);
		verdict = ARP_GW_MOVED;
	} else {
		verdict = ARP_GW_REPLACED;
	}

	/*
	 * One verdict is all a rejoin earns. Past it the gateway has been
	 * judged on the link it came back on, and a later claim is judged
	 * by the usual rules. A contested verdict judged nobody, so the
	 * rejoin stands for the next one: once a single station answers,
	 * it is judged as it would have been without the race.
	 */
	if (verdict != ARP_GW_CONTESTED)
		rec->rejoined = false;

	/*
	 * A contested verdict refuses nobody for the hold-off. Refusing the
	 * last claimant would only leave the others to answer the next
	 * broadcast alone: the real gateway, when it was last, would be
	 * kept out while an attacker that answered beside it is verified
	 * uncontested.
	 */
	if (verdict == ARP_GW_NOT_PROVEN || verdict == ARP_GW_REPLACED ||
	    verdict == ARP_GW_PORTS_FULL) {
		memcpy(rec->refused_hwaddr, rec->claimant_hwaddr, addr_len);
		rec->refused_at = arp_stamp();
		rec->refused = true;
	} else if (verdict != ARP_GW_CONTESTED) {
		rec->refused = false;
	}

	__arp_gw_verify_reset(rec);

	return verdict;
}

/*
 * Have verify_work run no later than when, and at least a jiffy from
 * now.
 *
 * Several verifications share the one work item, so this only ever
 * brings it forward. queue_delayed_work() leaves a work that is already
 * pending alone, which would hold this verification up behind a later
 * one; mod_delayed_work() always moves it, which would hold an earlier
 * one up behind this. So the first is used when the work is idle and
 * the second only when it is pending for later than when. A work that
 * is pending with its timer already expired is about to run and will
 * see this verification, so it is left alone.
 *
 * Never with a delay of 0, which queues the work at once without setting
 * timer.expires, leaving a stale value for the comparison here.
 */
static void arp_gw_verify_arm(struct arp_gw_net *agn, unsigned long when)
{
	struct delayed_work *dw = &agn->verify_work;
	long delay;

	spin_lock_bh(&agn->verify_lock);
	delay = max_t(long, (long)(when - jiffies), 1);
	if (!delayed_work_pending(dw))
		queue_delayed_work(system_percpu_wq, dw, delay);
	else if (time_before(jiffies + delay, dw->timer.expires))
		mod_delayed_work(system_percpu_wq, dw, delay);
	spin_unlock_bh(&agn->verify_lock);
}

/*
 * arp_project
 *
 * Handle a packet that claims the gateway's protocol address.
 *
 * The rules are:
 *
 *   The protected address is accepted and noted as alive.
 *
 *   Any other address is refused, and is probed. So is the protected
 *   address. Over ARP_VERIFY_ROUNDS rounds we watch which of the two
 *   answers a request addressed to it alone, counting only replies that
 *   land inside ARP_PROBE_WINDOW after the probe and only one per probe:
 *
 *     both answer          the gateway is still there and somebody else
 *                          answers for its address as well: another
 *                          port of the gateway or an attacker. It is
 *                          accepted as another port with
 *                          allow_multi_gw_hwaddr, blocked without it.
 *                          Past ARP_GW_ALT_MACS further ports it is
 *                          refused, not blocked.
 *
 *     only the claimant    the protected address is gone, so the gateway
 *                          was replaced rather than attacked. It is
 *                          taken only when allow_gw_hwaddr_change is set,
 *                          and never when another station answered the
 *                          broadcast as well during the verification.
 *
 *     claimant silent      whoever sent the packet put somebody else's
 *                          address in it. Nobody is blocked.
 *
 * This only opens the verification, sending the first round, and counts
 * the answers that come back. The later rounds and the verdict are
 * arp_gw_verify_work()'s, on time, so they come whether or not the
 * claimant sends anything more. Until the verdict every packet of the
 * claimant is refused.
 *
 * The protected address is never blocked, whatever arrives on the wire.
 */
static enum arp_gw_verdict arp_gw_claim(struct net_device *dev,
					struct arp_gw_rec *rec,
					unsigned char *sha, bool trusted,
					bool is_reply, bool answered, bool for_us,
					bool to_local, bool learn_for_us,
					unsigned char *probe_protected,
					unsigned char *probe_claimant,
					unsigned char *blocked)
{
	enum arp_gw_verdict verdict = ARP_GW_NOTHING;
	struct neighbour *n;
	unsigned char cached[MAX_ADDR_LEN];
	bool have_cached = false;
	unsigned long learn_window = arp_gw_learn_window(dev);
	unsigned long wake = 0;
	bool arm = false;
	__be32 gw = rec->gw;

	/*
	 * What the ARP table holds for the gateway right now, when the
	 * administrator put it there: a permanent or noarp entry. Any other
	 * entry may have been written by whoever sent the gateway's address
	 * before there was a record to judge the packet, the moment between
	 * a route being added and the sync making its record, or by a packet
	 * judged against a record that clear_gw_hwaddr was just emptying.
	 * The record's making and clear_gw_hwaddr fail such an entry, see
	 * arp_gw_fail_entry(), but a packet already past its verdict can
	 * still land in the table after that, so the entry is never taken
	 * on trust. A failed entry carries the last address it had too, and
	 * arp_gw_drop_entry() leaves a blocked address behind in one.
	 */
	n = ipv4_neigh_lookup(dev, &gw);
	if (n) {
		neigh_ha_snapshot(cached, n, dev);
		have_cached = (READ_ONCE(n->nud_state) &
			       (NUD_PERMANENT | NUD_NOARP)) &&
			      memchr_inv(cached, 0, dev->addr_len);
		neigh_release(n);
	}

	spin_lock_bh(&rec->lock);

	__arp_gw_bind(rec, dev->addr_len);

	/*
	 * The first address the gateway is known by is the protected one:
	 * the one the administrator set in the ARP table, or else the answer
	 * to this host's own question.
	 *
	 * The answer is protected on the reply itself. On the reply that
	 * first resolves the gateway the entry is still incomplete, so
	 * protection read off the table would only appear on some later
	 * packet and everything in between would go unguarded.
	 *
	 * But only a reply addressed to this host, within
	 * arp_gw_learn_window() of its request for the gateway, from a
	 * hardware address that can be a station's. Any station can send a
	 * broadcast reply, a gratuitous one or a request from the gateway's
	 * address before the gateway is first resolved. Taking the address
	 * from that would protect the sender's, and the real gateway would
	 * then be the claimant, refused or blocked. Such a packet is kept off
	 * the table instead. Nothing is lost by that: the table learns the
	 * gateway when this host asks for it.
	 */
	if (!rec->protected) {
		const char *why = NULL;

		if (have_cached) {
			memcpy(rec->protected_hwaddr, cached, dev->addr_len);
			rec->protected = true;
		} else if (trusted && is_reply && learn_for_us &&
			   __arp_gw_asked_within(rec, sha, dev->addr_len,
						 learn_window) &&
			   arp_gw_station_addr(dev, sha)) {
			memcpy(rec->protected_hwaddr, sha, dev->addr_len);
			rec->protected = true;
		} else {
			/*
			 * An answer to this host's question that is refused
			 * for its framing alone is refused again on every
			 * retry, so the gateway is never learnt. With
			 * ignore_gw_update_by_reply set the host then cannot
			 * reach it at all, and the refusal is silent above.
			 */
			if (is_reply && to_local &&
			    __arp_gw_asked_within(rec, sha, dev->addr_len,
						  learn_window) &&
			    arp_gw_station_addr(dev, sha)) {
				if (!trusted)
					why = "its link source is not its sender address";
				else if (!learn_for_us)
					why = "it is not addressed to this host's hardware address";
			}
			spin_unlock_bh(&rec->lock);
			if (why)
				arp_ns_warn_ratelimited(dev_net(dev), ARP_PROJECT
					"%s: %*phC answered for the gateway but %s, not learnt"
					ARP_GW_WHERE "\n",
					__func__, dev->addr_len, sha, why,
					dev->name, &gw, arp_log_tag(dev_net(dev)));
			return ARP_GW_UNPROTECTED;
		}
	}

	if (!memcmp(sha, rec->protected_hwaddr, dev->addr_len)) {
		/*
		 * The gateway itself. Only a reply that lands inside the
		 * window after the probe we addressed to it counts, and only
		 * one per probe, so a stream of replies cannot stand in for
		 * answers that were never given.
		 */
		if (trusted && answered && rec->verifying &&
		    arp_within(rec->protected_probe_at, ARP_PROBE_WINDOW)) {
			rec->protected_probe_at = 0;
			if (rec->protected_replies < U8_MAX)
				rec->protected_replies++;
			rec->rejoined = false;
		} else if (trusted && for_us &&
			   __arp_gw_asked_for(rec, sha, dev->addr_len)) {
			/*
			 * Answering this host's own request is the gateway
			 * still being there after its route came back.
			 */
			rec->rejoined = false;
		}
		spin_unlock_bh(&rec->lock);

		return ARP_GW_NOTHING;
	}

	/*
	 * An address already accepted as another of the gateway's ports.
	 * Let it through like the protected one, without verifying again,
	 * as long as it only speaks when spoken to. A real further port
	 * answers what it is asked; a reply nobody asked for is what a
	 * spoofing tool sends, so one that slipped in by answering a
	 * broadcast in time goes again the first time it does that. The
	 * protected address is not held to this: a gateway announcing
	 * itself unasked is nothing unusual.
	 *
	 * Nor does a further port get to move the table with a request of
	 * its own. A request cannot be told from one sent by somebody who
	 * slipped in and now keeps the table with requests alone, never
	 * sending the reply that would have it dropped. It is answered, but
	 * the table only goes to a further port on an answer this host
	 * asked for.
	 *
	 * An unasked reply whose link source is not its sender may not
	 * even be the port's own, so it does not cost the port its place:
	 * anybody on the link could send one to throw a real further port
	 * out. It is kept off the table all the same, or whoever sends it
	 * could hold the table on the port's address.
	 */
	if (__arp_gw_alt_match(rec, sha, dev->addr_len)) {
		if (!is_reply) {
			verdict = ARP_GW_HOLD;
		} else if (!(for_us &&
			     __arp_gw_asked_for(rec, sha, dev->addr_len))) {
			if (trusted) {
				__arp_gw_alt_remove(rec, sha, dev->addr_len);
				memcpy(blocked, sha, dev->addr_len);
				verdict = ARP_GW_EVICTED;
			} else {
				verdict = ARP_GW_UNSOLICITED;
			}
		}
		spin_unlock_bh(&rec->lock);
		return verdict;
	}

	/* Somebody else is claiming the gateway's address. */
	verdict = ARP_GW_DENY;

	/*
	 * Not from an address a station can have: no probe goes out to it,
	 * so it can neither replace the gateway nor become one of its ports.
	 */
	if (!arp_gw_station_addr(dev, sha)) {
		spin_unlock_bh(&rec->lock);
		return ARP_GW_DENY;
	}

	/*
	 * A claimant an earlier verification refused. Nothing it can send
	 * changes that verdict, so let the refusal stand until the
	 * hold-off is up rather than probing for it again.
	 */
	if (!rec->verifying && rec->refused &&
	    !memcmp(sha, rec->refused_hwaddr, dev->addr_len)) {
		if (arp_within(rec->refused_at, ARP_VERIFY_HOLDOFF)) {
			spin_unlock_bh(&rec->lock);
			return ARP_GW_REFUSED;
		}
		rec->refused = false;
	}

	/*
	 * Only an answer to a question this host put to the whole link opens
	 * a verification: a reply addressed to this host's own addresses,
	 * landing within ARP_PROBE_WINDOW of a broadcast request for the
	 * gateway. A reply nobody asked for, or a request sent from the
	 * gateway's address, is refused without a probe going out. That is
	 * what a spoofing tool sends by default, and a verification opened
	 * by it was what let a live attacker prove itself another port of
	 * the gateway. The claimant already being verified goes on through,
	 * since its answers to the probes are what the verdict is read off.
	 */
	if ((!rec->verifying ||
	     memcmp(rec->claimant_hwaddr, sha, dev->addr_len)) &&
	    !(trusted && for_us &&
	      arp_within(READ_ONCE(rec->asked_at), ARP_PROBE_WINDOW))) {
		spin_unlock_bh(&rec->lock);
		return ARP_GW_UNSOLICITED;
	}

	/*
	 * A new claim, or a second claimant while one is being verified, in
	 * which case the verification starts over on the newest one and is
	 * marked contested, see ARP_GW_CONTESTED. The first round goes out
	 * now unless the probe throttle holds it back; either way
	 * verify_work takes it from here.
	 */
	if (!rec->verifying ||
	    memcmp(rec->claimant_hwaddr, sha, dev->addr_len)) {
		bool contested = rec->verifying;

		__arp_gw_verify_reset(rec);
		rec->verifying = true;
		rec->contested = contested;
		rec->verify_start = arp_stamp();
		memcpy(rec->claimant_hwaddr, sha, dev->addr_len);
		__arp_gw_next_round(rec, dev->addr_len, probe_protected,
				    probe_claimant);
		wake = __arp_gw_next_event(rec);
		arm = true;
		verdict = ARP_GW_PROBING;
	} else if (trusted && answered &&
		   arp_within(rec->claimant_probe_at, ARP_PROBE_WINDOW)) {
		rec->claimant_probe_at = 0;
		if (rec->claimant_replies < U8_MAX)
			rec->claimant_replies++;
	}

	spin_unlock_bh(&rec->lock);

	if (arm)
		arp_gw_verify_arm(net_generic(dev_net(dev), arp_gw_net_id), wake);

	return verdict;
}

/*
 * arp_project
 *
 * Blocked hardware addresses.
 *
 * One entry per address that verification proved hostile. Each
 * namespace has a table of its own, shared by its devices; each entry
 * belongs to the device it was caught on and blocks the address only
 * there. attacker_timeout defaults to 0, which keeps an entry until
 * clear_attacker_hwaddr is written. An attacker working through a run
 * of addresses fills the table, so the oldest entry gives way rather
 * than the newest being turned away. That only reaches the table of the
 * namespace it is caught in: whoever runs one namespace cannot push out
 * what another has blocked.
 */

static struct arp_gw_net *arp_attacker_net(const struct net_device *dev)
{
	return net_generic(dev_net(dev), arp_gw_net_id);
}

/*
 * Drop entries older than attacker_timeout. Callers hold
 * agn->attacker_lock, and give the count returned to
 * arp_attacker_log_expired() once they have released it.
 */
static unsigned int __arp_attacker_expire(struct arp_gw_net *agn)
{
	unsigned int timeout = READ_ONCE(agn->cfg.attacker_timeout);
	struct arp_attacker *slot;
	unsigned int dropped = 0;
	u64 now = get_jiffies_64();
	int i;

	if (!timeout)
		return 0;

	for (i = 0; i < ARP_ATTACKER_SLOTS; i++) {
		slot = &agn->attackers[i];
		if (!slot->addr_len)
			continue;
		if (time_before_eq64(now, slot->timed_from + (u64)timeout * HZ))
			continue;

		memset(slot, 0, sizeof(*slot));
		dropped++;
	}

	return dropped;
}

/* Whoever finds the entries timed out logs it, or nobody does. */
static void arp_attacker_log_expired(const struct net *net,
				     unsigned int dropped)
{
	if (dropped)
		arp_ns_info(net,
			    ARP_PROJECT "%s: %u blocked address(es) timed out%s\n",
			    __func__, dropped, arp_log_tag(net));
}

/* Callers hold agn->attacker_lock. */
static struct arp_attacker *__arp_attacker_find(struct arp_gw_net *agn,
						const struct net_device *dev,
						const unsigned char *hwaddr)
{
	struct arp_attacker *slot;
	int i;

	for (i = 0; i < ARP_ATTACKER_SLOTS; i++) {
		slot = &agn->attackers[i];
		if (slot->addr_len == dev->addr_len &&
		    slot->ifindex == dev->ifindex &&
		    !memcmp(slot->hwaddr, hwaddr, dev->addr_len))
			return slot;
	}

	return NULL;
}

static bool arp_is_attacker(const struct net_device *dev,
			    const unsigned char *hwaddr)
{
	struct arp_gw_net *agn = arp_attacker_net(dev);
	unsigned int dropped;
	bool match;

	spin_lock_bh(&agn->attacker_lock);
	dropped = __arp_attacker_expire(agn);
	match = __arp_attacker_find(agn, dev, hwaddr) != NULL;
	spin_unlock_bh(&agn->attacker_lock);

	arp_attacker_log_expired(dev_net(dev), dropped);

	return match;
}

static void arp_set_attacker(const struct net_device *dev,
			     const unsigned char *hwaddr)
{
	struct arp_gw_net *agn = arp_attacker_net(dev);
	struct arp_attacker *slot;
	bool evicted = false;
	unsigned int dropped;
	int i;

	if (WARN_ON_ONCE(dev->addr_len > MAX_ADDR_LEN))
		return;

	spin_lock_bh(&agn->attacker_lock);
	dropped = __arp_attacker_expire(agn);

	slot = __arp_attacker_find(agn, dev, hwaddr);
	if (!slot) {
		/* A free slot if there is one, otherwise the oldest entry. */
		for (i = 0; i < ARP_ATTACKER_SLOTS; i++) {
			if (!agn->attackers[i].addr_len) {
				slot = &agn->attackers[i];
				break;
			}
			if (!slot ||
			    time_before64(agn->attackers[i].seen, slot->seen))
				slot = &agn->attackers[i];
		}
		evicted = slot->addr_len != 0;
	}

	memset(slot, 0, sizeof(*slot));
	slot->ifindex = dev->ifindex;
	slot->addr_len = dev->addr_len;
	memcpy(slot->hwaddr, hwaddr, dev->addr_len);
	slot->seen = get_jiffies_64();
	slot->timed_from = slot->seen;
	spin_unlock_bh(&agn->attacker_lock);

	arp_attacker_log_expired(dev_net(dev), dropped);
	if (evicted)
		arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
			"%s: all %d slots were taken, dropped the oldest%s\n",
			__func__, ARP_ATTACKER_SLOTS,
			arp_log_tag(dev_net(dev)));
}

/* Drop one entry. Returns whether there was one. */
static bool arp_attacker_forget(const struct net_device *dev,
				const unsigned char *hwaddr)
{
	struct arp_gw_net *agn = arp_attacker_net(dev);
	struct arp_attacker *slot;
	bool found = false;

	spin_lock_bh(&agn->attacker_lock);
	slot = __arp_attacker_find(agn, dev, hwaddr);
	if (slot) {
		memset(slot, 0, sizeof(*slot));
		found = true;
	}
	spin_unlock_bh(&agn->attacker_lock);

	return found;
}

/* The block list of a namespace, for clear_attacker_hwaddr. */
static void arp_gw_net_clear_attackers(struct net *net)
{
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);

	spin_lock_bh(&agn->attacker_lock);
	memset(agn->attackers, 0, sizeof(agn->attackers));
	spin_unlock_bh(&agn->attacker_lock);
}

/*
 * attacker_timeout of a namespace is about to become val. Every entry
 * starts counting the new timeout now, so the clocks are moved before
 * the new value is out. An entry checked in between is still timed by
 * the old value from now, which only keeps it longer; the other way
 * round, the new value would be read against the old start and could
 * drop it at once.
 */
static void arp_gw_net_set_timeout(struct net *net, unsigned int val)
{
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);
	u64 now = get_jiffies_64();
	int i;

	if (val) {
		spin_lock_bh(&agn->attacker_lock);
		for (i = 0; i < ARP_ATTACKER_SLOTS; i++)
			if (agn->attackers[i].addr_len)
				agn->attackers[i].timed_from = now;
		spin_unlock_bh(&agn->attacker_lock);
	}
	WRITE_ONCE(agn->cfg.attacker_timeout, val);
}

/* Drop every entry belonging to a device that is going away. */
static void arp_attacker_forget_dev(const struct net_device *dev)
{
	struct arp_gw_net *agn = arp_attacker_net(dev);
	struct arp_attacker *slot;
	int i;

	spin_lock_bh(&agn->attacker_lock);
	for (i = 0; i < ARP_ATTACKER_SLOTS; i++) {
		slot = &agn->attackers[i];
		if (slot->addr_len && slot->ifindex == dev->ifindex)
			memset(slot, 0, sizeof(*slot));
	}
	spin_unlock_bh(&agn->attacker_lock);
}

/*
 * A protected gateway is never blocked. Without this one rule, a forged
 * packet naming the real gateway would take the gateway away for good,
 * which is the whole reason the record can be permanent.
 *
 * A block list entry belongs to a device, not to a gateway, so an
 * address that is protected for any gateway of the device counts. One
 * router can be the gateway of several routes under different addresses.
 */
static bool arp_gw_is_protected(const struct net_device *dev,
				const unsigned char *hwaddr)
{
	struct arp_gw_dev *gd = arp_gw_dev_of(dev);
	struct arp_gw_rec *rec;
	bool found = false;

	if (!gd)
		return false;

	list_for_each_entry_rcu(rec, &gd->recs, list) {
		if (!READ_ONCE(rec->routed))
			continue;

		spin_lock_bh(&rec->lock);
		found = rec->protected && rec->addr_len == dev->addr_len &&
			!memcmp(rec->protected_hwaddr, hwaddr, dev->addr_len);
		spin_unlock_bh(&rec->lock);

		if (found)
			break;
	}

	return found;
}

/*
 * Drop the gateway entry when it is holding the address we just blocked,
 * unless it is one arp_gw_entry_kept() names.
 */
static void arp_gw_drop_entry(struct net_device *dev, __be32 gw,
			      const unsigned char *hwaddr)
{
	struct neighbour *n = ipv4_neigh_lookup(dev, &gw);
	unsigned char ha[MAX_ADDR_LEN];

	if (!n)
		return;

	neigh_ha_snapshot(ha, n, dev);
	if (!(READ_ONCE(n->nud_state) & NUD_VALID) ||
	    !memchr_inv(ha, 0, dev->addr_len) ||
	    memcmp(ha, hwaddr, dev->addr_len))
		goto out;

	/*
	 * Not an administrative update, so neigh_update() leaves a
	 * permanent or noarp entry alone: what the administrator set is not
	 * for a packet off the link to undo. The entry can change between
	 * the comparison above and the update, the real gateway's answer
	 * landing in between, so the update compares again under the
	 * entry's lock and leaves an entry that moved on alone. An
	 * extern_valid entry neigh_update() would fail, so that one is not
	 * handed to it. Its refresh only ever asks the address it holds,
	 * and it would stay on the blocked one for good, so the link is
	 * asked for as long as it does, and the gateway's answer moves it.
	 */
	if (!arp_gw_entry_kept(n, READ_ONCE(n->nud_state)) &&
	    !neigh_update(n, hwaddr, NUD_FAILED,
			  NEIGH_UPDATE_F_OVERRIDE | NEIGH_UPDATE_F_IF_LLADDR,
			  0)) {
		trace_arp_gw_verdict(dev, gw, ha, "ENTRY_DROPPED");
		arp_gw_count(dev, LINUX_MIB_ARPGWENTRYDROPPED);
		/* A verdict, and never rate limited in init_net. */
		arp_ns_printk(dev_net(dev), false, NULL,
			      KERN_WARNING pr_fmt(ARP_PROJECT
			      "%s: Deleted gateway from ARP table"
			      ARP_GW_WHERE "\n"),
			      __func__, dev->name, &gw,
			      arp_log_tag(dev_net(dev)));
	} else if (arp_gw_entry_kept(n, READ_ONCE(n->nud_state))) {
		arp_ns_info_verdict(dev_net(dev), ARP_PROJECT
			"%s: gateway entry holding %*phC is %s, left in place"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, hwaddr,
			READ_ONCE(n->nud_state) & (NUD_PERMANENT | NUD_NOARP) ?
			"static" : "extern_valid",
			dev->name, &gw, arp_log_tag(dev_net(dev)));
		if (!(READ_ONCE(n->nud_state) & (NUD_PERMANENT | NUD_NOARP)))
			arp_gw_ask_link(dev, gw, hwaddr);
	}

out:
	neigh_release(n);
}

/*
 * A request held for proxy_delay goes through arp_process() a second time
 * when it is answered. It is judged again, as the table must not take it
 * then either, but it is still one packet. What was done for it the first
 * time is noted with these in the flags of its neighbour_cb, which
 * arp_rcv() clears and pneigh_enqueue() only adds LOCALLY_ENQUEUED to.
 * The route lookup in between writes the flags of IPCB(skb), which lie
 * past the end of neighbour_cb. The bits start from the top, away from
 * LOCALLY_ENQUEUED.
 */
#define ARP_SKB_REFUSED		BIT(31)	/* counted in ArpGwRefused */
#define ARP_SKB_BLOCKED		BIT(30)	/* counted in ArpGwBlocked */
#define ARP_SKB_PRINTED		BIT(29)	/* print_arp_info had its turn */
#define ARP_SKB_LOGGED		BIT(28)	/* its refusal is logged */
#define ARP_SKB_REPORTED	BIT(27)	/* arp_gw_report_request() logged it */

/*
 * Whether what, one of the above, is still to be done for skb. It is
 * taken as done from then on. That is not the same as whether this is the
 * first pass: the settings, the records and the block list can change in
 * between, and a packet let through then can be refused now.
 */
static bool arp_skb_once(struct sk_buff *skb, unsigned int what)
{
	if (NEIGH_CB(skb)->flags & what)
		return false;

	NEIGH_CB(skb)->flags |= what;
	return true;
}

/*
 * arp_project
 *
 * A request asking for the gateway's address, sent from the address the
 * ARP table holds for the gateway, cannot have come from the gateway.
 * Either the table is holding somebody else's address or the request was
 * forged, and the packet alone cannot say which, so this only reports.
 */
static void arp_gw_report_request(struct sk_buff *skb, struct net_device *dev,
				  __be32 gw, __be32 sip, unsigned char *sha,
				  bool trusted)
{
	unsigned char ha[MAX_ADDR_LEN];
	struct neighbour *n;

	if (sip == gw)
		return;

	n = ipv4_neigh_lookup(dev, &gw);
	if (!n)
		return;

	neigh_ha_snapshot(ha, n, dev);
	if ((READ_ONCE(n->nud_state) & NUD_VALID) &&
	    memchr_inv(ha, 0, dev->addr_len) &&
	    !memcmp(ha, sha, dev->addr_len) &&
	    arp_skb_once(skb, ARP_SKB_REPORTED))
		arp_ns_warn_ratelimited(dev_net(dev), ARP_PROJECT
			"%s: %*phC asked for the gateway it is cached as%s"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, sha,
			trusted ? "" : " (link source does not match)",
			dev->name, &gw, arp_log_tag(dev_net(dev)));

	neigh_release(n);
}

/*
 * arp_project
 *
 * What a verdict calls for, outside rec->lock. dev is only good for as
 * long as the caller stays under rcu_read_lock().
 */
static void arp_gw_apply_verdict(struct net_device *dev, __be32 gw,
				 enum arp_gw_verdict verdict,
				 const unsigned char *claimant)
{
	trace_arp_gw_verdict(dev, gw, claimant, arp_gw_verdict_name(verdict));

	switch (verdict) {
	case ARP_GW_ATTACKER:
		if (!arp_gw_is_protected(dev, claimant))
			arp_gw_count(dev, LINUX_MIB_ARPGWATTACKER);
		break;
	case ARP_GW_COGATEWAY:
		arp_gw_count(dev, LINUX_MIB_ARPGWPORTACCEPTED);
		break;
	case ARP_GW_REPLACED:
	case ARP_GW_CONTESTED:
		arp_gw_count(dev, LINUX_MIB_ARPGWREPLACEREFUSED);
		break;
	case ARP_GW_RELEARNED:
	case ARP_GW_MOVED:
		arp_gw_count(dev, LINUX_MIB_ARPGWREPLACED);
		break;
	default:
		break;
	}

	switch (verdict) {
	case ARP_GW_NOT_PROVEN:
		arp_ns_info_verdict(dev_net(dev), ARP_PROJECT
			"%s: %*phC never answered for the gateway, blocking nobody"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, claimant,
			dev->name, &gw, arp_log_tag(dev_net(dev)));
		break;
	case ARP_GW_UNPROBED:
		arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
			"%s: probes for the gateway did not go out, %*phC neither taken nor refused"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, claimant,
			dev->name, &gw, arp_log_tag(dev_net(dev)));
		break;
	case ARP_GW_ATTACKER:
		if (arp_gw_is_protected(dev, claimant)) {
			arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
				"%s: not blocking %*phC, it is the protected gateway"
				ARP_GW_WHERE "\n",
				__func__, dev->addr_len, claimant,
				dev->name, &gw, arp_log_tag(dev_net(dev)));
		} else {
			arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
				"%s: ARP spoofing attacker detected as %*phC"
				ARP_GW_WHERE "\n",
				__func__, dev->addr_len, claimant,
				dev->name, &gw, arp_log_tag(dev_net(dev)));
			arp_set_attacker(dev, claimant);
			arp_gw_drop_entry(dev, gw, claimant);
		}
		break;
	case ARP_GW_COGATEWAY:
		/*
		 * The protected address is alive, so the table stays where
		 * it is; the new port is only let through from now on.
		 */
		arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
			"%s: %*phC also answers for the gateway, accepting it as another gateway port"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, claimant,
			dev->name, &gw, arp_log_tag(dev_net(dev)));
		break;
	case ARP_GW_PORTS_FULL:
		arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
			"%s: %*phC answers for the gateway too, but all %d further ports are taken; refused"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, claimant, ARP_GW_ALT_MACS,
			dev->name, &gw, arp_log_tag(dev_net(dev)));
		break;
	case ARP_GW_REPLACED:
		arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
			"%s: gateway looks replaced by %*phC, refused because allow_gw_hwaddr_change is off"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, claimant,
			dev->name, &gw, arp_log_tag(dev_net(dev)));
		break;
	case ARP_GW_CONTESTED:
		arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
			"%s: more than one station claimed the gateway, last %*phC, protected address kept"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, claimant,
			dev->name, &gw, arp_log_tag(dev_net(dev)));
		break;
	case ARP_GW_RELEARNED:
	case ARP_GW_MOVED:
		/*
		 * The verdict comes on time, not on a packet of the new
		 * gateway that could be let through to the table, so ask it
		 * directly. Its answer is the protected address answering and
		 * moves the table the usual way.
		 */
		if (verdict == ARP_GW_MOVED)
			arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
				"%s: gateway changed while its route was away, now protecting %*phC"
				ARP_GW_WHERE "\n",
				__func__, dev->addr_len, claimant,
				dev->name, &gw, arp_log_tag(dev_net(dev)));
		else
			arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
				"%s: gateway replaced, now protecting %*phC"
				ARP_GW_WHERE "\n",
				__func__, dev->addr_len, claimant,
				dev->name, &gw, arp_log_tag(dev_net(dev)));
		arp_gw_probe(dev, gw, claimant);
		break;
	default:
		break;
	}
}

/*
 * One record's share of a verify_work run: drop a verification that no
 * longer applies, read the verdict when it is due, otherwise start the
 * next round when that is due. Returns true while the verification is
 * still open, with when it next has something to do in *next.
 */
static bool arp_gw_verify_step(struct net_device *dev,
			       struct arp_gw_rec *rec, unsigned long *next)
{
	unsigned char probe_protected[MAX_ADDR_LEN];
	unsigned char probe_claimant[MAX_ADDR_LEN];
	unsigned char claimant[MAX_ADDR_LEN];
	enum arp_gw_verdict verdict = ARP_GW_NOTHING;
	bool probe = false;
	bool open = false;

	spin_lock_bh(&rec->lock);
	if (!rec->verifying) {
		/* Nothing open on this record. */
	} else if (!READ_ONCE(rec->routed) || !ARP_CFG(dev_net(dev), enable) ||
		   rec->addr_len != dev->addr_len) {
		__arp_gw_verify_reset(rec);
	} else if (__arp_gw_judge_due(rec)) {
		verdict = __arp_gw_judge(rec, arp_cfg(dev_net(dev)),
					 dev->addr_len, claimant);
		if (verdict == ARP_GW_RELEARNED || verdict == ARP_GW_MOVED) {
			/* As arp_gw_asked() does, for the probe below. */
			memcpy(rec->asked_one_hwaddr, claimant, dev->addr_len);
			WRITE_ONCE(rec->asked_one_at, arp_stamp());
		}
	} else {
		probe = __arp_gw_next_round(rec, dev->addr_len,
					    probe_protected, probe_claimant);
		*next = __arp_gw_next_event(rec);
		open = true;
	}
	spin_unlock_bh(&rec->lock);

	if (probe)
		arp_gw_probe_round(dev, rec, probe_protected, probe_claimant);

	if (verdict != ARP_GW_NOTHING)
		arp_gw_apply_verdict(dev, rec->gw, verdict, claimant);

	return open;
}

/*
 * arp_project
 *
 * An extern_valid entry of a gateway is not to be failed, but it may not
 * hold the gateway's address: the kernel lets any packet from the
 * gateway's address move such an entry, and nothing judged those while
 * the gateway was unguarded, or the claimant it holds has just been
 * blocked. Left at that, the refresh of the entry only asks the address
 * it holds, whose answer would be dropped or, with nothing protected, be
 * learnt as the gateway's. So the whole link is asked, and the gateway's
 * answer moves the entry.
 *
 * One request can go unanswered, and the host would then send to that
 * address for good, so the link is asked again until the entry is right:
 * ARP_GW_ASK_GAP after the first request, twice as long after each of the
 * next ones, up to ARP_GW_ASK_GAP_MAX, which is as long as a gateway that
 * is back can go unnoticed. verify_work does that on time. Doing it as
 * the blocked address answers a refresh would leave it to the attacker,
 * who need not answer.
 *
 * It ends when the entry holds another address, whoever wrote it, or is
 * gone, permanent or noarp, when the address it holds is taken as the
 * gateway's, and when the gateway is not guarded any more. A block that
 * ends does not end it while another address is protected: whoever has
 * the address is judged again on its next packet, but that only refuses
 * the packet and leaves the entry where it is. With nothing protected and
 * the address not blocked, or no longer, the entry may well be what the
 * control plane meant, for a gateway that does not answer such requests,
 * so that ends after ARP_GW_ASK_TRIES. The others go on, and say so in
 * the log once.
 */
#define ARP_GW_ASK_GAP		HZ
#define ARP_GW_ASK_GAP_MAX	(8 * HZ)
#define ARP_GW_ASK_TRIES	4

/* How long after the last of asks requests in a row the next one is due. */
static unsigned long arp_gw_ask_gap(unsigned int asks)
{
	if (asks > ARP_GW_ASK_TRIES)
		return ARP_GW_ASK_GAP_MAX;

	return min_t(unsigned long, ARP_GW_ASK_GAP << (asks - 1),
		     ARP_GW_ASK_GAP_MAX);
}

/* Callers hold rcu_read_lock(). */
static void arp_gw_ask_send(struct net_device *dev, __be32 gw)
{
	arp_gw_asked(dev, gw, NULL);
	arp_gw_probe(dev, gw, NULL);
}

/*
 * Start asking the link who the gateway is, for its extern_valid entry
 * holding hwaddr. However often this is called, the requests for a
 * gateway are never less than ARP_GW_ASK_GAP apart.
 */
static void arp_gw_ask_link(struct net_device *dev, __be32 gw,
			    const unsigned char *hwaddr)
{
	struct arp_gw_rec *rec;
	unsigned long next;
	bool due;

	if (!ARP_CFG(dev_net(dev), enable))
		return;

	rcu_read_lock();
	rec = arp_gw_find(dev, gw);
	if (!rec)
		goto out;

	spin_lock_bh(&rec->lock);
	if (!rec->asking || memcmp(rec->ask_hwaddr, hwaddr, dev->addr_len)) {
		memcpy(rec->ask_hwaddr, hwaddr, dev->addr_len);
		rec->ask_told = false;
		WRITE_ONCE(rec->asking, true);
	}
	due = !arp_within(rec->ask_at, ARP_GW_ASK_GAP);
	/* One that went out within ARP_GW_ASK_GAP stands for the first. */
	rec->asks = 1;
	if (due)
		rec->ask_at = arp_stamp();
	next = arp_after(rec->ask_at, ARP_GW_ASK_GAP);
	spin_unlock_bh(&rec->lock);

	if (due)
		arp_gw_ask_send(dev, gw);
	arp_gw_verify_arm(net_generic(dev_net(dev), arp_gw_net_id), next);
out:
	rcu_read_unlock();
}

/*
 * What is due on a record the link is being asked for. Returns whether
 * it is to be asked again, and when in *next. Called by the verify work
 * under rcu_read_lock().
 */
static bool arp_gw_ask_step(struct net_device *dev, struct arp_gw_rec *rec,
			    unsigned long *next)
{
	unsigned char ha[MAX_ADDR_LEN];
	bool tell = false, due = false;
	bool on = false;
	struct neighbour *n;
	u16 state;

	if (!READ_ONCE(rec->asking))
		return false;

	/*
	 * The entry is looked up and read under the lock. arp_gw_ask_link()
	 * starts under it for an entry that is in the table by then, so what
	 * is found here is that one or a later one, and a start is not ended
	 * for an entry that was there before.
	 */
	spin_lock_bh(&rec->lock);
	n = ipv4_neigh_lookup(dev, &rec->gw);
	if (!n || !READ_ONCE(rec->routed) || !ARP_CFG(dev_net(dev), enable))
		goto out;

	neigh_ha_snapshot(ha, n, dev);
	state = READ_ONCE(n->nud_state);
	if (!(state & NUD_VALID) || (state & (NUD_PERMANENT | NUD_NOARP)) ||
	    !arp_gw_entry_kept(n, state) ||
	    memcmp(ha, rec->ask_hwaddr, dev->addr_len) ||
	    __arp_gw_entry_right(rec, dev, ha))
		goto out;

	due = !arp_within(rec->ask_at, arp_gw_ask_gap(rec->asks));
	if (due) {
		if (rec->asks >= ARP_GW_ASK_TRIES) {
			if (!rec->protected && !arp_is_attacker(dev, ha)) {
				due = false;
				goto out;
			}
			tell = !rec->ask_told;
			rec->ask_told = true;
		}
		rec->ask_at = arp_stamp();
		if (rec->asks <= ARP_GW_ASK_TRIES)
			rec->asks++;
	}
	*next = arp_after(rec->ask_at, arp_gw_ask_gap(rec->asks));
	on = true;
out:
	if (!on)
		WRITE_ONCE(rec->asking, false);
	spin_unlock_bh(&rec->lock);
	if (n)
		neigh_release(n);

	if (due)
		arp_gw_ask_send(dev, rec->gw);
	if (tell)
		arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
			"%s: gateway entry still holds %*phC, the gateway does not answer, asking on"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, ha,
			dev->name, &rec->gw, arp_log_tag(dev_net(dev)));

	return on;
}

/*
 * arp_project
 *
 * Runs every open verification of the namespace on time: the rounds
 * after the first, and the verdict. Armed by arp_gw_claim() when it
 * opens a verification, and by itself for as long as one stays open;
 * with nothing open it does not run at all. It also asks the link again
 * for the entries arp_gw_ask_link() was called for.
 *
 * Everything here, the probes and what a verdict calls for included,
 * runs under rcu_read_lock(), which is what keeps the devices and the
 * records there. None of it sleeps: arp_send() allocates with
 * GFP_ATOMIC, neigh_update() runs under the entry's lock, and the block
 * list is a spinlock.
 */
static void arp_gw_verify_work(struct work_struct *work)
{
	struct arp_gw_net *agn = container_of(to_delayed_work(work),
					      struct arp_gw_net, verify_work);
	unsigned long next = 0;
	struct net_device *dev;
	bool open = false;

	rcu_read_lock();
	for_each_netdev_rcu(agn->net, dev) {
		struct arp_gw_dev *gd = arp_gw_dev_of(dev);
		struct arp_gw_rec *rec;
		unsigned long when;

		if (!gd)
			continue;

		list_for_each_entry_rcu(rec, &gd->recs, list) {
			if (arp_gw_verify_step(dev, rec, &when)) {
				if (!open || time_before(when, next))
					next = when;
				open = true;
			}
			if (arp_gw_ask_step(dev, rec, &when)) {
				if (!open || time_before(when, next))
					next = when;
				open = true;
			}
		}
	}
	rcu_read_unlock();

	if (open)
		arp_gw_verify_arm(agn, next);
}

/*
 * arp_project
 *
 * Everything that mentions the gateway comes through here, ahead of any
 * path that could change the ARP table.
 *
 * Returns true when nothing in the packet may reach the ARP table. The
 * packet itself is still answered. *settle is set when the packet came
 * from the gateway's address and the verdict let it through, see
 * arp_gw_settle_learnt().
 */
static bool arp_gw_check(struct sk_buff *skb, struct net_device *dev,
			 __be16 ar_op, __be32 sip, __be32 tip,
			 unsigned char *sha, unsigned char *tha,
			 bool print_info, bool *settle)
{
	unsigned char probe_protected[MAX_ADDR_LEN] = { };
	unsigned char probe_claimant[MAX_ADDR_LEN] = { };
	unsigned char blocked[MAX_ADDR_LEN] = { };
	bool is_reply = ar_op == htons(ARPOP_REPLY);
	enum arp_gw_verdict verdict;
	struct arp_gw_rec *rec;
	bool trusted, answered, for_us, to_local, learn_for_us;
	bool asks_for_gw;
	bool deny = false;
	__be32 gw = sip;

	/* Only a packet from a gateway, or a request for one, is looked at. */
	rec = arp_gw_find(dev, sip);
	asks_for_gw = !is_reply && arp_gw_find(dev, tip);
	if (!rec && !asks_for_gw)
		return false;

	if (print_info)
		pr_info(ARP_PROJECT "%s - gateway %pI4 on %s, sender %*phC%s\n",
			__func__, rec ? &sip : &tip, dev->name,
			dev->addr_len, sha, arp_log_tag(dev_net(dev)));

	trusted = arp_sha_matches_link(skb, sha);

	/*
	 * A reply addressed to this host is what an answer to the unicast
	 * probe below looks like. Anything else is somebody talking at us
	 * on their own initiative and proves nothing about who they are.
	 */
	answered = is_reply && tha &&
		   !memcmp(tha, dev->dev_addr, dev->addr_len);

	if (asks_for_gw)
		arp_gw_report_request(skb, dev, tip, sip, sha, trusted);

	if (!rec)
		return false;

	/*
	 * A protected address is never blocked, but it can become protected
	 * after it was blocked: the verdict checks for that and blocks under
	 * different locks, and a route coming back brings its record's
	 * address back with it. The protection wins.
	 */
	if (arp_is_attacker(dev, sha)) {
		if (!arp_gw_is_protected(dev, sha)) {
			trace_arp_gw_verdict(dev, gw, sha, "BLOCKED");
			if (arp_skb_once(skb, ARP_SKB_BLOCKED))
				arp_gw_count(dev, LINUX_MIB_ARPGWBLOCKED);
			if (arp_skb_once(skb, ARP_SKB_LOGGED))
				arp_ns_info_ratelimited(dev_net(dev), ARP_PROJECT
					"%s: %*phC was detected as an attacker!"
					ARP_GW_WHERE "\n",
					__func__, dev->addr_len, sha,
					dev->name, &gw, arp_log_tag(dev_net(dev)));
			deny = true;
			goto decided;
		}
		if (arp_attacker_forget(dev, sha))
			arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
				"%s: %*phC is a protected gateway, unblocked"
				ARP_GW_WHERE "\n",
				__func__, dev->addr_len, sha,
				dev->name, &gw, arp_log_tag(dev_net(dev)));
	}

	/* ... and to one of this host's own addresses. */
	to_local = is_reply &&
		   inet_addr_type_dev_table(dev_net(dev), dev, tip) == RTN_LOCAL;
	for_us = answered && to_local;

	/*
	 * Firewire ARP has no target hardware address (RFC 2734), so there
	 * a reply can only be told to be for this host by its target IP.
	 * That is enough for taking the first protected address. On
	 * Ethernet tha is written by the sender as well and proves no more
	 * than tip does; what guards the first answer is that it must land
	 * within arp_gw_learn_window() of this host's own request, ahead of
	 * anybody else's. answered and for_us keep needing tha for
	 * everything else, so a verification still never opens there.
	 */
	learn_for_us = tha ? for_us : to_local;

	verdict = arp_gw_claim(dev, rec, sha, trusted, is_reply, answered,
			       for_us, to_local, learn_for_us, probe_protected,
			       probe_claimant, blocked);

	/* __arp_gw_next_round() fills in both or neither. */
	if (memchr_inv(probe_claimant, 0, dev->addr_len))
		arp_gw_probe_round(dev, rec, probe_protected, probe_claimant);

	trace_arp_gw_verdict(dev, gw, sha, arp_gw_verdict_name(verdict));
	if (verdict == ARP_GW_EVICTED)
		arp_gw_count(dev, LINUX_MIB_ARPGWPORTDROPPED);

	switch (verdict) {
	case ARP_GW_NOTHING:
		*settle = true;
		break;
	case ARP_GW_PROBING:
		arp_ns_info_verdict(dev_net(dev), ARP_PROJECT
			"%s: %*phC is claiming the gateway, probing both"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, sha,
			dev->name, &gw, arp_log_tag(dev_net(dev)));
		deny = true;
		break;
	case ARP_GW_DENY:
		/*
		 * The claimant under verification, its answers to the probes
		 * among them. The line went out when the verification opened.
		 */
		deny = true;
		break;
	case ARP_GW_HOLD:
		deny = true;
		break;
	case ARP_GW_UNPROTECTED:
		/*
		 * Nothing is protected yet, so nobody is being refused in
		 * favour of anyone. The gateway itself sends such packets
		 * too, asking for this host before this host asked for it.
		 * An answer refused for its framing alone was logged by
		 * arp_gw_claim().
		 */
		deny = true;
		break;
	case ARP_GW_EVICTED:
		/*
		 * Only the accepted ports lose the address; the ARP table
		 * keeps whatever it holds. The reply that got it dropped
		 * carries nothing but a source address anybody on the link
		 * can put in a frame, so failing an entry on it would let a
		 * single forged reply throw out a real further port's entry
		 * and send this host back to broadcasting, with the race to
		 * answer that broadcast first open again. Denying the packet
		 * is enough to keep it off the table, and a real port proves
		 * itself again on the next broadcast.
		 */
		arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
			"%s: %*phC was a gateway port but answered unasked, dropped"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, blocked,
			dev->name, &gw, arp_log_tag(dev_net(dev)));
		deny = true;
		break;
	case ARP_GW_UNSOLICITED:
		/*
		 * A gateway port asking the link for some third host is
		 * held off the table all the same, but it is not a claim on
		 * this host, and a gateway retrying for a host that is gone
		 * would otherwise fill the log. Only a reply, a request for
		 * this host or a gratuitous one is reported.
		 */
		if ((is_reply || tip == sip ||
		     inet_addr_type_dev_table(dev_net(dev), dev, tip) ==
		     RTN_LOCAL) && arp_skb_once(skb, ARP_SKB_LOGGED))
			arp_ns_info_ratelimited(dev_net(dev), ARP_PROJECT
				"%s: %*phC claims the gateway without being asked, ignored"
				ARP_GW_WHERE "\n",
				__func__, dev->addr_len, sha,
				dev->name, &gw, arp_log_tag(dev_net(dev)));
		deny = true;
		break;
	case ARP_GW_REFUSED:
		if (arp_skb_once(skb, ARP_SKB_LOGGED))
			arp_ns_info_ratelimited(dev_net(dev), ARP_PROJECT
				"%s: %*phC stays refused for the gateway, not verifying it again yet"
				ARP_GW_WHERE "\n",
				__func__, dev->addr_len, sha,
				dev->name, &gw, arp_log_tag(dev_net(dev)));
		deny = true;
		break;
	case ARP_GW_NOT_PROVEN:
	case ARP_GW_CONTESTED:
	case ARP_GW_UNPROBED:
	case ARP_GW_ATTACKER:
	case ARP_GW_COGATEWAY:
	case ARP_GW_PORTS_FULL:
	case ARP_GW_REPLACED:
	case ARP_GW_RELEARNED:
	case ARP_GW_MOVED:
		/* Only arp_gw_verify_work() reads a verdict. */
		WARN_ON_ONCE(1);
		deny = true;
		break;
	}

decided:
	if (!deny)
		return false;

	if (arp_skb_once(skb, ARP_SKB_REFUSED))
		arp_gw_count(dev, LINUX_MIB_ARPGWREFUSED);

	return is_reply ? ARP_CFG(dev_net(dev), ignore_by_reply) :
			  ARP_CFG(dev_net(dev), ignore_by_request);
}

/*
 * arp_project
 *
 * A packet from the gateway's address was let through and has just
 * reached the table, but the verdict and the update are not one step:
 * a verification can move the protection to another address in between,
 * and the table would then keep the address it no longer protects. So
 * the entry is held against the record once more, after the update,
 * when whatever moved the protection is either done or still to come;
 * if it is still to come, the verdict probes the new address and its
 * answer moves the table. clear_gw_hwaddr in between is the same: it
 * fails the entry after the record is cleared, so what the packet wrote
 * is either seen there or dropped here. Both sides go through rec->lock
 * between their write and their look at the other's, which orders them.
 */
static void arp_gw_settle_learnt(struct net_device *dev, __be32 gw,
				 struct neighbour *n)
{
	unsigned char ha[MAX_ADDR_LEN];
	struct arp_gw_rec *rec;

	rcu_read_lock();
	rec = arp_gw_find(dev, gw);
	if (rec && arp_gw_settle_entry(dev, rec, n, ha, true))
		arp_ns_warn_verdict(dev_net(dev), ARP_PROJECT
			"%s: gateway entry took %*phC as its protection moved on, dropped"
			ARP_GW_WHERE "\n",
			__func__, dev->addr_len, ha,
			dev->name, &gw, arp_log_tag(dev_net(dev)));
	rcu_read_unlock();
}

static int arp_process(struct net *net, struct sock *sk, struct sk_buff *skb)
{
	struct neigh_table *tbl = arp_table(net);
	struct dst_entry *reply_dst = NULL;
	struct net_device *dev = skb->dev;
	unsigned char *sha, *tha = NULL;
	struct in_device *in_dev;
	u16 dev_type = dev->type;
	unsigned char *arp_ptr;
	bool is_garp = false;
	struct neighbour *n;
	struct arphdr *arp;
	struct rtable *rt;
	__be32 sip, tip;
	int addr_type;
	bool gw_no_learn = false;
	bool gw_settle = false;
	bool print_info = false;

	/* arp_rcv below verifies the ARP header and verifies the device
	 * is ARP'able.
	 */
	in_dev = __in_dev_get_rcu(dev);
	if (!in_dev)
		goto out_free_skb;

	arp = arp_hdr(skb);

	switch (dev_type) {
	default:
		if (arp->ar_pro != htons(ETH_P_IP) ||
		    htons(dev_type) != arp->ar_hrd)
			goto out_free_skb;
		break;
	case ARPHRD_ETHER:
	case ARPHRD_FDDI:
	case ARPHRD_IEEE802:
		/*
		 * ETHERNET, and Fibre Channel (which are IEEE 802
		 * devices, according to RFC 2625) devices will accept ARP
		 * hardware types of either 1 (Ethernet) or 6 (IEEE 802.2).
		 * This is the case also of FDDI, where the RFC 1390 says that
		 * FDDI devices should accept ARP hardware of (1) Ethernet,
		 * however, to be more robust, we'll accept both 1 (Ethernet)
		 * or 6 (IEEE 802.2)
		 */
		if ((arp->ar_hrd != htons(ARPHRD_ETHER) &&
		     arp->ar_hrd != htons(ARPHRD_IEEE802)) ||
		    arp->ar_pro != htons(ETH_P_IP))
			goto out_free_skb;
		break;
	case ARPHRD_AX25:
		if (arp->ar_pro != htons(AX25_P_IP) ||
		    arp->ar_hrd != htons(ARPHRD_AX25))
			goto out_free_skb;
		break;
	case ARPHRD_NETROM:
		if (arp->ar_pro != htons(AX25_P_IP) ||
		    arp->ar_hrd != htons(ARPHRD_NETROM))
			goto out_free_skb;
		break;
	}

	/* Understand only these message types */

	if (arp->ar_op != htons(ARPOP_REPLY) &&
	    arp->ar_op != htons(ARPOP_REQUEST))
		goto out_free_skb;

	/*
	 * arp_project
	 *
	 * Anyone on the link can send ARP as fast as they like. The rate
	 * limit is checked once here for the packet, and the answer also
	 * covers the line arp_gw_check() adds, so a packet's gateway line
	 * only comes with the packet's own line. A request held for
	 * proxy_delay is not printed as received again when it is answered.
	 */
	if (ARP_CFG(net, enable) && ARP_CFG(net, print_info) &&
	    arp_skb_once(skb, ARP_SKB_PRINTED) && arp_print_ok(net)) {
		print_info = true;
		arp_print_info(dev, arp, 0);
	}

/*
 *	Extract fields
 */
	arp_ptr = (unsigned char *)(arp + 1);
	sha	= arp_ptr;
	arp_ptr += dev->addr_len;
	memcpy(&sip, arp_ptr, 4);
	arp_ptr += 4;
	switch (dev_type) {
#if IS_ENABLED(CONFIG_FIREWIRE_NET)
	case ARPHRD_IEEE1394:
		break;
#endif
	default:
		tha = arp_ptr;
		arp_ptr += dev->addr_len;
	}
	memcpy(&tip, arp_ptr, 4);
/*
 *	Check for bad requests for 127.x.x.x and requests for multicast
 *	addresses.  If this is one such, delete it.
 */
	if (ipv4_is_multicast(tip) ||
	    (!IN_DEV_ROUTE_LOCALNET(in_dev) && ipv4_is_loopback(tip)))
		goto out_free_skb;

 /*
  *	For some 802.11 wireless deployments (and possibly other networks),
  *	there will be an ARP proxy and gratuitous ARP frames are attacks
  *	and thus should not be accepted.
  */
	if (sip == tip && IN_DEV_ORCONF(in_dev, DROP_GRATUITOUS_ARP))
		goto out_free_skb;

/*
 *     Special case: We must set Frame Relay source Q.922 address
 */
	if (dev_type == ARPHRD_DLCI)
		sha = dev->broadcast;

/*
 *  Process entry.  The idea here is we want to send a reply if it is a
 *  request for us or if it is a request for someone else that we hold
 *  a proxy for.  We want to add an entry to our cache if it is a reply
 *  to us or if it is a request for our address.
 *  (The assumption for this last is that if someone is requesting our
 *  address, they are probably intending to talk to us, so it saves time
 *  if we cache their address.  Their address is also probably not in
 *  our cache, since ours is not in their cache.)
 *
 *  Putting this another way, we only care about replies if they are to
 *  us, in which case we add them to the cache.  For requests, we care
 *  about those for us and those for our proxies.  We reply to both,
 *  and in the case of requests for us we add the requester to the arp
 *  cache.
 */

	if (arp->ar_op == htons(ARPOP_REQUEST) && skb_metadata_dst(skb))
		reply_dst = (struct dst_entry *)
			    iptunnel_metadata_reply(skb_metadata_dst(skb),
						    GFP_ATOMIC);

	/* Special case: IPv4 duplicate address detection packet (RFC2131) */
	if (sip == 0) {
		if (arp->ar_op == htons(ARPOP_REQUEST) &&
		    inet_addr_type_dev_table(net, dev, tip) == RTN_LOCAL &&
		    !arp_ignore(in_dev, sip, tip))
			arp_send_dst(ARPOP_REPLY, ETH_P_ARP, sip, dev, tip,
				     sha, dev->dev_addr, sha, reply_dst);
		goto out_consume_skb;
	}

	/*
	 * arp_project
	 *
	 * Everything about the gateway is decided here, ahead of every
	 * path below that could change the ARP table.
	 *
	 * A refused packet is not dropped. Dropping it takes the ARP
	 * responder down with it, so a gateway asking for this host's
	 * address gets no answer and stops being able to reach it at all.
	 * The packet goes on being handled and only the ARP table is held
	 * back, which is what the ignore_gw_update_by_* names say.
	 */
	if (ARP_CFG(net, enable))
		gw_no_learn = arp_gw_check(skb, dev, arp->ar_op, sip, tip,
					   sha, tha, print_info, &gw_settle);

	if (arp->ar_op == htons(ARPOP_REQUEST) &&
	    ip_route_input_noref(skb, tip, sip, 0, dev) == 0) {

		rt = skb_rtable(skb);
		addr_type = rt->rt_type;

		if (addr_type == RTN_LOCAL) {
			int dont_send;

			dont_send = arp_ignore(in_dev, sip, tip);
			if (!dont_send && IN_DEV_ARPFILTER(in_dev))
				dont_send = arp_filter(sip, tip, dev);
			if (!dont_send && gw_no_learn) {
				/*
				 * arp_project
				 *
				 * Answer, but take nothing from the packet.
				 * The asker still resolves this host while
				 * the claim over the gateway is settled.
				 */
				arp_send_dst(ARPOP_REPLY, ETH_P_ARP,
					     sip, dev, tip, sha,
					     dev->dev_addr, sha, reply_dst);
			} else if (!dont_send) {
				n = neigh_event_ns(tbl, sha, &sip, dev);
				if (n) {
					if (gw_settle)	/* arp_project */
						arp_gw_settle_learnt(dev, sip,
								     n);
					arp_send_dst(ARPOP_REPLY, ETH_P_ARP,
						     sip, dev, tip, sha,
						     dev->dev_addr, sha,
						     reply_dst);
					neigh_release(n);
				}
			}
			goto out_consume_skb;
		} else if (IN_DEV_FORWARD(in_dev)) {
			if (addr_type == RTN_UNICAST  &&
			    (arp_fwd_proxy(in_dev, dev, rt) ||
			     arp_fwd_pvlan(in_dev, dev, rt, sip, tip) ||
			     (rt->dst.dev != dev &&
			      pneigh_lookup(tbl, &tip, dev)))) {
				/*
				 * arp_project
				 *
				 * 'ignore_proxy_arp' holds back only the answer
				 * given on another host's behalf. Checked here,
				 * once a proxy answer is decided, so the packet
				 * still updates the table below like any other
				 * request that is not for this host.
				 */
				if (ARP_CFG(net, enable) &&
				    ARP_CFG(net, ignore_proxy)) {
					arp_ns_info_ratelimited(net, ARP_PROJECT
						"%s: Ignoring proxy ARP...%s\n",
						__func__, arp_log_tag(net));
					goto update_tables;
				}

				if (!gw_no_learn) {
					n = neigh_event_ns(tbl, sha, &sip, dev);
					if (n && gw_settle)
						arp_gw_settle_learnt(dev, sip,
								     n);
					if (n)
						neigh_release(n);
				}

				if (NEIGH_CB(skb)->flags & LOCALLY_ENQUEUED ||
				    skb->pkt_type == PACKET_HOST ||
				    NEIGH_VAR(in_dev->arp_parms, PROXY_DELAY) == 0) {
					arp_send_dst(ARPOP_REPLY, ETH_P_ARP,
						     sip, dev, tip, sha,
						     dev->dev_addr, sha,
						     reply_dst);
				} else {
					pneigh_enqueue(tbl,
						       in_dev->arp_parms, skb);
					goto out_free_dst;
				}
				goto out_consume_skb;
			}
		}
	}

update_tables:
	/* Update our ARP tables */

	/*
	 * arp_project
	 *
	 * The gateway's address is being fought over. Everything above has
	 * run, so the asker got its answer; the table is what stays put.
	 */
	if (gw_no_learn)
		goto out_consume_skb;

	n = ipv4_neigh_lookup(dev, &sip);

	addr_type = -1;
	if (n || arp_accept(in_dev, sip)) {
		is_garp = arp_is_garp(net, dev, &addr_type, arp->ar_op,
				      sip, tip, sha, tha);
	}

	if (arp_accept(in_dev, sip)) {
		/* Unsolicited ARP is not accepted by default.
		   It is possible, that this option should be enabled for some
		   devices (strip is candidate)
		 */
		if (!n &&
		    (is_garp ||
		     (arp->ar_op == htons(ARPOP_REPLY) &&
		      (addr_type == RTN_UNICAST ||
		       (addr_type < 0 &&
			/* postpone calculation to as late as possible */
			inet_addr_type_dev_table(net, dev, sip) == RTN_UNICAST))))) {
			n = ipv4_neigh_lookup(dev, &sip);
			if (!n) {
				n = ipv4_neigh_create(dev, &sip);
				if (IS_ERR(n))
					n = NULL;
			}
		}
	}

	if (n) {
		int state = NUD_REACHABLE;
		int override;

		/* If several different ARP replies follows back-to-back,
		   use the FIRST one. It is possible, if several proxy
		   agents are active. Taking the first reply prevents
		   arp trashing and chooses the fastest router.
		 */
		override = time_after(jiffies,
				      n->updated +
				      NEIGH_VAR(n->parms, LOCKTIME)) ||
			   is_garp;

		/* Broadcast replies and request packets
		   do not assert neighbour reachability.
		 */
		if (arp->ar_op != htons(ARPOP_REPLY) ||
		    skb->pkt_type != PACKET_HOST)
			state = NUD_STALE;
		neigh_update(n, sha, state,
			     override ? NEIGH_UPDATE_F_OVERRIDE : 0, 0);
		if (gw_settle)	/* arp_project */
			arp_gw_settle_learnt(dev, sip, n);
		neigh_release(n);
	}

out_consume_skb:
	consume_skb(skb);

out_free_dst:
	dst_release(reply_dst);
	return NET_RX_SUCCESS;

out_free_skb:
	kfree_skb(skb);
	return NET_RX_DROP;
}

static void parp_redo(struct sk_buff *skb)
{
	arp_process(dev_net(skb->dev), NULL, skb);
}

static int arp_is_multicast(const void *pkey)
{
	return ipv4_is_multicast(*((__be32 *)pkey));
}

/*
 *	Receive an arp request from the device layer.
 */

static int arp_rcv(struct sk_buff *skb, struct net_device *dev,
		   struct packet_type *pt, struct net_device *orig_dev)
{
	enum skb_drop_reason drop_reason;
	const struct arphdr *arp;

	/* do not tweak dropwatch on an ARP we will ignore */
	if (dev->flags & IFF_NOARP ||
	    skb->pkt_type == PACKET_OTHERHOST ||
	    skb->pkt_type == PACKET_LOOPBACK)
		goto consumeskb;

	skb = skb_share_check(skb, GFP_ATOMIC);
	if (!skb)
		goto out_of_mem;

	/* ARP header, plus 2 device addresses, plus 2 IP addresses.  */
	drop_reason = pskb_may_pull_reason(skb, arp_hdr_len(dev));
	if (drop_reason != SKB_NOT_DROPPED_YET)
		goto freeskb;

	arp = arp_hdr(skb);
	if (arp->ar_hln != dev->addr_len || arp->ar_pln != 4) {
		drop_reason = SKB_DROP_REASON_NOT_SPECIFIED;
		goto freeskb;
	}

	memset(NEIGH_CB(skb), 0, sizeof(struct neighbour_cb));

	return NF_HOOK(NFPROTO_ARP, NF_ARP_IN,
		       dev_net(dev), NULL, skb, dev, NULL,
		       arp_process);

consumeskb:
	consume_skb(skb);
	return NET_RX_SUCCESS;
freeskb:
	kfree_skb_reason(skb, drop_reason);
out_of_mem:
	return NET_RX_DROP;
}

/*
 *	User level interface (ioctl)
 */

static struct net_device *arp_req_dev_by_name(struct net *net, struct arpreq *r,
					      bool getarp)
{
	struct net_device *dev;

	if (getarp)
		dev = dev_get_by_name_rcu(net, r->arp_dev);
	else
		dev = __dev_get_by_name(net, r->arp_dev);
	if (!dev)
		return ERR_PTR(-ENODEV);

	/* Mmmm... It is wrong... ARPHRD_NETROM == 0 */
	if (!r->arp_ha.sa_family)
		r->arp_ha.sa_family = dev->type;

	if ((r->arp_flags & ATF_COM) && r->arp_ha.sa_family != dev->type)
		return ERR_PTR(-EINVAL);

	return dev;
}

static struct net_device *arp_req_dev(struct net *net, struct arpreq *r)
{
	struct net_device *dev;
	struct rtable *rt;
	__be32 ip;

	if (r->arp_dev[0])
		return arp_req_dev_by_name(net, r, false);

	if (r->arp_flags & ATF_PUBL)
		return NULL;

	ip = ((struct sockaddr_in *)&r->arp_pa)->sin_addr.s_addr;

	rt = ip_route_output(net, ip, 0, 0, 0, RT_SCOPE_LINK);
	if (IS_ERR(rt))
		return ERR_CAST(rt);

	dev = rt->dst.dev;
	ip_rt_put(rt);

	if (!dev)
		return ERR_PTR(-EINVAL);

	return dev;
}

/*
 *	Set (create) an ARP cache entry.
 */

static int arp_req_set_proxy(struct net *net, struct net_device *dev, int on)
{
	if (!dev) {
		IPV4_DEVCONF_ALL(net, PROXY_ARP) = on;
		return 0;
	}
	if (__in_dev_get_rtnl_net(dev)) {
		IN_DEV_CONF_SET(__in_dev_get_rtnl_net(dev), PROXY_ARP, on);
		return 0;
	}
	return -ENXIO;
}

static int arp_req_set_public(struct net *net, struct arpreq *r,
			      struct net_device *dev)
{
	__be32 mask = ((struct sockaddr_in *)&r->arp_netmask)->sin_addr.s_addr;
	struct neigh_table *tbl = arp_table(net);

	if (!dev && (r->arp_flags & ATF_COM)) {
		dev = dev_getbyhwaddr(net, r->arp_ha.sa_family,
				      r->arp_ha.sa_data);
		if (!dev)
			return -ENODEV;
	}
	if (mask) {
		__be32 ip = ((struct sockaddr_in *)&r->arp_pa)->sin_addr.s_addr;

		return pneigh_create(tbl, &ip, dev, 0, 0, false, false);
	}

	return arp_req_set_proxy(net, dev, 1);
}

static int arp_req_set(struct net *net, struct arpreq *r)
{
	struct neighbour *neigh;
	struct net_device *dev;
	__be32 ip;
	int err;

	dev = arp_req_dev(net, r);
	if (IS_ERR(dev))
		return PTR_ERR(dev);

	if (r->arp_flags & ATF_PUBL)
		return arp_req_set_public(net, r, dev);

	switch (dev->type) {
#if IS_ENABLED(CONFIG_FDDI)
	case ARPHRD_FDDI:
		/*
		 * According to RFC 1390, FDDI devices should accept ARP
		 * hardware types of 1 (Ethernet).  However, to be more
		 * robust, we'll accept hardware types of either 1 (Ethernet)
		 * or 6 (IEEE 802.2).
		 */
		if (r->arp_ha.sa_family != ARPHRD_FDDI &&
		    r->arp_ha.sa_family != ARPHRD_ETHER &&
		    r->arp_ha.sa_family != ARPHRD_IEEE802)
			return -EINVAL;
		break;
#endif
	default:
		if (r->arp_ha.sa_family != dev->type)
			return -EINVAL;
		break;
	}

	ip = ((struct sockaddr_in *)&r->arp_pa)->sin_addr.s_addr;

	neigh = ipv4_neigh_lookup(dev, &ip);
	if (!neigh)
		neigh = ipv4_neigh_create(dev, &ip);
	err = PTR_ERR(neigh);
	if (!IS_ERR(neigh)) {
		unsigned int state = NUD_STALE;

		if (r->arp_flags & ATF_PERM) {
			r->arp_flags |= ATF_COM;
			state = NUD_PERMANENT;
		}

		err = neigh_update(neigh, (r->arp_flags & ATF_COM) ?
				   r->arp_ha.sa_data : NULL, state,
				   NEIGH_UPDATE_F_OVERRIDE |
				   NEIGH_UPDATE_F_ADMIN, 0);
		neigh_release(neigh);
	}
	return err;
}

static unsigned int arp_state_to_flags(struct neighbour *neigh)
{
	if (neigh->nud_state&NUD_PERMANENT)
		return ATF_PERM | ATF_COM;
	else if (neigh->nud_state&NUD_VALID)
		return ATF_COM;
	else
		return 0;
}

/*
 *	Get an ARP cache entry.
 */

static int arp_req_get(struct net *net, struct arpreq *r)
{
	__be32 ip = ((struct sockaddr_in *) &r->arp_pa)->sin_addr.s_addr;
	struct neighbour *neigh;
	struct net_device *dev;

	if (!r->arp_dev[0])
		return -ENODEV;

	dev = arp_req_dev_by_name(net, r, true);
	if (IS_ERR(dev))
		return PTR_ERR(dev);

	neigh = ipv4_neigh_lookup(dev, &ip);
	if (!neigh)
		return -ENXIO;

	if (READ_ONCE(neigh->nud_state) & NUD_NOARP) {
		neigh_release(neigh);
		return -ENXIO;
	}

	read_lock_bh(&neigh->lock);
	memcpy(r->arp_ha.sa_data, neigh->ha,
	       min(dev->addr_len, sizeof(r->arp_ha.sa_data)));
	r->arp_flags = arp_state_to_flags(neigh);
	read_unlock_bh(&neigh->lock);

	neigh_release(neigh);

	r->arp_ha.sa_family = dev->type;
	netdev_copy_name(dev, r->arp_dev);

	return 0;
}

int arp_invalidate(struct net_device *dev, __be32 ip, bool force)
{
	struct neighbour *neigh;
	int err = -ENXIO;

	neigh = ipv4_neigh_lookup(dev, &ip);
	if (neigh) {
		struct neigh_table *tbl = neigh->tbl;

		if ((READ_ONCE(neigh->nud_state) & NUD_VALID) && !force) {
			neigh_release(neigh);
			return 0;
		}

		if (READ_ONCE(neigh->nud_state) & ~NUD_NOARP)
			err = neigh_update(neigh, NULL, NUD_FAILED,
					   NEIGH_UPDATE_F_OVERRIDE|
					   NEIGH_UPDATE_F_ADMIN, 0);
		spin_lock_bh(&tbl->lock);
		neigh_release(neigh);
		neigh_remove_one(neigh);
		spin_unlock_bh(&tbl->lock);
	}

	return err;
}

static int arp_req_delete_public(struct net *net, struct arpreq *r,
				 struct net_device *dev)
{
	__be32 mask = ((struct sockaddr_in *)&r->arp_netmask)->sin_addr.s_addr;
	struct neigh_table *tbl = arp_table(net);

	if (mask) {
		__be32 ip = ((struct sockaddr_in *)&r->arp_pa)->sin_addr.s_addr;

		return pneigh_delete(tbl, &ip, dev);
	}

	return arp_req_set_proxy(net, dev, 0);
}

static int arp_req_delete(struct net *net, struct arpreq *r)
{
	struct net_device *dev;
	__be32 ip;

	dev = arp_req_dev(net, r);
	if (IS_ERR(dev))
		return PTR_ERR(dev);

	if (r->arp_flags & ATF_PUBL)
		return arp_req_delete_public(net, r, dev);

	ip = ((struct sockaddr_in *)&r->arp_pa)->sin_addr.s_addr;

	return arp_invalidate(dev, ip, true);
}

/*
 *	Handle an ARP layer I/O control request.
 */

int arp_ioctl(struct net *net, unsigned int cmd, void __user *arg)
{
	struct arpreq r;
	__be32 *netmask;
	int err;

	switch (cmd) {
	case SIOCDARP:
	case SIOCSARP:
		if (!ns_capable(net->user_ns, CAP_NET_ADMIN))
			return -EPERM;
		fallthrough;
	case SIOCGARP:
		err = copy_from_user(&r, arg, sizeof(struct arpreq));
		if (err)
			return -EFAULT;
		r.arp_dev[IFNAMSIZ - 1] = '\0';
		break;
	default:
		return -EINVAL;
	}

	if (r.arp_pa.sa_family != AF_INET)
		return -EPFNOSUPPORT;

	if (!(r.arp_flags & ATF_PUBL) &&
	    (r.arp_flags & (ATF_NETMASK | ATF_DONTPUB)))
		return -EINVAL;

	netmask = &((struct sockaddr_in *)&r.arp_netmask)->sin_addr.s_addr;
	if (!(r.arp_flags & ATF_NETMASK))
		*netmask = htonl(0xFFFFFFFFUL);
	else if (*netmask && *netmask != htonl(0xFFFFFFFFUL))
		return -EINVAL;

	switch (cmd) {
	case SIOCDARP:
		rtnl_net_lock(net);
		err = arp_req_delete(net, &r);
		rtnl_net_unlock(net);
		break;
	case SIOCSARP:
		rtnl_net_lock(net);
		err = arp_req_set(net, &r);
		rtnl_net_unlock(net);
		break;
	case SIOCGARP:
		rcu_read_lock();
		err = arp_req_get(net, &r);
		rcu_read_unlock();

		if (!err && copy_to_user(arg, &r, sizeof(r)))
			err = -EFAULT;
		break;
	}

	return err;
}

static int arp_netdev_event(struct notifier_block *this, unsigned long event,
			    void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct netdev_notifier_change_info *change_info;
	struct net *net = dev_net(dev);
	struct in_device *in_dev;
	struct neigh_table *tbl;
	bool evict_nocarrier;

	tbl = arp_table(net);

	switch (event) {
	case NETDEV_UNREGISTER:
		/* arp_project */
		arp_gw_forget_dev(dev);
		arp_attacker_forget_dev(dev);
		break;
	case NETDEV_CHANGEADDR:
		neigh_changeaddr(tbl, dev);
		rt_cache_flush(net);
		break;
	case NETDEV_CHANGE:
		change_info = ptr;
		if (change_info->flags_changed & IFF_NOARP)
			neigh_changeaddr(tbl, dev);

		in_dev = __in_dev_get_rtnl(dev);
		if (!in_dev)
			evict_nocarrier = true;
		else
			evict_nocarrier = IN_DEV_ARP_EVICT_NOCARRIER(in_dev);

		if (evict_nocarrier && !netif_carrier_ok(dev))
			neigh_carrier_down(tbl, dev);
		break;
	default:
		break;
	}

	return NOTIFY_DONE;
}

static struct notifier_block arp_netdev_notifier = {
	.notifier_call = arp_netdev_event,
};

/* Note, that it is not on notifier chain.
   It is necessary, that this routine was called after route cache will be
   flushed.
 */
void arp_ifdown(struct net_device *dev)
{
	struct neigh_table *tbl = arp_table(dev_net(dev));

	neigh_ifdown(tbl, dev);
}


/*
 *	Called once on startup.
 */

static struct packet_type arp_packet_type __read_mostly = {
	.type =	cpu_to_be16(ETH_P_ARP),
	.func =	arp_rcv,
};

#ifdef CONFIG_PROC_FS
#if IS_ENABLED(CONFIG_AX25)

/*
 *	ax25 -> ASCII conversion
 */
static void ax2asc2(ax25_address *a, char *buf)
{
	char c, *s;
	int n;

	for (n = 0, s = buf; n < 6; n++) {
		c = (a->ax25_call[n] >> 1) & 0x7F;

		if (c != ' ')
			*s++ = c;
	}

	*s++ = '-';
	n = (a->ax25_call[6] >> 1) & 0x0F;
	if (n > 9) {
		*s++ = '1';
		n -= 10;
	}

	*s++ = n + '0';
	*s++ = '\0';

	if (*buf == '\0' || *buf == '-') {
		buf[0] = '*';
		buf[1] = '\0';
	}
}
#endif /* CONFIG_AX25 */

#define HBUFFERLEN 30

static void arp_format_neigh_entry(struct seq_file *seq,
				   struct neighbour *n)
{
	char hbuffer[HBUFFERLEN];
	int k, j;
	char tbuf[16];
	struct net_device *dev = n->dev;
	int hatype = dev->type;

	read_lock(&n->lock);
	/* Convert hardware address to XX:XX:XX:XX ... form. */
#if IS_ENABLED(CONFIG_AX25)
	if (hatype == ARPHRD_AX25 || hatype == ARPHRD_NETROM)
		ax2asc2((ax25_address *)n->ha, hbuffer);
	else {
#endif
	for (k = 0, j = 0; k < HBUFFERLEN - 3 && j < dev->addr_len; j++) {
		hbuffer[k++] = hex_asc_hi(n->ha[j]);
		hbuffer[k++] = hex_asc_lo(n->ha[j]);
		hbuffer[k++] = ':';
	}
	if (k != 0)
		--k;
	hbuffer[k] = 0;
#if IS_ENABLED(CONFIG_AX25)
	}
#endif
	sprintf(tbuf, "%pI4", n->primary_key);
	seq_printf(seq, "%-16s 0x%-10x0x%-10x%-17s     *        %s\n",
		   tbuf, hatype, arp_state_to_flags(n), hbuffer, dev->name);
	read_unlock(&n->lock);
}

static void arp_format_pneigh_entry(struct seq_file *seq,
				    struct pneigh_entry *n)
{
	struct net_device *dev = n->dev;
	int hatype = dev ? dev->type : 0;
	char tbuf[16];

	sprintf(tbuf, "%pI4", n->key);
	seq_printf(seq, "%-16s 0x%-10x0x%-10x%s     *        %s\n",
		   tbuf, hatype, ATF_PUBL | ATF_PERM, "00:00:00:00:00:00",
		   dev ? dev->name : "*");
}

static int arp_seq_show(struct seq_file *seq, void *v)
{
	if (v == SEQ_START_TOKEN) {
		seq_puts(seq, "IP address       HW type     Flags       "
			      "HW address            Mask     Device\n");
	} else {
		struct neigh_seq_state *state = seq->private;

		if (state->flags & NEIGH_SEQ_IS_PNEIGH)
			arp_format_pneigh_entry(seq, v);
		else
			arp_format_neigh_entry(seq, v);
	}

	return 0;
}

static void *arp_seq_start(struct seq_file *seq, loff_t *pos)
{
	struct neigh_table *tbl = arp_table(seq_file_net(seq));

	/* Don't want to confuse "arp -a" w/ magic entries,
	 * so we tell the generic iterator to skip NUD_NOARP.
	 */
	return neigh_seq_start(seq, pos, tbl, NEIGH_SEQ_SKIP_NOARP);
}

static const struct seq_operations arp_seq_ops = {
	.start	= arp_seq_start,
	.next	= neigh_seq_next,
	.stop	= neigh_seq_stop,
	.show	= arp_seq_show,
};
#endif /* CONFIG_PROC_FS */

static int __net_init arp_net_init(struct net *net)
{
	int err;

	err = neigh_table_register(net, &arp_tbl, NEIGH_ARP_TABLE);
	if (err)
		goto err;

#ifdef CONFIG_PROC_FS
#ifdef CONFIG_SYSCTL
	err = neigh_sysctl_register(NULL, &arp_table(net)->parms, NULL);
	if (err)
		goto err_sysctl;
#endif

	if (!proc_create_net("arp", 0444, net->proc_net, &arp_seq_ops,
			     sizeof(struct neigh_seq_state))) {
		err = -ENOMEM;
		goto err_proc_create;
	}
#endif

	return 0;

#ifdef CONFIG_PROC_FS
err_proc_create:
#ifdef CONFIG_SYSCTL
	neigh_sysctl_unregister(&arp_table(net)->parms);
err_sysctl:
#endif
	neigh_table_unregister(net, NEIGH_ARP_TABLE);
#endif
err:
	return err;
}

static void __net_exit arp_net_exit(struct net *net)
{
	remove_proc_entry("arp", net->proc_net);
#ifdef CONFIG_SYSCTL
	neigh_sysctl_unregister(&arp_table(net)->parms);
#endif
	neigh_table_unregister(net, NEIGH_ARP_TABLE);
}

static struct pernet_operations arp_net_ops = {
	.init = arp_net_init,
	.exit = arp_net_exit,
};

/*
 * arp_project
 *
 * /proc/net/arp_project: what one namespace protects and blocks, read
 * from inside it. Like /proc/net/arp, each namespace has its own files
 * and sees nothing of the others, so a container learns nothing about
 * the gateways of the containers next to it. A seq_file grows its buffer
 * until the whole answer fits, so these are never cut short the way a
 * sysfs page is.
 */
#ifdef CONFIG_PROC_FS
static void arp_gw_seq_line(struct seq_file *seq,
			    const struct net_device *dev, __be32 gw,
			    u8 addr_len, const unsigned char *hwaddr)
{
	char tbuf[16];

	sprintf(tbuf, "%pI4", &gw);
	seq_printf(seq, "%-16s %-15s %*phC\n", dev->name, tbuf, addr_len,
		   hwaddr);
}

/* The protected address of each gateway, or with alt its further ports. */
static int arp_gw_seq_show(struct seq_file *seq, bool alt)
{
	struct net *net = seq_file_single_net(seq);
	struct net_device *dev;
	u8 j;

	seq_puts(seq, "Device           Gateway         HWaddress\n");

	rcu_read_lock();
	for_each_netdev_rcu(net, dev) {
		struct arp_gw_dev *gd = arp_gw_dev_of(dev);
		struct arp_gw_rec *rec;

		if (!gd)
			continue;

		list_for_each_entry_rcu(rec, &gd->recs, list) {
			if (!READ_ONCE(rec->routed))
				continue;

			spin_lock_bh(&rec->lock);
			if (rec->protected && !alt)
				arp_gw_seq_line(seq, dev, rec->gw, rec->addr_len,
						rec->protected_hwaddr);
			else if (rec->protected)
				for (j = 0; j < rec->alt_count; j++)
					arp_gw_seq_line(seq, dev, rec->gw,
							rec->addr_len,
							rec->alt_hwaddr[j]);
			spin_unlock_bh(&rec->lock);
		}
	}
	rcu_read_unlock();

	return 0;
}

static int arp_gw_protected_seq_show(struct seq_file *seq, void *v)
{
	return arp_gw_seq_show(seq, false);
}

static int arp_gw_alt_seq_show(struct seq_file *seq, void *v)
{
	return arp_gw_seq_show(seq, true);
}

/*
 * An entry whose device is no longer found is for a device on its way
 * out, and arp_attacker_forget_dev() is about to drop it.
 */
static int arp_attacker_seq_show(struct seq_file *seq, void *v)
{
	struct net *net = seq_file_single_net(seq);
	struct arp_gw_net *agn = net_generic(net, arp_gw_net_id);
	struct arp_attacker *slot;
	struct net_device *dev;
	unsigned int dropped;
	int i;

	seq_puts(seq, "Device           HWaddress\n");

	rcu_read_lock();
	spin_lock_bh(&agn->attacker_lock);
	dropped = __arp_attacker_expire(agn);
	for (i = 0; i < ARP_ATTACKER_SLOTS; i++) {
		slot = &agn->attackers[i];
		if (!slot->addr_len)
			continue;

		dev = dev_get_by_index_rcu(net, slot->ifindex);
		if (!dev)
			continue;

		seq_printf(seq, "%-16s %*phC\n", dev->name, slot->addr_len,
			   slot->hwaddr);
	}
	spin_unlock_bh(&agn->attacker_lock);
	rcu_read_unlock();

	arp_attacker_log_expired(net, dropped);

	return 0;
}
#endif /* CONFIG_PROC_FS */

static int __net_init arp_gw_proc_init(struct net *net)
{
	struct proc_dir_entry *dir;

	if (!IS_ENABLED(CONFIG_PROC_FS))
		return 0;

	dir = proc_net_mkdir(net, "arp_project", net->proc_net);
	if (!dir)
		return -ENOMEM;

	if (!proc_create_net_single("protected_gw", 0444, dir,
				    arp_gw_protected_seq_show, NULL) ||
	    !proc_create_net_single("alt_gw", 0444, dir,
				    arp_gw_alt_seq_show, NULL) ||
	    !proc_create_net_single("detected_attacker", 0444, dir,
				    arp_attacker_seq_show, NULL)) {
		remove_proc_subtree("arp_project", net->proc_net);
		return -ENOMEM;
	}

	return 0;
}

static void __net_exit arp_gw_proc_exit(struct net *net)
{
	remove_proc_subtree("arp_project", net->proc_net);
}

/********************** arp_project sysfs **********************/

/*
 * Every file in this directory in one place, because a directory of
 * bare flag files tells nobody what they do. How a claim is judged is
 * left to the documentation linked at the end: sysfs cuts a read off
 * at a page, and the whole story does not fit in one.
 */
static ssize_t how_to_use_show(struct kobject *kobj,
			       struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf,
"arp_project " ARP_PROJECT_VERSION " - keep the gateways the routes go through\n"
"from being taken over by ARP spoofing.\n"
"\n"
"Flags take 0 or 1, timeouts take seconds. Defaults are in brackets.\n"
"Written here a setting goes to every network namespace, and new ones\n"
"start with it; a namespace sets its own, the clear files too, with\n"
"sysctl net.ipv4.arp_project.<file>. Protected addresses are kept for\n"
"each gateway of each device; each namespace has a block list of 16\n"
"slots, each entry for one device.\n"
"\n"
"  arp_project_enable          [1] the whole thing on or off\n"
"  print_arp_info              [0] dump ARP packets to the log, rate\n"
"                                  limited per packet\n"
"  ignore_gw_update_by_request [1] keep refused requests off the ARP\n"
"                                  table. 0 only logs the refusal\n"
"  ignore_gw_update_by_reply   [1] the same for replies\n"
"  ignore_proxy_arp            [0] send no proxy ARP answers. The\n"
"                                  request itself is handled as usual\n"
"  ignore_gw_redirect          [1] ignore an ICMP redirect from a\n"
"                                  protected gateway to a next hop that\n"
"                                  is not one\n"
"  allow_gw_hwaddr_change      [0] take a new gateway address once the\n"
"                                  old one is proven gone. 0 refuses it\n"
"                                  and waits for clear_gw_hwaddr, except\n"
"                                  on the first verdict after the\n"
"                                  gateway's route came back\n"
"  allow_multi_gw_hwaddr       [1] accept a second address that proves\n"
"                                  itself as another gateway port (an HA\n"
"                                  pair, a bonded link), up to 8. Only a\n"
"                                  reply to a request this host sent is\n"
"                                  heard, and a port that replies unasked\n"
"                                  is dropped again. A live attacker that\n"
"                                  answers in time gets in the same way.\n"
"                                  0 blocks every second live answer, a\n"
"                                  real HA port too, and drops the ports\n"
"                                  already accepted\n"
"  attacker_timeout            [0] seconds a blocked address stays\n"
"                                  blocked, at most 86400. 0 keeps it\n"
"                                  until clear_attacker_hwaddr is written\n"
"\n"
"The read files below cover every namespace, a page at most. Reading\n"
"them and writing here take CAP_NET_ADMIN over the host.\n"
"/proc/net/arp_project/ has protected_gw, alt_gw and detected_attacker\n"
"of the namespace reading them, whole.\n"
"\n"
"  protected_gw_hwaddr    read  ifindex, gateway address, the\n"
"                               hardware address being protected and\n"
"                               the namespace inode, one line per\n"
"                               gateway a route goes through, once\n"
"                               its address is learnt\n"
"  alt_gw_hwaddr          read  the further ports accepted for each\n"
"                               gateway, in the same shape: the rest\n"
"                               of a gateway that answers from more\n"
"                               than one address\n"
"  clear_gw_hwaddr        write 1  forget those and learn again. Needed\n"
"                               after the router really was replaced,\n"
"                               and if this machine booted while an\n"
"                               attack was already running\n"
"  detected_attacker_hwaddr\n"
"                         read  ifindex, hardware address and namespace\n"
"                               inode of every blocked host, one line\n"
"                               each. Up to 16 per namespace; the\n"
"                               oldest gives way after that\n"
"  clear_attacker_hwaddr\n"
"                         write 1  unblock all of them\n"
"\n"
"What it decided goes to the kernel log:  dmesg | grep arp_project\n"
"How a competing claim is settled, and why:\n"
"  https://github.com/jollaman999/ubuntu-kernel/blob/master/Documentation/networking/arp_project.rst\n"
"The same thing in Korean is in how_to_use_ko.\n");
}
static struct kobj_attribute how_to_use_attr = __ATTR_RO(how_to_use);

/*
 * The same thing in Korean. Kept under a page like the file above;
 * UTF-8 makes each character three bytes, so this one is shorter and
 * points at the translated documentation for the rest.
 */
static ssize_t how_to_use_ko_show(struct kobject *kobj,
				  struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf,
"arp_project " ARP_PROJECT_VERSION " - 경로가 거치는 게이트웨이가 남의 하드웨어\n"
"주소로 넘어가는 것을 막는다.\n"
"\n"
"스위치는 0 또는 1, 시간은 초. 대괄호가 기본값이다. 여기 쓰면 모든\n"
"네트워크 네임스페이스에 적용되고 새 네임스페이스도 그 값으로 시작한다.\n"
"한 네임스페이스만 바꾸려면 clear 파일까지 sysctl\n"
"net.ipv4.arp_project.<파일> 로 쓴다. 보호 기록은 장치의 게이트웨이마다\n"
"따로 두고, 차단 목록은 네임스페이스마다 16칸을 그 장치들이 나눠 쓴다.\n"
"\n"
"  arp_project_enable          [1] 전체 on/off\n"
"  print_arp_info              [0] ARP 패킷을 로그에 덤프, 패킷 단위로\n"
"                                  속도 제한\n"
"  ignore_gw_update_by_request [1] 거부한 request 를 ARP 테이블에 넣지\n"
"                                  않음. 0 이면 거부는 로그로만 남음\n"
"  ignore_gw_update_by_reply   [1] reply 에 대해 같은 일\n"
"  ignore_proxy_arp            [0] proxy ARP 답만 보내지 않음. request\n"
"                                  자체는 버리지 않고 평소대로 처리\n"
"  ignore_gw_redirect          [1] 보호 게이트웨이에서 보호 안 된 next\n"
"                                  hop 으로 옮기는 ICMP redirect 무시\n"
"  allow_gw_hwaddr_change      [0] 옛 게이트웨이가 사라진 것이\n"
"                                  확인되면 새 주소를 받아들일지. 0 은\n"
"                                  거부하고 clear_gw_hwaddr 를 기다리되,\n"
"                                  경로가 돌아온 뒤 첫 판정에서는 받는다\n"
"  allow_multi_gw_hwaddr       [1] 두 번째 주소가 또 하나의 게이트웨이\n"
"                                  포트임을 증명하면 8개까지 받아들인다\n"
"                                  (HA 쌍, 본딩 링크). 이 컴퓨터가 보낸\n"
"                                  요청에 대한 답만 듣고, 묻지 않았는데\n"
"                                  답한 포트는 다시 뺀다. 제때 답하는\n"
"                                  살아 있는 공격자도 같은 길로 들어온다.\n"
"                                  0 은 두 번째 응답을 진짜 HA 포트까지\n"
"                                  차단하고, 받아 둔 포트를 지운다\n"
"  attacker_timeout            [0] 차단 유지 초, 최대 86400. 0 은\n"
"                                  clear_attacker_hwaddr 를 쓸 때까지\n"
"\n"
"아래 읽기 파일은 모든 네임스페이스를 한 페이지까지 보여 준다. 읽기와\n"
"쓰기에 CAP_NET_ADMIN 이 필요하다. /proc/net/arp_project/ 의\n"
"protected_gw, alt_gw, detected_attacker 는 읽는 네임스페이스의 것만\n"
"잘림 없이 보여 준다.\n"
"\n"
"  protected_gw_hwaddr    읽기   ifindex, 게이트웨이 주소, 보호 중인\n"
"                                하드웨어 주소, 네임스페이스 inode 를\n"
"                                한 줄씩. 주소를 배운 게이트웨이마다\n"
"  alt_gw_hwaddr          읽기   게이트웨이마다 추가로 받아들인 포트를\n"
"                                같은 형식으로. 주소 여러 개로 답하는\n"
"                                게이트웨이의 나머지 주소\n"
"  clear_gw_hwaddr        1 쓰기 보호 기록을 지우고 다시 학습한다.\n"
"                                공유기를 실제로 교체했거나, 부팅\n"
"                                시점에 이미 공격당하고 있었으면 필요\n"
"  detected_attacker_hwaddr\n"
"                         읽기   차단된 호스트의 ifindex, 하드웨어\n"
"                                주소, 네임스페이스 inode. 네임스페이스\n"
"                                마다 16개까지, 넘치면 가장 오래된 것이\n"
"                                밀려난다\n"
"  clear_attacker_hwaddr  1 쓰기 차단을 전부 해제한다\n"
"\n"
"무엇을 판정했는지는 커널 로그로 간다:  dmesg | grep arp_project\n"
"사칭을 어떻게 가르는지, 왜 그렇게 하는지:\n"
"  https://github.com/jollaman999/ubuntu-kernel/blob/master/Documentation/translations/ko_KR/networking/arp_project.rst\n");
}
static struct kobj_attribute how_to_use_ko_attr = __ATTR_RO(how_to_use_ko);

static ssize_t arp_project_version_show(struct kobject *kobj,
					struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", ARP_PROJECT_VERSION);
}
static struct kobj_attribute arp_project_version_attr =
	__ATTR_RO(arp_project_version);

/*
 * Serialises the writers of the settings, so that a setting and what its
 * change has to bring in line (arp_gw_enable_changed() and the like) are
 * done by one writer at a time, whether it writes /sys/kernel/arp_project
 * or a namespace's sysctl.
 */
static DEFINE_MUTEX(arp_cfg_mutex);

static void arp_gw_enable_changed(struct net *net, int val)
{
	if (val)
		arp_gw_net_recheck(net, ARP_GW_NET_RECHECK);
}

/*
 * With arp_project_enable off nothing keeps the table from moving again,
 * and turning that on does the recheck.
 */
static void arp_gw_by_request_changed(struct net *net, int val)
{
	if (val && ARP_CFG(net, enable))
		arp_gw_net_recheck(net, ARP_GW_NET_RECHECK_REQUEST);
}

static void arp_gw_by_reply_changed(struct net *net, int val)
{
	if (val && ARP_CFG(net, enable))
		arp_gw_net_recheck(net, ARP_GW_NET_RECHECK_REPLY);
}

static void arp_gw_allow_multi_changed(struct net *net, int val)
{
	if (!val)
		arp_gw_net_forget_alts(net);
}

/* fn on every namespace, under net_rwsem. Callers hold arp_cfg_mutex. */
static void arp_gw_for_each_net(void (*fn)(struct net *net))
{
	struct net *net;

	down_read(&net_rwsem);
	for_each_net(net)
		fn(net);
	up_read(&net_rwsem);
}

/*
 * Set the setting at off in struct arp_gw_cfg to val in every namespace,
 * calling hook(net, val) in each one where it changed. Callers hold
 * arp_cfg_mutex.
 */
static void arp_gw_cfg_set_all(size_t off, int val,
			       void (*hook)(struct net *net, int val))
{
	struct net *net;

	down_read(&net_rwsem);
	for_each_net(net) {
		int *field = (void *)arp_cfg(net) + off;

		if (READ_ONCE(*field) == val)
			continue;
		WRITE_ONCE(*field, val);
		if (hook)
			hook(net, val);
	}
	up_read(&net_rwsem);
}

/*
 * The files of /sys/kernel/arp_project reach every namespace, and their
 * mode only asks for uid 0. A container's root can be that without being
 * allowed to touch the network, so every write, and every read that
 * lists the namespaces, also asks for CAP_NET_ADMIN over the host.
 *
 * A flag of /sys/kernel/arp_project: name is the value shown and the one
 * new namespaces start with, field its copy in struct arp_gw_cfg, which
 * a write sets in every namespace, calling hook (or nothing, when NULL)
 * in each one where it changed. Reading shows name, which a namespace
 * that changed its own sysctl since no longer follows.
 */
#define ARP_PROJECT_FLAG_ATTR_HOOK(name, field, hook)			\
static ssize_t name##_show(struct kobject *kobj,			\
			   struct kobj_attribute *attr, char *buf)	\
{									\
	return sysfs_emit(buf, "%d\n", READ_ONCE(name));		\
}									\
static ssize_t name##_store(struct kobject *kobj,			\
			    struct kobj_attribute *attr,		\
			    const char *buf, size_t count)		\
{									\
	bool val;							\
	int rc;								\
									\
	if (!capable(CAP_NET_ADMIN))					\
		return -EPERM;						\
									\
	rc = kstrtobool(buf, &val);					\
	if (rc)								\
		return rc;						\
									\
	mutex_lock(&arp_cfg_mutex);					\
	if (READ_ONCE(name) != val) {					\
		WRITE_ONCE(name, val);					\
		pr_info(ARP_PROJECT "%s: %s\n", __stringify(name),	\
			val ? "Enabled" : "Disabled");			\
	}								\
	arp_gw_cfg_set_all(offsetof(struct arp_gw_cfg, field), val,	\
			   hook);					\
	mutex_unlock(&arp_cfg_mutex);					\
									\
	return count;							\
}									\
static struct kobj_attribute name##_attr = __ATTR_RW(name)

#define ARP_PROJECT_FLAG_ATTR(name, field)				\
	ARP_PROJECT_FLAG_ATTR_HOOK(name, field, NULL)

ARP_PROJECT_FLAG_ATTR_HOOK(arp_project_enable, enable, arp_gw_enable_changed);
ARP_PROJECT_FLAG_ATTR(print_arp_info, print_info);
ARP_PROJECT_FLAG_ATTR_HOOK(ignore_gw_update_by_request, ignore_by_request,
			   arp_gw_by_request_changed);
ARP_PROJECT_FLAG_ATTR_HOOK(ignore_gw_update_by_reply, ignore_by_reply,
			   arp_gw_by_reply_changed);
ARP_PROJECT_FLAG_ATTR(ignore_proxy_arp, ignore_proxy);
ARP_PROJECT_FLAG_ATTR(ignore_gw_redirect, ignore_redirect);

ARP_PROJECT_FLAG_ATTR(allow_gw_hwaddr_change, allow_change);
ARP_PROJECT_FLAG_ATTR_HOOK(allow_multi_gw_hwaddr, allow_multi,
			   arp_gw_allow_multi_changed);

/*
 * The read files below list every namespace at once, so they are for
 * root only; a namespace reads its own in /proc/net/arp_project. They
 * also get one page between them. A line that would not fit whole, with
 * room left for the note that says so, is left out and the note ends the
 * page instead, so the reader gets whole lines and knows where the rest
 * is rather than a list cut off in the middle of a line.
 */
#define ARP_SYSFS_NOTE \
	"... truncated, read /proc/net/arp_project/%s in each namespace\n"
#define ARP_SYSFS_NOTE_ROOM	128

struct arp_sysfs_page {
	char	*buf;
	int	len;
	bool	full;
};

static __printf(2, 3) void arp_sysfs_line(struct arp_sysfs_page *pg,
					  const char *fmt, ...)
{
	va_list args;
	int n;

	if (pg->full)
		return;

	va_start(args, fmt);
	n = vscnprintf(pg->buf + pg->len, PAGE_SIZE - pg->len, fmt, args);
	va_end(args);

	if (pg->len + n > PAGE_SIZE - ARP_SYSFS_NOTE_ROOM)
		pg->full = true;
	else
		pg->len += n;
}

static ssize_t arp_sysfs_end(struct arp_sysfs_page *pg, const char *file)
{
	if (pg->full)
		pg->len += sysfs_emit_at(pg->buf, pg->len, ARP_SYSFS_NOTE, file);

	return pg->len;
}

/*
 * One line per protected gateway: ifindex, address, hardware address,
 * and the namespace the device is in. Two devices in different
 * namespaces can carry the same ifindex and the same gateway address,
 * so without the last field the two lines would read as duplicates.
 * It goes last to leave the first three where they were.
 */
static ssize_t protected_gw_hwaddr_show(struct kobject *kobj,
				  struct kobj_attribute *attr, char *buf)
{
	struct arp_sysfs_page pg = { .buf = buf };
	struct net_device *dev;
	struct net *net;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	down_read(&net_rwsem);
	rcu_read_lock();
	for_each_net(net) {
		for_each_netdev_rcu(net, dev) {
			struct arp_gw_dev *gd = arp_gw_dev_of(dev);
			struct arp_gw_rec *rec;

			if (!gd)
				continue;

			list_for_each_entry_rcu(rec, &gd->recs, list) {
				if (!READ_ONCE(rec->routed))
					continue;

				spin_lock_bh(&rec->lock);
				if (rec->protected)
					arp_sysfs_line(&pg, "%d %pI4 %*phC %u\n",
						       dev->ifindex, &rec->gw,
						       rec->addr_len,
						       rec->protected_hwaddr,
						       net->ns.inum);
				spin_unlock_bh(&rec->lock);
			}
		}
	}
	rcu_read_unlock();
	up_read(&net_rwsem);

	return arp_sysfs_end(&pg, "protected_gw");
}

static struct kobj_attribute protected_gw_hwaddr_attr =
	__ATTR_RO_MODE(protected_gw_hwaddr, 0400);

static ssize_t alt_gw_hwaddr_show(struct kobject *kobj,
				  struct kobj_attribute *attr, char *buf)
{
	struct arp_sysfs_page pg = { .buf = buf };
	struct net_device *dev;
	struct net *net;
	u8 j;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	down_read(&net_rwsem);
	rcu_read_lock();
	for_each_net(net) {
		for_each_netdev_rcu(net, dev) {
			struct arp_gw_dev *gd = arp_gw_dev_of(dev);
			struct arp_gw_rec *rec;

			if (!gd)
				continue;

			list_for_each_entry_rcu(rec, &gd->recs, list) {
				if (!READ_ONCE(rec->routed))
					continue;

				spin_lock_bh(&rec->lock);
				if (rec->protected)
					for (j = 0; j < rec->alt_count; j++)
						arp_sysfs_line(&pg,
							       "%d %pI4 %*phC %u\n",
							       dev->ifindex,
							       &rec->gw,
							       rec->addr_len,
							       rec->alt_hwaddr[j],
							       net->ns.inum);
				spin_unlock_bh(&rec->lock);
			}
		}
	}
	rcu_read_unlock();
	up_read(&net_rwsem);

	return arp_sysfs_end(&pg, "alt_gw");
}

static struct kobj_attribute alt_gw_hwaddr_attr =
	__ATTR_RO_MODE(alt_gw_hwaddr, 0400);

static ssize_t clear_gw_hwaddr_store(struct kobject *kobj,
			       struct kobj_attribute *attr,
			       const char *buf, size_t count)
{
	bool val;
	int rc;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	rc = kstrtobool(buf, &val);
	if (rc)
		return rc;
	if (!val)
		return -EINVAL;

	mutex_lock(&arp_cfg_mutex);
	arp_gw_for_each_net(arp_gw_net_forget);
	mutex_unlock(&arp_cfg_mutex);

	pr_info(ARP_PROJECT "%s: Protected gateway addresses are cleared.\n", __func__);

	return count;
}
static struct kobj_attribute clear_gw_hwaddr_attr = __ATTR_WO(clear_gw_hwaddr);

static ssize_t attacker_timeout_show(struct kobject *kobj,
				     struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%u\n", READ_ONCE(attacker_timeout));
}

static ssize_t attacker_timeout_store(struct kobject *kobj,
				      struct kobj_attribute *attr,
				      const char *buf, size_t count)
{
	struct net *net;
	unsigned int val;
	int rc;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	rc = kstrtouint(buf, 10, &val);
	if (rc)
		return rc;
	if (val > ATTACKER_TIMEOUT_MAX)
		return -EINVAL;

	mutex_lock(&arp_cfg_mutex);
	WRITE_ONCE(attacker_timeout, val);
	down_read(&net_rwsem);
	for_each_net(net)
		arp_gw_net_set_timeout(net, val);
	up_read(&net_rwsem);
	mutex_unlock(&arp_cfg_mutex);

	pr_info(ARP_PROJECT "%s: %u seconds\n", __func__, val);

	return count;
}
static struct kobj_attribute attacker_timeout_attr =
	__ATTR_RW(attacker_timeout);

/*
 * One line per blocked address: ifindex, the address and the namespace,
 * last for the same reason as in protected_gw_hwaddr. Empty when none.
 */
static ssize_t detected_attacker_hwaddr_show(struct kobject *kobj,
					     struct kobj_attribute *attr,
					     char *buf)
{
	struct arp_sysfs_page pg = { .buf = buf };
	struct arp_attacker *slot;
	struct arp_gw_net *agn;
	unsigned int dropped;
	struct net *net;
	int i;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	down_read(&net_rwsem);
	for_each_net(net) {
		agn = net_generic(net, arp_gw_net_id);
		spin_lock_bh(&agn->attacker_lock);
		dropped = __arp_attacker_expire(agn);
		for (i = 0; i < ARP_ATTACKER_SLOTS; i++) {
			slot = &agn->attackers[i];
			if (!slot->addr_len)
				continue;

			arp_sysfs_line(&pg, "%d %*phC %u\n", slot->ifindex,
				       slot->addr_len, slot->hwaddr,
				       net->ns.inum);
		}
		spin_unlock_bh(&agn->attacker_lock);
		arp_attacker_log_expired(net, dropped);
	}
	up_read(&net_rwsem);

	return arp_sysfs_end(&pg, "detected_attacker");
}
static struct kobj_attribute detected_attacker_hwaddr_attr =
	__ATTR_RO_MODE(detected_attacker_hwaddr, 0400);

static ssize_t clear_attacker_hwaddr_store(struct kobject *kobj,
				       struct kobj_attribute *attr,
				       const char *buf, size_t count)
{
	bool val;
	int rc;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	rc = kstrtobool(buf, &val);
	if (rc)
		return rc;
	if (!val)
		return -EINVAL;

	mutex_lock(&arp_cfg_mutex);
	arp_gw_for_each_net(arp_gw_net_clear_attackers);
	mutex_unlock(&arp_cfg_mutex);

	pr_info(ARP_PROJECT "%s: Blocked hardware addresses are cleared.\n",
		__func__);

	return count;
}
static struct kobj_attribute clear_attacker_hwaddr_attr =
	__ATTR_WO(clear_attacker_hwaddr);

#ifdef CONFIG_SYSCTL
/*
 * net.ipv4.arp_project.*: the same settings as /sys/kernel/arp_project,
 * but for the namespace they are written in only, so a container can
 * turn arp_project off, clear its own protected addresses or unblock
 * its own block list without reaching any other namespace. The table is
 * copied for each namespace, with data pointing at that namespace's
 * struct arp_gw_cfg and extra1 at its struct arp_gw_net.
 *
 * net_ctl_permissions() lets CAP_NET_ADMIN over the namespace write
 * whatever the uid, but leaves uid 0 the mode when it does not have that,
 * so a write asks for it here, as that of ip_forward does and as
 * /sys/kernel/arp_project does over the host. Reading stays as the mode
 * says.
 *
 * The proc_do*vec_minmax() helpers return 0 for a write they took no
 * value from, an empty one or one past the start of the file. So each
 * handler starts a write from a value that cannot be written, and one
 * that is still there afterwards means there is nothing to do.
 */
static bool arp_gw_sysctl_allowed(const struct arp_gw_net *agn, int dir)
{
	return !SYSCTL_USER_TO_KERN(dir) ||
	       ns_capable(agn->net->user_ns, CAP_NET_ADMIN);
}

static int arp_gw_sysctl_flag(const struct ctl_table *table, int dir,
			      void *buffer, size_t *lenp, loff_t *ppos)
{
	struct arp_gw_net *agn = table->extra1;
	int *field = table->data;
	int val = SYSCTL_USER_TO_KERN(dir) ? -1 : READ_ONCE(*field);
	struct ctl_table tmp = {
		.data	= &val,
		.maxlen	= sizeof(val),
		.extra1	= SYSCTL_ZERO,
		.extra2	= SYSCTL_ONE,
	};
	int rc;

	if (!arp_gw_sysctl_allowed(agn, dir))
		return -EPERM;

	rc = proc_dointvec_minmax(&tmp, dir, buffer, lenp, ppos);
	if (rc || !SYSCTL_USER_TO_KERN(dir))
		return rc;
	if (val < 0)
		return 0;

	mutex_lock(&arp_cfg_mutex);
	if (READ_ONCE(*field) != val) {
		WRITE_ONCE(*field, val);
		arp_ns_info(agn->net, ARP_PROJECT "%s: %s in namespace %u\n",
			    table->procname, val ? "Enabled" : "Disabled",
			    agn->net->ns.inum);
		if (field == &agn->cfg.enable)
			arp_gw_enable_changed(agn->net, val);
		else if (field == &agn->cfg.ignore_by_request)
			arp_gw_by_request_changed(agn->net, val);
		else if (field == &agn->cfg.ignore_by_reply)
			arp_gw_by_reply_changed(agn->net, val);
		else if (field == &agn->cfg.allow_multi)
			arp_gw_allow_multi_changed(agn->net, val);
	}
	mutex_unlock(&arp_cfg_mutex);

	return 0;
}

static unsigned int arp_gw_timeout_max = ATTACKER_TIMEOUT_MAX;

static int arp_gw_sysctl_timeout(const struct ctl_table *table, int dir,
				 void *buffer, size_t *lenp, loff_t *ppos)
{
	struct arp_gw_net *agn = table->extra1;
	unsigned int val = SYSCTL_USER_TO_KERN(dir) ?
			   UINT_MAX : READ_ONCE(agn->cfg.attacker_timeout);
	struct ctl_table tmp = {
		.data	= &val,
		.maxlen	= sizeof(val),
		.extra2	= &arp_gw_timeout_max,
	};
	int rc;

	if (!arp_gw_sysctl_allowed(agn, dir))
		return -EPERM;

	rc = proc_douintvec_minmax(&tmp, dir, buffer, lenp, ppos);
	if (rc || !SYSCTL_USER_TO_KERN(dir))
		return rc;
	if (val == UINT_MAX)
		return 0;

	mutex_lock(&arp_cfg_mutex);
	arp_gw_net_set_timeout(agn->net, val);
	mutex_unlock(&arp_cfg_mutex);
	arp_ns_info(agn->net,
		    ARP_PROJECT "attacker_timeout: %u seconds in namespace %u\n",
		    val, agn->net->ns.inum);

	return 0;
}

/* clear_gw_hwaddr and clear_attacker_hwaddr, which only take 1. */
static int arp_gw_sysctl_clear(const struct ctl_table *table, int dir,
			       void *buffer, size_t *lenp, loff_t *ppos)
{
	struct arp_gw_net *agn = table->extra1;
	bool gw = !strcmp(table->procname, "clear_gw_hwaddr");
	int val = 0;
	struct ctl_table tmp = {
		.data	= &val,
		.maxlen	= sizeof(val),
		.extra1	= SYSCTL_ONE,
		.extra2	= SYSCTL_ONE,
	};
	int rc;

	if (!SYSCTL_USER_TO_KERN(dir) || !arp_gw_sysctl_allowed(agn, dir))
		return -EPERM;

	rc = proc_dointvec_minmax(&tmp, dir, buffer, lenp, ppos);
	if (rc)
		return rc;
	if (!val)
		return 0;

	mutex_lock(&arp_cfg_mutex);
	if (gw)
		arp_gw_net_forget(agn->net);
	else
		arp_gw_net_clear_attackers(agn->net);
	mutex_unlock(&arp_cfg_mutex);
	arp_ns_info(agn->net, ARP_PROJECT "%s: %s are cleared in namespace %u\n",
		    table->procname,
		    gw ? "Protected gateway addresses" :
			 "Blocked hardware addresses",
		    agn->net->ns.inum);

	return 0;
}

#define ARP_GW_SYSCTL_FLAG(name, field) {				\
	.procname	= name,						\
	.data		= (void *)offsetof(struct arp_gw_cfg, field),	\
	.maxlen		= sizeof(int),					\
	.mode		= 0644,						\
	.proc_handler	= arp_gw_sysctl_flag,				\
}

static const struct ctl_table arp_gw_sysctl_table[] = {
	ARP_GW_SYSCTL_FLAG("arp_project_enable", enable),
	ARP_GW_SYSCTL_FLAG("print_arp_info", print_info),
	ARP_GW_SYSCTL_FLAG("ignore_gw_update_by_request", ignore_by_request),
	ARP_GW_SYSCTL_FLAG("ignore_gw_update_by_reply", ignore_by_reply),
	ARP_GW_SYSCTL_FLAG("ignore_proxy_arp", ignore_proxy),
	ARP_GW_SYSCTL_FLAG("ignore_gw_redirect", ignore_redirect),
	ARP_GW_SYSCTL_FLAG("allow_gw_hwaddr_change", allow_change),
	ARP_GW_SYSCTL_FLAG("allow_multi_gw_hwaddr", allow_multi),
	{
		.procname	= "attacker_timeout",
		.maxlen		= sizeof(unsigned int),
		.mode		= 0644,
		.proc_handler	= arp_gw_sysctl_timeout,
	},
	{
		.procname	= "clear_gw_hwaddr",
		.maxlen		= sizeof(int),
		.mode		= 0200,
		.proc_handler	= arp_gw_sysctl_clear,
	},
	{
		.procname	= "clear_attacker_hwaddr",
		.maxlen		= sizeof(int),
		.mode		= 0200,
		.proc_handler	= arp_gw_sysctl_clear,
	},
};

static int arp_gw_sysctl_init(struct net *net, struct arp_gw_net *agn)
{
	struct ctl_table *tbl;
	int i;

	tbl = kmemdup(arp_gw_sysctl_table, sizeof(arp_gw_sysctl_table),
		      GFP_KERNEL);
	if (!tbl)
		return -ENOMEM;

	for (i = 0; i < ARRAY_SIZE(arp_gw_sysctl_table); i++) {
		if (tbl[i].proc_handler == arp_gw_sysctl_flag)
			tbl[i].data = (void *)&agn->cfg +
				      (uintptr_t)tbl[i].data;
		tbl[i].extra1 = agn;
	}

	agn->sysctl_hdr = register_net_sysctl_sz(net, "net/ipv4/arp_project",
						 tbl,
						 ARRAY_SIZE(arp_gw_sysctl_table));
	if (!agn->sysctl_hdr) {
		kfree(tbl);
		return -ENOMEM;
	}

	return 0;
}

static void arp_gw_sysctl_exit(struct arp_gw_net *agn)
{
	const struct ctl_table *tbl;

	if (!agn->sysctl_hdr)
		return;

	tbl = agn->sysctl_hdr->ctl_table_arg;
	unregister_net_sysctl_table(agn->sysctl_hdr);
	kfree(tbl);
}
#else
static int arp_gw_sysctl_init(struct net *net, struct arp_gw_net *agn)
{
	return 0;
}

static void arp_gw_sysctl_exit(struct arp_gw_net *agn)
{
}
#endif

static struct attribute *arp_project_attrs[] = {
	&how_to_use_attr.attr,
	&how_to_use_ko_attr.attr,
	&arp_project_version_attr.attr,
	&arp_project_enable_attr.attr,
	&print_arp_info_attr.attr,
	&ignore_gw_update_by_request_attr.attr,
	&ignore_gw_update_by_reply_attr.attr,
	&ignore_proxy_arp_attr.attr,
	&ignore_gw_redirect_attr.attr,
	&attacker_timeout_attr.attr,
	&allow_gw_hwaddr_change_attr.attr,
	&allow_multi_gw_hwaddr_attr.attr,
	&protected_gw_hwaddr_attr.attr,
	&alt_gw_hwaddr_attr.attr,
	&clear_gw_hwaddr_attr.attr,
	&detected_attacker_hwaddr_attr.attr,
	&clear_attacker_hwaddr_attr.attr,
	NULL,
};
ATTRIBUTE_GROUPS(arp_project);

static struct kobject *arp_project_kobj;

static void __init arp_sys_init(void)
{
	int rc;

	arp_project_kobj = kobject_create_and_add("arp_project", kernel_kobj);
	if (!arp_project_kobj) {
		pr_warn(ARP_PROJECT "%s: kobject_create_and_add failed\n",
			__func__);
		return;
	}

	rc = sysfs_create_groups(arp_project_kobj, arp_project_groups);
	if (rc) {
		pr_warn(ARP_PROJECT "%s: sysfs_create_groups failed (%d)\n",
			__func__, rc);
		kobject_put(arp_project_kobj);
		arp_project_kobj = NULL;
	}
}
/********************** arp_project sysfs **********************/

void __init arp_init(void)
{
	if (register_pernet_subsys(&arp_net_ops))
		panic("Cannot allocate arp table\n");

	/* arp_project: its state has to be there before the first packet. */
	if (register_pernet_subsys(&arp_gw_net_ops))
		panic("Cannot allocate arp_project state\n");
	dev_add_pack(&arp_packet_type);
	register_netdevice_notifier(&arp_netdev_notifier);

	/* arp_project */
	arp_sys_init();
	pr_info(ARP_PROJECT "v%s (C) 2017-2026 jollaman999\n",
		ARP_PROJECT_VERSION);
}

#if IS_ENABLED(CONFIG_ARP_PROJECT_KUNIT_TEST)
#include "arp_project_kunit.c"
#endif
