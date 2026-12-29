// SPDX-License-Identifier: GPL-2.0
/*
 * arp_project
 *
 * KUnit tests of the decisions that need no packet: how a verification
 * is judged, which answers count as asked for, the further ports, the
 * times kept in a gateway record. Included at the end of arp.c, so the
 * static functions there are called as they are, not copies of them.
 */

#include <kunit/test.h>

static const unsigned char arp_kt_p[ETH_ALEN] = { 0x02, 0, 0, 0, 0, 0x01 };
static const unsigned char arp_kt_c[ETH_ALEN] = { 0x02, 0, 0, 0, 0, 0x02 };

static struct arp_gw_rec *arp_kt_rec(struct kunit *test)
{
	struct arp_gw_rec *rec = kunit_kzalloc(test, sizeof(*rec), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, rec);
	spin_lock_init(&rec->lock);
	rec->addr_len = ETH_ALEN;
	rec->protected = true;
	memcpy(rec->protected_hwaddr, arp_kt_p, ETH_ALEN);
	return rec;
}

/* A verification that ran its rounds, with how often each side answered. */
static void arp_kt_verified(struct arp_gw_rec *rec, u8 protected_replies,
			    u8 claimant_replies)
{
	rec->verifying = true;
	rec->round = ARP_VERIFY_ROUNDS;
	rec->protected_replies = protected_replies;
	rec->claimant_replies = claimant_replies;
	memcpy(rec->claimant_hwaddr, arp_kt_c, ETH_ALEN);
}

static void arp_kt_times(struct kunit *test)
{
	unsigned long now = arp_stamp();

	KUNIT_EXPECT_NE(test, now, 0UL);
	KUNIT_EXPECT_FALSE(test, arp_within(0, HZ));
	KUNIT_EXPECT_TRUE(test, arp_within(now, HZ));
	KUNIT_EXPECT_FALSE(test, arp_within(now - HZ - 1, HZ));
	KUNIT_EXPECT_EQ(test, arp_after(now, HZ), now + HZ + 1);
	/* Long past: due now, which is never before the stamp above. */
	KUNIT_EXPECT_TRUE(test, time_after_eq(arp_after(now - 2 * HZ, HZ), now));
	KUNIT_EXPECT_FALSE(test, time_after(arp_after(now - 2 * HZ, HZ),
					    jiffies));
}

static void arp_kt_sync_wait(struct kunit *test)
{
	unsigned long now = arp_stamp();
	unsigned long wait;

	/* No walk yet, or none for a while: only the least wait. */
	KUNIT_EXPECT_EQ(test, arp_gw_sync_wait(0, 0), 0UL);
	KUNIT_EXPECT_EQ(test, arp_gw_sync_wait(now - 2 * ARP_GW_SYNC_GAP,
					       ARP_GW_SYNC_DELAY),
			(unsigned long)ARP_GW_SYNC_DELAY);

	/* A walk just now: the rest of the gap, even with no least wait. */
	wait = arp_gw_sync_wait(now, 0);
	KUNIT_EXPECT_GE(test, wait, (unsigned long)ARP_GW_SYNC_GAP / 2);
	KUNIT_EXPECT_LE(test, wait, (unsigned long)ARP_GW_SYNC_GAP + 1);
	KUNIT_EXPECT_EQ(test, arp_gw_sync_wait(now, 3 * ARP_GW_SYNC_GAP),
			(unsigned long)(3 * ARP_GW_SYNC_GAP));
}

static void arp_kt_sync_gap(struct kunit *test)
{
	struct net *net = kunit_kzalloc(test, sizeof(*net), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, net);

	/* 500 times what the walk took, but from 1 to 10 seconds. */
	KUNIT_EXPECT_EQ(test, arp_gw_sync_gap(net, NSEC_PER_MSEC),
			(unsigned long)HZ);
	KUNIT_EXPECT_EQ(test, arp_gw_sync_gap(net, 4 * NSEC_PER_MSEC),
			(unsigned long)(2 * HZ));
	KUNIT_EXPECT_EQ(test, arp_gw_sync_gap(net, 100 * NSEC_PER_MSEC),
			(unsigned long)(10 * HZ));

	/* The host's own namespace does not wait for longer. */
	KUNIT_EXPECT_EQ(test, arp_gw_sync_gap(&init_net, 100 * NSEC_PER_MSEC),
			(unsigned long)HZ);
}

static void arp_kt_not_proven(struct kunit *test)
{
	struct arp_gw_cfg cfg = { .allow_multi = 1 };
	struct arp_gw_rec *rec = arp_kt_rec(test);
	unsigned char claimant[MAX_ADDR_LEN];

	arp_kt_verified(rec, 1, ARP_CLAIMANT_ANSWERS - 1);
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &cfg, ETH_ALEN, claimant),
			ARP_GW_NOT_PROVEN);
	KUNIT_EXPECT_MEMEQ(test, claimant, arp_kt_c, ETH_ALEN);
	KUNIT_EXPECT_TRUE(test, rec->refused);
	KUNIT_EXPECT_MEMEQ(test, rec->refused_hwaddr, arp_kt_c, ETH_ALEN);
	KUNIT_EXPECT_FALSE(test, rec->verifying);
	KUNIT_EXPECT_MEMEQ(test, rec->protected_hwaddr, arp_kt_p, ETH_ALEN);
}

static void arp_kt_both_answer(struct kunit *test)
{
	struct arp_gw_cfg strict = { .allow_multi = 0 };
	struct arp_gw_cfg multi = { .allow_multi = 1 };
	struct arp_gw_rec *rec = arp_kt_rec(test);
	unsigned char claimant[MAX_ADDR_LEN];
	unsigned char port[ETH_ALEN] = { 0x02, 0, 0, 0, 0x10, 0 };
	int i;

	arp_kt_verified(rec, ARP_PROTECTED_ANSWERS, ARP_CLAIMANT_ANSWERS);
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &strict, ETH_ALEN, claimant),
			ARP_GW_ATTACKER);
	KUNIT_EXPECT_EQ(test, rec->alt_count, 0);

	arp_kt_verified(rec, ARP_PROTECTED_ANSWERS, ARP_CLAIMANT_ANSWERS);
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &multi, ETH_ALEN, claimant),
			ARP_GW_COGATEWAY);
	KUNIT_EXPECT_TRUE(test, __arp_gw_alt_match(rec, arp_kt_c, ETH_ALEN));
	KUNIT_EXPECT_FALSE(test, rec->refused);

	/* Every further port taken: the next one is refused, not blocked. */
	for (i = rec->alt_count; i < ARP_GW_ALT_MACS; i++) {
		port[5] = i;
		KUNIT_EXPECT_TRUE(test, __arp_gw_alt_store(rec, port, ETH_ALEN));
	}
	arp_kt_verified(rec, ARP_PROTECTED_ANSWERS, ARP_CLAIMANT_ANSWERS);
	rec->claimant_hwaddr[5] = 0x99;
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &multi, ETH_ALEN, claimant),
			ARP_GW_PORTS_FULL);
	KUNIT_EXPECT_TRUE(test, rec->refused);
	KUNIT_EXPECT_EQ(test, rec->alt_count, ARP_GW_ALT_MACS);
}

static void arp_kt_protected_silent(struct kunit *test)
{
	struct arp_gw_cfg keep = { .allow_change = 0 };
	struct arp_gw_cfg change = { .allow_change = 1 };
	struct arp_gw_rec *rec = arp_kt_rec(test);
	unsigned char claimant[MAX_ADDR_LEN];

	arp_kt_verified(rec, 0, ARP_CLAIMANT_ANSWERS);
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &keep, ETH_ALEN, claimant),
			ARP_GW_REPLACED);
	KUNIT_EXPECT_MEMEQ(test, rec->protected_hwaddr, arp_kt_p, ETH_ALEN);
	KUNIT_EXPECT_TRUE(test, rec->refused);

	/* Back from a rejoin, the claimant is taken whatever the setting. */
	KUNIT_EXPECT_TRUE(test, __arp_gw_alt_store(rec, arp_kt_p, ETH_ALEN));
	arp_kt_verified(rec, 0, ARP_CLAIMANT_ANSWERS);
	rec->rejoined = true;
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &keep, ETH_ALEN, claimant),
			ARP_GW_MOVED);
	KUNIT_EXPECT_MEMEQ(test, rec->protected_hwaddr, arp_kt_c, ETH_ALEN);
	KUNIT_EXPECT_EQ(test, rec->alt_count, 0);
	KUNIT_EXPECT_FALSE(test, rec->rejoined);

	memcpy(rec->protected_hwaddr, arp_kt_p, ETH_ALEN);
	arp_kt_verified(rec, 0, ARP_CLAIMANT_ANSWERS);
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &change, ETH_ALEN, claimant),
			ARP_GW_RELEARNED);
	KUNIT_EXPECT_MEMEQ(test, rec->protected_hwaddr, arp_kt_c, ETH_ALEN);
	KUNIT_EXPECT_FALSE(test, rec->refused);
}

static void arp_kt_contested(struct kunit *test)
{
	struct arp_gw_cfg keep = { .allow_change = 0 };
	struct arp_gw_cfg change = { .allow_change = 1 };
	struct arp_gw_cfg strict = { .allow_multi = 0 };
	struct arp_gw_rec *rec = arp_kt_rec(test);
	unsigned char claimant[MAX_ADDR_LEN];

	/* Back from a rejoin, but two stations claimed: nobody is taken. */
	arp_kt_verified(rec, 0, ARP_CLAIMANT_ANSWERS);
	rec->contested = true;
	rec->rejoined = true;
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &keep, ETH_ALEN, claimant),
			ARP_GW_CONTESTED);
	KUNIT_EXPECT_MEMEQ(test, rec->protected_hwaddr, arp_kt_p, ETH_ALEN);
	KUNIT_EXPECT_MEMEQ(test, claimant, arp_kt_c, ETH_ALEN);
	KUNIT_EXPECT_TRUE(test, rec->rejoined);
	KUNIT_EXPECT_FALSE(test, rec->refused);
	KUNIT_EXPECT_FALSE(test, rec->verifying);
	KUNIT_EXPECT_FALSE(test, rec->contested);

	/* Nor with allow_gw_hwaddr_change. */
	arp_kt_verified(rec, 0, ARP_CLAIMANT_ANSWERS);
	rec->contested = true;
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &change, ETH_ALEN, claimant),
			ARP_GW_CONTESTED);
	KUNIT_EXPECT_MEMEQ(test, rec->protected_hwaddr, arp_kt_p, ETH_ALEN);

	/* The rejoin left standing takes a single claimant next time. */
	arp_kt_verified(rec, 0, ARP_CLAIMANT_ANSWERS);
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &keep, ETH_ALEN, claimant),
			ARP_GW_MOVED);
	KUNIT_EXPECT_MEMEQ(test, rec->protected_hwaddr, arp_kt_c, ETH_ALEN);

	/* With the protected address alive the contest changes nothing. */
	memcpy(rec->protected_hwaddr, arp_kt_p, ETH_ALEN);
	arp_kt_verified(rec, ARP_PROTECTED_ANSWERS, ARP_CLAIMANT_ANSWERS);
	rec->contested = true;
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &strict, ETH_ALEN, claimant),
			ARP_GW_ATTACKER);

	/* A claimant that never proved itself is still just not proven. */
	arp_kt_verified(rec, 0, ARP_CLAIMANT_ANSWERS - 1);
	rec->contested = true;
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &keep, ETH_ALEN, claimant),
			ARP_GW_NOT_PROVEN);
	KUNIT_EXPECT_TRUE(test, rec->refused);
}

static void arp_kt_unprobed(struct kunit *test)
{
	struct arp_gw_cfg change = { .allow_change = 1, .allow_multi = 1 };
	struct arp_gw_rec *rec = arp_kt_rec(test);
	unsigned char claimant[MAX_ADDR_LEN];

	/* The protected address missed a probe and stayed silent. */
	arp_kt_verified(rec, 0, ARP_CLAIMANT_ANSWERS);
	rec->protected_unsent = true;
	rec->rejoined = true;
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &change, ETH_ALEN, claimant),
			ARP_GW_UNPROBED);
	KUNIT_EXPECT_MEMEQ(test, claimant, arp_kt_c, ETH_ALEN);
	KUNIT_EXPECT_MEMEQ(test, rec->protected_hwaddr, arp_kt_p, ETH_ALEN);
	KUNIT_EXPECT_FALSE(test, rec->refused);
	KUNIT_EXPECT_TRUE(test, rec->rejoined);
	KUNIT_EXPECT_FALSE(test, rec->verifying);
	KUNIT_EXPECT_FALSE(test, rec->protected_unsent);

	/* The claimant missed one and answered too seldom: not refused. */
	arp_kt_verified(rec, 0, ARP_CLAIMANT_ANSWERS - 1);
	rec->claimant_unsent = true;
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &change, ETH_ALEN, claimant),
			ARP_GW_UNPROBED);
	KUNIT_EXPECT_FALSE(test, rec->refused);
	KUNIT_EXPECT_FALSE(test, rec->claimant_unsent);

	/* Every probe to the claimant went out, so its silence is its own. */
	arp_kt_verified(rec, 0, ARP_CLAIMANT_ANSWERS - 1);
	rec->protected_unsent = true;
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &change, ETH_ALEN, claimant),
			ARP_GW_NOT_PROVEN);
	KUNIT_EXPECT_TRUE(test, rec->refused);

	/* Both sides answered: a missed probe takes nothing from that. */
	rec->refused = false;
	arp_kt_verified(rec, ARP_PROTECTED_ANSWERS, ARP_CLAIMANT_ANSWERS);
	rec->protected_unsent = true;
	rec->claimant_unsent = true;
	KUNIT_EXPECT_EQ(test, __arp_gw_judge(rec, &change, ETH_ALEN, claimant),
			ARP_GW_COGATEWAY);
	KUNIT_EXPECT_MEMEQ(test, rec->protected_hwaddr, arp_kt_p, ETH_ALEN);
}

static void arp_kt_ports(struct kunit *test)
{
	struct arp_gw_rec *rec = arp_kt_rec(test);
	unsigned char port[ETH_ALEN] = { 0x02, 0, 0, 0, 0x20, 0 };
	int i;

	for (i = 0; i < ARP_GW_ALT_MACS; i++) {
		port[5] = i;
		KUNIT_EXPECT_TRUE(test, __arp_gw_alt_store(rec, port, ETH_ALEN));
	}
	/* Storing one already there is no new port. */
	KUNIT_EXPECT_TRUE(test, __arp_gw_alt_store(rec, port, ETH_ALEN));
	port[5] = ARP_GW_ALT_MACS;
	KUNIT_EXPECT_FALSE(test, __arp_gw_alt_store(rec, port, ETH_ALEN));

	port[5] = 3;
	__arp_gw_alt_remove(rec, port, ETH_ALEN);
	KUNIT_EXPECT_EQ(test, rec->alt_count, ARP_GW_ALT_MACS - 1);
	KUNIT_EXPECT_FALSE(test, __arp_gw_alt_match(rec, port, ETH_ALEN));
	port[5] = ARP_GW_ALT_MACS - 1;
	KUNIT_EXPECT_TRUE(test, __arp_gw_alt_match(rec, port, ETH_ALEN));
	port[5] = 4;	/* the next one moved up into the gap */
	KUNIT_EXPECT_MEMEQ(test, rec->alt_hwaddr[3], port, ETH_ALEN);

	__arp_gw_alts_clear(rec);
	KUNIT_EXPECT_EQ(test, rec->alt_count, 0);
	KUNIT_EXPECT_FALSE(test, __arp_gw_alt_match(rec, port, ETH_ALEN));
}

static void arp_kt_asked(struct kunit *test)
{
	struct arp_gw_rec *rec = arp_kt_rec(test);

	KUNIT_EXPECT_FALSE(test, __arp_gw_asked_for(rec, arp_kt_c, ETH_ALEN));

	/* Asked arp_kt_c alone: only arp_kt_c's answer was asked for. */
	rec->asked_one_at = arp_stamp();
	memcpy(rec->asked_one_hwaddr, arp_kt_c, ETH_ALEN);
	KUNIT_EXPECT_TRUE(test, __arp_gw_asked_for(rec, arp_kt_c, ETH_ALEN));
	KUNIT_EXPECT_FALSE(test, __arp_gw_asked_for(rec, arp_kt_p, ETH_ALEN));

	/* Asked the whole link: anybody's answer was. */
	rec->asked_at = arp_stamp();
	KUNIT_EXPECT_TRUE(test, __arp_gw_asked_for(rec, arp_kt_p, ETH_ALEN));

	/* An answer later than the window, but within a longer one. */
	rec->asked_one_at = 0;
	rec->asked_at = jiffies - ARP_PROBE_WINDOW - 1;
	KUNIT_EXPECT_FALSE(test, __arp_gw_asked_for(rec, arp_kt_p, ETH_ALEN));
	KUNIT_EXPECT_TRUE(test, __arp_gw_asked_within(rec, arp_kt_p, ETH_ALEN,
						      HZ));
}

static void arp_kt_station(struct kunit *test)
{
	struct net_device *dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	static const unsigned char zero[ETH_ALEN];
	static const unsigned char mcast[ETH_ALEN] = { 0x01, 0, 0x5e, 0, 0, 1 };
	static const unsigned char bcast[ETH_ALEN] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

	KUNIT_ASSERT_NOT_NULL(test, dev);
	dev->type = ARPHRD_ETHER;
	dev->addr_len = ETH_ALEN;

	KUNIT_EXPECT_TRUE(test, arp_gw_station_addr(dev, arp_kt_p));
	KUNIT_EXPECT_FALSE(test, arp_gw_station_addr(dev, zero));
	KUNIT_EXPECT_FALSE(test, arp_gw_station_addr(dev, mcast));
	KUNIT_EXPECT_FALSE(test, arp_gw_station_addr(dev, bcast));
}

static void arp_kt_names(struct kunit *test)
{
	enum arp_gw_verdict v;

	for (v = ARP_GW_NOTHING; v <= ARP_GW_UNPROTECTED; v++) {
		const char *name = arp_gw_verdict_name(v);

		KUNIT_EXPECT_NOT_NULL(test, name);
		KUNIT_EXPECT_STRNEQ(test, name, "UNKNOWN");
	}
}

static struct kunit_case arp_project_cases[] = {
	KUNIT_CASE(arp_kt_times),
	KUNIT_CASE(arp_kt_sync_wait),
	KUNIT_CASE(arp_kt_sync_gap),
	KUNIT_CASE(arp_kt_not_proven),
	KUNIT_CASE(arp_kt_both_answer),
	KUNIT_CASE(arp_kt_protected_silent),
	KUNIT_CASE(arp_kt_contested),
	KUNIT_CASE(arp_kt_unprobed),
	KUNIT_CASE(arp_kt_ports),
	KUNIT_CASE(arp_kt_asked),
	KUNIT_CASE(arp_kt_station),
	KUNIT_CASE(arp_kt_names),
	{}
};

static struct kunit_suite arp_project_suite = {
	.name = "arp_project",
	.test_cases = arp_project_cases,
};

kunit_test_suite(arp_project_suite);
