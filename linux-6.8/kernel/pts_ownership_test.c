// SPDX-License-Identifier: GPL-2.0
#include <kunit/test.h>
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/pts_ownership_monitor.h>

/* Synthetic roots model physical aliases without modifying live mappings. */
struct pts_test_root {
	unsigned long base;
	unsigned long pfns[2];
	unsigned long conflicting_alias;
};

static int pts_test_resolve(void *root, unsigned long va, unsigned long *pfn)
{
	struct pts_test_root *test_root = root;
	unsigned long index;

	if (va < test_root->base)
		return -ENOENT;
	index = (va - test_root->base) >> PAGE_SHIFT;
	if (index >= ARRAY_SIZE(test_root->pfns))
		return -ENOENT;
	*pfn = test_root->pfns[index];
	return 0;
}

static int pts_test_aliases(void *root, unsigned long pfn)
{
	struct pts_test_root *test_root = root;

	return pfn == test_root->conflicting_alias ? -EACCES : 0;
}

static void pts_test_init_store(struct pts_owner_store *store,
				struct pts_owned_pfn *entries, size_t capacity)
{
	*store = (struct pts_owner_store) {
		.entries = entries,
		.capacity = capacity,
		.resolve = pts_test_resolve,
		.validate_aliases = pts_test_aliases,
	};
}

static void pts_test_register_alias(struct kunit *test)
{
	struct pts_test_root a = { .base = PAGE_SIZE, .pfns = { 17 } };
	struct pts_test_root b = { .base = 8 * PAGE_SIZE, .pfns = { 17 } };
	struct pts_owner_range range_a = { a.base, a.base + PAGE_SIZE };
	struct pts_owner_range range_b = { b.base, b.base + PAGE_SIZE };
	struct pts_owned_pfn entries[2];
	struct pts_owner_store store;
	u32 owner_a, owner_b = 0;

	pts_test_init_store(&store, entries, ARRAY_SIZE(entries));
	KUNIT_ASSERT_EQ(test, pts_owner_claim_ranges(&store, &a, &range_a, 1,
						    &owner_a), 0);
	KUNIT_EXPECT_EQ(test, pts_owner_claim_ranges(&store, &b, &range_b, 1,
						    &owner_b), -EEXIST);
	KUNIT_EXPECT_EQ(test, owner_b, 0U);
	KUNIT_EXPECT_EQ(test, store.count, 1UL);
	KUNIT_EXPECT_EQ(test, entries[0].owner_id, owner_a);
}

static void pts_test_later_mapping(struct kunit *test)
{
	/* One owned PFN inside a 512-page mapping window. */
	struct pts_test_root a = { .base = PAGE_SIZE, .pfns = { 513 } };
	struct pts_owner_range range = { a.base, a.base + PAGE_SIZE };
	struct pts_owned_pfn entries[2];
	struct pts_owner_store store;
	u32 owner_a;

	pts_test_init_store(&store, entries, ARRAY_SIZE(entries));
	KUNIT_ASSERT_EQ(test, pts_owner_claim_ranges(&store, &a, &range, 1,
						    &owner_a), 0);
	KUNIT_EXPECT_EQ(test, pts_owner_check_pfns(&store, 513, 1, 0), -EACCES);
	KUNIT_EXPECT_EQ(test, pts_owner_check_pfns(&store, 512, 512, 0),
			-EACCES);
	KUNIT_EXPECT_EQ(test, pts_owner_check_pfns(&store, 513, 1, owner_a), 0);
	KUNIT_EXPECT_EQ(test, pts_owner_check_pfns(&store, 1024, 512, 0), 0);
}

static void pts_test_registration_rollback(struct kunit *test)
{
	struct pts_test_root a = {
		.base = PAGE_SIZE, .pfns = { 17, 2001 }, .conflicting_alias = 2001,
	};
	struct pts_owner_range range = { a.base, a.base + 2 * PAGE_SIZE };
	struct pts_owned_pfn entries[2];
	struct pts_owner_store store;
	u32 id = 0;

	pts_test_init_store(&store, entries, ARRAY_SIZE(entries));
	KUNIT_EXPECT_EQ(test, pts_owner_claim_ranges(&store, &a, &range, 1,
						    &id), -EACCES);
	KUNIT_EXPECT_EQ(test, id, 0U);
	KUNIT_EXPECT_EQ(test, store.count, 0UL);
	KUNIT_EXPECT_EQ(test, pts_owner_check_pfns(&store, 17, 1, 0), 0);
}

static void pts_test_release_and_register(struct kunit *test)
{
	struct pts_test_root a = { .base = PAGE_SIZE, .pfns = { 17 } };
	struct pts_test_root b = { .base = 8 * PAGE_SIZE, .pfns = { 17 } };
	struct pts_owner_range range_a = { a.base, a.base + PAGE_SIZE };
	struct pts_owner_range range_b = { b.base, b.base + PAGE_SIZE };
	struct pts_owned_pfn entries[2];
	struct pts_owner_store store;
	u32 owner_a, owner_b;

	pts_test_init_store(&store, entries, ARRAY_SIZE(entries));
	KUNIT_ASSERT_EQ(test, pts_owner_claim_ranges(&store, &a, &range_a, 1,
						    &owner_a), 0);
	pts_owner_drop_claims(&store, owner_a);
	KUNIT_EXPECT_EQ(test, pts_owner_check_pfns(&store, 17, 1, 0), 0);
	KUNIT_ASSERT_EQ(test, pts_owner_claim_ranges(&store, &b, &range_b, 1,
						    &owner_b), 0);
	KUNIT_EXPECT_NE(test, owner_a, owner_b);
	KUNIT_EXPECT_EQ(test, entries[0].owner_id, owner_b);
}

static struct kunit_case pts_owner_cases[] = {
	KUNIT_CASE(pts_test_register_alias),
	KUNIT_CASE(pts_test_later_mapping),
	KUNIT_CASE(pts_test_registration_rollback),
	KUNIT_CASE(pts_test_release_and_register),
	{}
};

static struct kunit_suite pts_owner_suite = {
	.name = "pts-physical-page-ownership",
	.test_cases = pts_owner_cases,
};
kunit_test_suite(pts_owner_suite);
