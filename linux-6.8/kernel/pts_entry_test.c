// SPDX-License-Identifier: GPL-2.0
#include <kunit/test.h>
#include <linux/errno.h>
#include <linux/pts_entry.h>
#if defined(CONFIG_ARM64) || defined(CONFIG_X86_64)
#include <asm/page.h>
#include <asm/pts_entry.h>
#endif

static void handler_a(void) { }
static void handler_b(void) { }

static void pts_entry_namespaces(struct kunit *test)
{
	struct pts_entry_store store = {};
	const struct pts_entry_spec mon[] = {{ 1, handler_a }, { 3, handler_b }};
	const struct pts_entry_spec mgr[] = {{ 1, handler_b }};
	pts_entry_fn entry = NULL;

	KUNIT_ASSERT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MONITOR,
		17, 0x1000, mon, ARRAY_SIZE(mon)), 0);
	KUNIT_ASSERT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MANAGER,
		19, 0x2000, mgr, ARRAY_SIZE(mgr)), 0);
	KUNIT_ASSERT_EQ(test, pts_entry_resolve(&store, 17, 0x1000, 1, &entry), 0);
	KUNIT_EXPECT_TRUE(test, entry == handler_a);
	KUNIT_ASSERT_EQ(test, pts_entry_resolve(&store, 19, 0x2000, 1, &entry), 0);
	KUNIT_EXPECT_TRUE(test, entry == handler_b);
	KUNIT_ASSERT_EQ(test, pts_entry_resolve(&store, 17, 0x1000, 3, &entry), 0);
	KUNIT_EXPECT_TRUE(test, entry == handler_b);
	KUNIT_EXPECT_EQ(test, pts_entry_resolve(&store, 19, 0x2000, 3, &entry), -ENOENT);
	KUNIT_EXPECT_TRUE(test, entry == NULL);
}

static void pts_entry_invalid_numbers(struct kunit *test)
{
	struct pts_entry_store store = {};
	const struct pts_entry_spec specs[] = {{ 1, handler_a }};
	unsigned long numbers[] = { 0, 2, PTS_ENTRY_MAX_FUNCTIONS + 1,
		~0UL, (unsigned long)handler_a,
#if BITS_PER_LONG > 32
		(1UL << 32) | 1,
#endif
	};
	pts_entry_fn entry;
	unsigned int i;

	KUNIT_ASSERT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MONITOR,
		17, 0x1000, specs, ARRAY_SIZE(specs)), 0);
	for (i = 0; i < ARRAY_SIZE(numbers); i++) {
		entry = handler_b;
		KUNIT_EXPECT_LT(test, pts_entry_resolve(&store, 17, 0x1000,
			numbers[i], &entry), 0);
		KUNIT_EXPECT_TRUE(test, entry == NULL);
	}
}

static void pts_entry_wrong_root(struct kunit *test)
{
	struct pts_entry_store store = {};
	const struct pts_entry_spec specs[] = {{ 1, handler_a }};
	pts_entry_fn entry = handler_b;

	KUNIT_ASSERT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MONITOR,
		17, 0x1000, specs, ARRAY_SIZE(specs)), 0);
	KUNIT_EXPECT_EQ(test, pts_entry_resolve(&store, 18, 0x1000, 1, &entry), -ENOENT);
	KUNIT_EXPECT_TRUE(test, entry == NULL);
	entry = handler_b;
	KUNIT_EXPECT_EQ(test, pts_entry_resolve(&store, 17, 0x2000, 1, &entry), -ESTALE);
	KUNIT_EXPECT_TRUE(test, entry == NULL);
}

static void pts_entry_registration_atomic(struct kunit *test)
{
	struct pts_entry_store store = {};
	struct pts_entry_spec specs[] = {{ 1, handler_a }, { 1, handler_b }};

	KUNIT_EXPECT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MONITOR,
		17, 0x1000, specs, ARRAY_SIZE(specs)), -EEXIST);
	KUNIT_EXPECT_FALSE(test, store.domains[PTS_ENTRY_MONITOR].registered);
	KUNIT_EXPECT_TRUE(test, store.domains[PTS_ENTRY_MONITOR].entries[1] == NULL);
	specs[1].number = PTS_ENTRY_MAX_FUNCTIONS + 1;
	KUNIT_EXPECT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MONITOR,
		17, 0x1000, specs, ARRAY_SIZE(specs)), -EINVAL);
	KUNIT_EXPECT_FALSE(test, store.domains[PTS_ENTRY_MONITOR].registered);
	specs[1].number = 2;
	specs[1].entry = NULL;
	KUNIT_EXPECT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MONITOR,
		17, 0x1000, specs, ARRAY_SIZE(specs)), -EINVAL);
	KUNIT_EXPECT_FALSE(test, store.domains[PTS_ENTRY_MONITOR].registered);
}

static void pts_entry_binding_unique(struct kunit *test)
{
	struct pts_entry_store store = {};
	const struct pts_entry_spec specs[] = {{ 1, handler_a }};

	KUNIT_ASSERT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MONITOR,
		17, 0x1000, specs, 1), 0);
	KUNIT_EXPECT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MONITOR,
		18, 0x2000, specs, 1), -EEXIST);
	KUNIT_EXPECT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MANAGER,
		17, 0x2000, specs, 1), -EEXIST);
	KUNIT_EXPECT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MANAGER,
		18, 0x1000, specs, 1), -EEXIST);
	KUNIT_EXPECT_FALSE(test, store.domains[PTS_ENTRY_MANAGER].registered);
}

static void pts_entry_release_reuse(struct kunit *test)
{
	struct pts_entry_store store = {};
	struct pts_entry_spec spec = { 1, handler_a };
	pts_entry_fn entry;

	KUNIT_ASSERT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MONITOR,
		17, 0x1000, &spec, 1), 0);
	/* Registration copies values; changing the request cannot alter entries. */
	spec.entry = handler_b;
	KUNIT_ASSERT_EQ(test, pts_entry_resolve(&store, 17, 0x1000, 1, &entry), 0);
	KUNIT_EXPECT_TRUE(test, entry == handler_a);
	KUNIT_EXPECT_EQ(test, pts_entry_unregister(&store, PTS_ENTRY_MONITOR,
		17, 0x2000), -ENOENT);
	KUNIT_ASSERT_EQ(test, pts_entry_unregister(&store, PTS_ENTRY_MONITOR,
		17, 0x1000), 0);
	KUNIT_EXPECT_EQ(test, pts_entry_resolve(&store, 17, 0x1000, 1, &entry), -ENOENT);
	KUNIT_ASSERT_EQ(test, pts_entry_register(&store, PTS_ENTRY_MONITOR,
		17, 0x2000, &spec, 1), 0);
	KUNIT_EXPECT_EQ(test, pts_entry_resolve(&store, 17, 0x1000, 1, &entry), -ESTALE);
	KUNIT_ASSERT_EQ(test, pts_entry_resolve(&store, 17, 0x2000, 1, &entry), 0);
	KUNIT_EXPECT_TRUE(test, entry == handler_b);
}

static void pts_entry_bad_arguments(struct kunit *test)
{
	struct pts_entry_store store = {};
	struct pts_entry_spec spec = { 1, handler_a };
	pts_entry_fn entry = handler_b;

	KUNIT_EXPECT_EQ(test, pts_entry_register(&store, -1, 17, 0x1000, &spec, 1), -EINVAL);
	KUNIT_EXPECT_EQ(test, pts_entry_register(&store, 0, 0, 0x1000, &spec, 1), -EINVAL);
	KUNIT_EXPECT_EQ(test, pts_entry_register(&store, 0, 17, 0, &spec, 1), -EINVAL);
	KUNIT_EXPECT_EQ(test, pts_entry_register(&store, 0, 17, 0x1000, &spec, 0), -EINVAL);
	KUNIT_EXPECT_EQ(test, pts_entry_resolve(NULL, 17, 0x1000, 1, &entry), -EINVAL);
	KUNIT_EXPECT_TRUE(test, entry == NULL);
	KUNIT_EXPECT_EQ(test, pts_entry_resolve(&store, 17, 0x1000, 1, NULL), -EINVAL);
	KUNIT_EXPECT_EQ(test, pts_entry_unregister(&store, -1, 17, 0x1000), -EINVAL);
}

#if defined(CONFIG_ARM64) || defined(CONFIG_X86_64)
static void pts_entry_live_table_uninstalled(struct kunit *test)
{
	pts_entry_fn entry = handler_a;
	int ret;

	/* Do not initialize, change or invoke any live monitor handler. */
#ifdef CONFIG_ARM64
	ret = pts_arm64_entry_resolve(17, PAGE_SIZE, PTS_MON_PT_ALLOC, &entry);
#else
	ret = pts_x86_entry_resolve(17, PAGE_SIZE, PTS_MON_PT_ALLOC, &entry);
#endif
	KUNIT_EXPECT_EQ(test, ret, -ENOENT);
	KUNIT_EXPECT_TRUE(test, entry == NULL);
}
#endif

static struct kunit_case pts_entry_cases[] = {
	KUNIT_CASE(pts_entry_namespaces),
	KUNIT_CASE(pts_entry_invalid_numbers),
	KUNIT_CASE(pts_entry_wrong_root),
	KUNIT_CASE(pts_entry_registration_atomic),
	KUNIT_CASE(pts_entry_binding_unique),
	KUNIT_CASE(pts_entry_release_reuse),
	KUNIT_CASE(pts_entry_bad_arguments),
#if defined(CONFIG_ARM64) || defined(CONFIG_X86_64)
	KUNIT_CASE(pts_entry_live_table_uninstalled),
#endif
	{}
};

static struct kunit_suite pts_entry_suite = {
	.name = "pts-shielded-entry",
	.test_cases = pts_entry_cases,
};
kunit_test_suite(pts_entry_suite);
MODULE_LICENSE("GPL");
