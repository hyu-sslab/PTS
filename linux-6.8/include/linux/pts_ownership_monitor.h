/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PTS_OWNERSHIP_MONITOR_H
#define _LINUX_PTS_OWNERSHIP_MONITOR_H

#include <linux/init.h>
#include <linux/pts_ownership.h>
#include <linux/spinlock_types.h>

struct pts_owned_pfn {
	unsigned long pfn;
	u32 owner_id;
	const void *root;
};

struct pts_owner_store {
	raw_spinlock_t lock;
	struct pts_owned_pfn *entries;
	size_t capacity;
	size_t count;
	u32 last_owner;
	/*
	 * Called in PTSmon with the writer lock held. Resolve a leaf in the
	 * candidate root, then check all other aliases of the resulting PFN.
	 * Use the monitor's authenticated table inventory. The resolver accepts
	 * only pinned RAM. Alias validation has no side effects.
	 */
	int (*resolve)(void *root, unsigned long va, unsigned long *pfn);
	int (*validate_aliases)(void *root, unsigned long pfn);
	int (*validate_release)(void *root, u32 owner_id);
	bool (*in_monitor)(void);
	/* Return owner 0 unless all roots reaching the slot share one owner. */
	int (*slot_owner)(const void *slot, unsigned int level, u32 *owner_id);
	int (*child_table)(u64 descriptor, unsigned int level,
			   const u64 **entries, unsigned int *nr,
			   unsigned int *child_level);
};

/*
 * Publish only during monitor boot, before live page-table writers, after
 * establishing monitor-only writes to the store, its entries and controlled
 * PT pages. All candidate root aliases and live writers must be mediated.
 */
int __init pts_owner_install_monitor(struct pts_owner_store *store);

/* The caller holds the store lock except in the standalone KUnit model. */
int pts_owner_claim_ranges(struct pts_owner_store *store, void *root,
			   const struct pts_owner_range *ranges,
			   size_t nr_ranges, u32 *owner_id);
int pts_owner_check_pfns(const struct pts_owner_store *store,
			 unsigned long start, unsigned long nr, u32 owner_id);
void pts_owner_drop_claims(struct pts_owner_store *store, u32 owner_id);

#endif /* _LINUX_PTS_OWNERSHIP_MONITOR_H */
