/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PTS_ENTRY_H
#define _LINUX_PTS_ENTRY_H

#include <linux/init.h>
#include <linux/types.h>

/* Separate namespaces: function 1 in PTSmon need not mean function 1 in PTSmgr. */
enum pts_entry_domain_id {
	PTS_ENTRY_MONITOR,
	PTS_ENTRY_MANAGER,
	PTS_ENTRY_DOMAIN_COUNT,
};

/* Shared monitor ABI. Keep existing numbers stable and zero reserved. */
enum pts_monitor_function {
	PTS_MON_PT_ALLOC = 1,
	PTS_MON_PT_FREE = 2,
	PTS_MON_SET_PTE = 3,
	PTS_MON_SET_PMD = 4,
	PTS_MON_SET_PUD = 5,
	PTS_MON_WRITE_ROOT = 6,
	PTS_MON_PTE_GET_CLEAR = 7,
	PTS_MON_SET_PTES = 8,
	PTS_MON_MIRROR_VA = 9,
	PTS_MON_READ_ARRAY = 10,
	PTS_MON_COPY_ROOT = 11,
	PTS_MON_COPY_PTE_BATCH = 12,
	PTS_MON_ZAP_PTE_BATCH = 13,
	PTS_MON_OWNER_REGISTER = 14,
	PTS_MON_OWNER_UNREGISTER = 15,
};

#define PTS_ENTRY_MAX_FUNCTIONS 32
typedef void (*pts_entry_fn)(void);

struct pts_entry_spec {
	unsigned long number;
	pts_entry_fn entry;
};

struct pts_entry_domain {
	unsigned long pt_index;
	u64 pt_address; /* Physical root address without architecture tags or flags. */
	bool registered;
	/* Zero is reserved; holes are rejected, never treated as addresses. */
	pts_entry_fn entries[PTS_ENTRY_MAX_FUNCTIONS + 1];
};

struct pts_entry_store {
	struct pts_entry_domain domains[PTS_ENTRY_DOMAIN_COUNT];
};

/*
 * Monitor/manager-side primitives, not an untrusted registration interface.
 * The owner must protect the store and handler code and serialize mutation
 * against lookup/execution. Populate at trusted boot; for removal, quiesce
 * calls and unregister before freeing/reusing the PT-list slot.
 * C implementations require an already trusted stack.
 */
int pts_entry_register(struct pts_entry_store *store,
		       enum pts_entry_domain_id role, unsigned long pt_index,
		       u64 pt_address, const struct pts_entry_spec *specs,
		       size_t count);
int pts_entry_unregister(struct pts_entry_store *store,
			 enum pts_entry_domain_id role, unsigned long pt_index,
			 u64 pt_address);
/* Only use PT index/address re-established by the gate after validation. */
int pts_entry_resolve(const struct pts_entry_store *store,
		      unsigned long validated_index, u64 validated_address,
		      unsigned long function_number, pts_entry_fn *entry);

/* Append existing file-local handlers to a trusted boot catalogue. */
int __init pts_mm_entry_specs(struct pts_entry_spec *specs, size_t capacity);
int __init pts_owner_entry_specs(struct pts_entry_spec *specs, size_t capacity);

#endif
