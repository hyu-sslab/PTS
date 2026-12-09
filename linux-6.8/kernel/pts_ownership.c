// SPDX-License-Identifier: GPL-2.0
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/pts_entry.h>
#include <linux/pts_ownership_monitor.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <asm/pts.h>

enum pts_owner_policy {
	PTS_OWNER_LEGACY,
	PTS_OWNER_PRIVATE,
};

/* The loader policy and monitor store are tracked separately. */
static enum pts_owner_policy pts_initial_policy __ro_after_init =
	PTS_OWNER_LEGACY;
static struct pts_owner_store *pts_monitor_store __ro_after_init;

bool pts_owner_enabled(enum pts_owner_kind kind)
{
	return (kind == PTS_OWNER_LKM || kind == PTS_OWNER_BPF) &&
		READ_ONCE(pts_initial_policy) == PTS_OWNER_PRIVATE;
}

bool pts_owner_checking(void)
{
	/* Published before the first claim and retained for the boot lifetime. */
	return smp_load_acquire(&pts_monitor_store) != NULL;
}
EXPORT_SYMBOL_GPL(pts_owner_checking);

int __init pts_owner_install_monitor(struct pts_owner_store *store)
{
	if (!pts_owner_enabled(PTS_OWNER_LKM) || !store || !store->entries ||
	    !store->capacity || !store->resolve || !store->validate_aliases ||
	    !store->validate_release || !store->in_monitor ||
	    !store->slot_owner || !store->child_table)
		return -EINVAL;
	if (pts_monitor_store)
		return -EBUSY;

	raw_spin_lock_init(&store->lock);
	store->count = 0;
	store->last_owner = 0;
	/* Publish the initialized store to pts_owner_checking() readers. */
	smp_store_release(&pts_monitor_store, store);
	return 0;
}

static size_t pts_owner_lower_bound(const struct pts_owner_store *store,
				     unsigned long pfn)
{
	size_t low = 0, high = store->count;

	while (low < high) {
		size_t mid = low + (high - low) / 2;

		if (store->entries[mid].pfn < pfn)
			low = mid + 1;
		else
			high = mid;
	}
	return low;
}

int pts_owner_check_pfns(const struct pts_owner_store *store,
			 unsigned long start, unsigned long nr, u32 owner_id)
{
	unsigned long last;
	size_t i;

	if (!nr || check_add_overflow(start, nr - 1, &last))
		return -EINVAL;
	for (i = pts_owner_lower_bound(store, start); i < store->count; i++) {
		const struct pts_owned_pfn *entry = &store->entries[i];

		if (entry->pfn > last)
			break;
		if (entry->owner_id != owner_id)
			return -EACCES;
	}
	return 0;
}

void pts_owner_drop_claims(struct pts_owner_store *store, u32 owner_id)
{
	size_t src, dst = 0;

	for (src = 0; src < store->count; src++)
		if (store->entries[src].owner_id != owner_id)
			store->entries[dst++] = store->entries[src];
	store->count = dst;
}

static int pts_owner_claim_pfn(struct pts_owner_store *store, void *root,
			       unsigned long pfn, u32 owner_id)
{
	size_t pos = pts_owner_lower_bound(store, pfn);
	int ret;

	if (pos < store->count && store->entries[pos].pfn == pfn)
		return store->entries[pos].owner_id == owner_id ? 0 : -EEXIST;
	if (store->count == store->capacity)
		return -ENOSPC;
	ret = store->validate_aliases(root, pfn);
	if (ret)
		return ret;

	memmove(&store->entries[pos + 1], &store->entries[pos],
		(store->count - pos) * sizeof(*store->entries));
	store->entries[pos].pfn = pfn;
	store->entries[pos].owner_id = owner_id;
	store->entries[pos].root = root;
	store->count++;
	return 0;
}

int pts_owner_claim_ranges(struct pts_owner_store *store, void *root,
			   const struct pts_owner_range *ranges,
			   size_t nr_ranges, u32 *owner_id)
{
	u32 id;
	size_t i;
	int ret;

	if (!root || !ranges || !nr_ranges || !owner_id)
		return -EINVAL;
	for (i = 0; i < store->count; i++)
		if (store->entries[i].root == root)
			return -EEXIST;
	if (check_add_overflow(store->last_owner, 1U, &id))
		return -ENOSPC;

	for (i = 0; i < nr_ranges; i++) {
		unsigned long va = ranges[i].start;
		unsigned long end = ranges[i].end;

		if (!PAGE_ALIGNED(va) || !PAGE_ALIGNED(end) || va >= end) {
			ret = -EINVAL;
			goto rollback;
		}
		for (; va < end; va += PAGE_SIZE) {
			unsigned long pfn;

			ret = store->resolve(root, va, &pfn);
			if (ret)
				goto rollback;
			ret = pts_owner_claim_pfn(store, root, pfn, id);
			if (ret)
				goto rollback;
		}
	}
	store->last_owner = id;
	*owner_id = id;
	return 0;

rollback:
	pts_owner_drop_claims(store, id);
	return ret;
}

/* Requests come from the LKM/BPF loaders and are bounded before entry. */
#define PTS_OWNER_MAX_RANGES 8

struct pts_owner_request {
	void *root;
	size_t nr_ranges;
	struct pts_owner_range ranges[PTS_OWNER_MAX_RANGES];
};

static unsigned long pts_owner_register_monitor(unsigned long request_arg,
						 unsigned long unused2,
						 unsigned long unused3,
						 unsigned long unused4,
						 unsigned long unused5,
						 unsigned long unused6)
{
	struct pts_owner_request request;
	struct pts_owner_store *store = pts_monitor_store;
	u32 owner_id;
	unsigned long flags;
	int ret;

	if (!store)
		return -EOPNOTSUPP;
	if (!store->in_monitor())
		return -EACCES;
	/* The monitor gate must authenticate and pin the request memory. */
	memcpy(&request, (void *)request_arg, sizeof(request));
	if (request.nr_ranges > ARRAY_SIZE(request.ranges))
		return -EINVAL;

	raw_spin_lock_irqsave(&store->lock, flags);
	ret = pts_owner_claim_ranges(store, request.root, request.ranges,
				     request.nr_ranges, &owner_id);
	raw_spin_unlock_irqrestore(&store->lock, flags);

	return ret ? (long)ret : (unsigned long)owner_id;
}

static unsigned long pts_owner_unregister_monitor(unsigned long root,
						   unsigned long owner_id,
						   unsigned long unused3,
						   unsigned long unused4,
						   unsigned long unused5,
						   unsigned long unused6)
{
	struct pts_owner_store *store = pts_monitor_store;
	unsigned long flags;
	size_t i;
	int ret;

	if (!store)
		return -EOPNOTSUPP;
	if (!store->in_monitor())
		return -EACCES;
	raw_spin_lock_irqsave(&store->lock, flags);
	ret = -ENOENT;
	for (i = 0; i < store->count; i++) {
		if (store->entries[i].owner_id != owner_id ||
		    store->entries[i].root != (void *)root)
			continue;
		ret = store->validate_release((void *)root, owner_id);
		if (!ret)
			pts_owner_drop_claims(store, owner_id);
		break;
	}
	raw_spin_unlock_irqrestore(&store->lock, flags);
	return ret;
}

static long pts_owner_monitor_call(void (*fn)(void), const unsigned long *args,
				    unsigned int nr)
{
	long ret;

	/* Ownership operations enter the monitor through the callback gate. */
	preempt_disable();
	ret = pts_call_common(monitor_pgd_index, fn, args, nr,
			      this_cpu_read(pts_monitor_sp));
	preempt_enable();
	return ret;
}

int pts_owner_register(void *root, const struct pts_owner_range *ranges,
		       size_t nr_ranges, u32 *owner_id)
{
	struct pts_owner_request request = { .root = root, .nr_ranges = nr_ranges };
	const unsigned long args[] = { (unsigned long)&request };
	long ret;

	if (!pts_owner_enabled(PTS_OWNER_LKM) || !root || !ranges || !nr_ranges ||
	    nr_ranges > ARRAY_SIZE(request.ranges) || !owner_id)
		return -EINVAL;
	ret = pts_owner_prepare_arch();
	if (ret)
		return ret;
	if (!pts_monitor_store)
		return -EOPNOTSUPP;

	memcpy(request.ranges, ranges, nr_ranges * sizeof(*ranges));
	ret = pts_owner_monitor_call((void (*)(void))pts_owner_register_monitor,
				     args, ARRAY_SIZE(args));
	if (ret < 0)
		return ret;
	*owner_id = (u32)ret;
	return 0;
}

void pts_owner_unregister(void *root, u32 owner_id)
{
	const unsigned long args[] = { (unsigned long)root, owner_id };

	if (owner_id &&
	    pts_owner_monitor_call((void (*)(void))pts_owner_unregister_monitor,
				   args, ARRAY_SIZE(args)))
		panic("PTS: could not retire physical page ownership");
}

static int pts_owner_validate_descriptor(const struct pts_owner_store *store,
					  u64 descriptor, unsigned int level,
					  u32 owner_id)
{
	pte_t pte = __pte(descriptor);
	pmd_t pmd = __pmd(descriptor);
	pud_t pud = __pud(descriptor);
	const u64 *entries;
	unsigned int nr, child_level, i;
	int ret;

	if (!store->count || !descriptor)
		return 0;

	switch (level) {
	case PTS_OWNER_PTE:
		if (!pte_present(pte))
			return 0;
		return pts_owner_check_pfns(store, pte_pfn(pte), 1, owner_id);
	case PTS_OWNER_PMD:
		if (!pmd_present(pmd))
			return 0;
		if (pmd_leaf(pmd))
			return pts_owner_check_pfns(store, pmd_pfn(pmd),
						    PMD_SIZE >> PAGE_SHIFT, owner_id);
		break;
	case PTS_OWNER_PUD:
		if (!pud_present(pud))
			return 0;
		if (pud_leaf(pud))
			return pts_owner_check_pfns(store, pud_pfn(pud),
						    PUD_SIZE >> PAGE_SHIFT, owner_id);
		break;
	case PTS_OWNER_P4D:
	case PTS_OWNER_PGD:
		break;
	default:
		return -EINVAL;
	}

	ret = store->child_table(descriptor, level, &entries, &nr, &child_level);
	if (ret)
		return ret;
	if (!entries || nr > PAGE_SIZE / sizeof(*entries) || child_level >= level)
		return -EINVAL;
	for (i = 0; i < nr; i++) {
		ret = pts_owner_validate_descriptor(store, READ_ONCE(entries[i]),
						    child_level, owner_id);
		if (ret)
			return ret;
	}
	return 0;
}

static int pts_owner_validate_write(const struct pts_owner_store *store,
				     const void *slot, u64 descriptor,
				     unsigned int level)
{
	u32 owner_id;
	int ret;

	ret = store->slot_owner(slot, level, &owner_id);
	if (ret)
		return ret;
	return pts_owner_validate_descriptor(store, descriptor, level, owner_id);
}

int pts_owner_begin_writes(const struct pts_owner_write *writes, size_t nr,
			   unsigned long *flags)
{
	const struct pts_owner_store *store = pts_monitor_store;
	size_t i;

	if (!store) {
		*flags = 0;
		return 0;
	}
	if (!store->in_monitor())
		return -EACCES;
	raw_spin_lock_irqsave(&pts_monitor_store->lock, *flags);
	for (i = 0; i < nr; i++) {
		int ret = pts_owner_validate_write(store, writes[i].slot,
						   writes[i].descriptor,
						   writes[i].level);

		if (ret) {
			pts_owner_end_writes(*flags);
			return ret;
		}
	}
	return 0;
}

#ifdef CONFIG_X86_64
EXPORT_SYMBOL_GPL(pts_owner_begin_writes);
#endif

int pts_owner_begin_contiguous(const void *slot, u64 descriptor,
			       unsigned int level, unsigned int nr,
			       u64 stride, unsigned long *flags)
{
	const struct pts_owner_store *store = pts_monitor_store;
	const u64 *slots = slot;
	unsigned int i;

	if (!store) {
		*flags = 0;
		return 0;
	}
	if (!store->in_monitor())
		return -EACCES;
	raw_spin_lock_irqsave(&pts_monitor_store->lock, *flags);
	for (i = 0; i < nr; i++, descriptor += stride) {
		int ret = pts_owner_validate_write(store, &slots[i], descriptor,
						   level);

		if (ret) {
			pts_owner_end_writes(*flags);
			return ret;
		}
	}
	return 0;
}

#ifdef CONFIG_X86_64
EXPORT_SYMBOL_GPL(pts_owner_begin_contiguous);
#endif

int pts_owner_begin_copy(void *dst, const void *src, unsigned int nr,
			 unsigned int level, unsigned long *flags)
{
	const struct pts_owner_store *store = pts_monitor_store;
	const u64 *entries = src;
	u64 *slots = dst;
	unsigned int i;

	if (!store) {
		*flags = 0;
		return 0;
	}
	if (!store->in_monitor())
		return -EACCES;
	raw_spin_lock_irqsave(&pts_monitor_store->lock, *flags);
	for (i = 0; i < nr; i++) {
		int ret = pts_owner_validate_write(store, &slots[i],
						   READ_ONCE(entries[i]),
						   level);

		if (ret) {
			pts_owner_end_writes(*flags);
			return ret;
		}
	}
	return 0;
}

#ifdef CONFIG_X86_64
EXPORT_SYMBOL_GPL(pts_owner_begin_copy);
#endif

void pts_owner_end_writes(unsigned long flags)
{
	if (pts_monitor_store)
		raw_spin_unlock_irqrestore(&pts_monitor_store->lock, flags);
}

#ifdef CONFIG_X86_64
EXPORT_SYMBOL_GPL(pts_owner_end_writes);
#endif

int __init pts_owner_entry_specs(struct pts_entry_spec *specs, size_t capacity)
{
	if (capacity < 2)
		return -ENOSPC;
	specs[0] = (struct pts_entry_spec) {
		PTS_MON_OWNER_REGISTER, (pts_entry_fn)pts_owner_register_monitor,
	};
	specs[1] = (struct pts_entry_spec) {
		PTS_MON_OWNER_UNREGISTER, (pts_entry_fn)pts_owner_unregister_monitor,
	};
	return 2;
}
