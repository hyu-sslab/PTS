/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PTS_OWNERSHIP_H
#define _LINUX_PTS_OWNERSHIP_H

#include <linux/types.h>

enum pts_owner_kind {
	PTS_OWNER_LKM,
	PTS_OWNER_BPF,
};

enum pts_owner_level {
	PTS_OWNER_PTE,
	PTS_OWNER_PMD,
	PTS_OWNER_PUD,
	PTS_OWNER_P4D,
	PTS_OWNER_PGD,
};

struct pts_owner_range {
	unsigned long start;
	unsigned long end;
};

struct pts_owner_write {
	const void *slot;
	u64 descriptor;
	unsigned int level;
};

#ifdef CONFIG_PTS
bool pts_owner_enabled(enum pts_owner_kind kind);
bool pts_owner_checking(void);
int pts_owner_prepare_arch(void);
int pts_owner_register(void *root, const struct pts_owner_range *ranges,
		       size_t nr_ranges, u32 *owner_id);
void pts_owner_unregister(void *root, u32 owner_id);

/* Serialize validation and the subsequent stores with owner registration. */
int pts_owner_begin_writes(const struct pts_owner_write *writes, size_t nr,
			   unsigned long *flags);
int pts_owner_begin_contiguous(const void *slot, u64 descriptor,
			       unsigned int level, unsigned int nr,
			       u64 stride, unsigned long *flags);
int pts_owner_begin_copy(void *dst, const void *src, unsigned int nr,
			 unsigned int level, unsigned long *flags);
void pts_owner_end_writes(unsigned long flags);
#else
static inline bool pts_owner_checking(void)
{
	return false;
}

static inline int
pts_owner_begin_writes(const struct pts_owner_write *writes, size_t nr,
		       unsigned long *flags)
{
	*flags = 0;
	return 0;
}

static inline int pts_owner_begin_contiguous(const void *slot, u64 descriptor,
					     unsigned int level, unsigned int nr,
					     u64 stride, unsigned long *flags)
{
	*flags = 0;
	return 0;
}

static inline void pts_owner_end_writes(unsigned long flags)
{
}

static inline int pts_owner_begin_copy(void *dst, const void *src,
				       unsigned int nr, unsigned int level,
				       unsigned long *flags)
{
	*flags = 0;
	return 0;
}
#endif

#endif /* _LINUX_PTS_OWNERSHIP_H */
