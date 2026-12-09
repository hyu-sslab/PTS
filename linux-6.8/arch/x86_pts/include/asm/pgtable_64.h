/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_PGTABLE_64_H
#define _ASM_X86_PGTABLE_64_H

#include <linux/const.h>
#include <asm/pgtable_64_types.h>

#ifndef __ASSEMBLY__

/*
 * This file contains the functions and defines necessary to modify and use
 * the x86-64 page table tree.
 */
#include <asm/processor.h>
#include <linux/bitops.h>
#include <linux/panic.h>
#include <linux/threads.h>
#include <linux/pts_ownership.h>
#include <asm/fixmap.h>

#include <asm/pts.h>

extern p4d_t level4_kernel_pgt[512];
extern p4d_t level4_ident_pgt[512];
extern pud_t level3_kernel_pgt[512];
extern pud_t level3_ident_pgt[512];
extern pmd_t level2_kernel_pgt[512];
extern pmd_t level2_fixmap_pgt[512];
extern pmd_t level2_ident_pgt[512];
extern pte_t level1_fixmap_pgt[512 * FIXMAP_PMD_NUM];
extern pgd_t init_top_pgt[];

#define swapper_pg_dir init_top_pgt

extern void paging_init(void);
static inline void sync_initial_page_table(void)
{
}

#define pte_ERROR(e)                                                    \
	pr_err("%s:%d: bad pte %p(%016lx)\n", __FILE__, __LINE__, &(e), \
	       pte_val(e))
#define pmd_ERROR(e)                                                    \
	pr_err("%s:%d: bad pmd %p(%016lx)\n", __FILE__, __LINE__, &(e), \
	       pmd_val(e))
#define pud_ERROR(e)                                                    \
	pr_err("%s:%d: bad pud %p(%016lx)\n", __FILE__, __LINE__, &(e), \
	       pud_val(e))

#if CONFIG_PGTABLE_LEVELS >= 5
#define p4d_ERROR(e)                                                    \
	pr_err("%s:%d: bad p4d %p(%016lx)\n", __FILE__, __LINE__, &(e), \
	       p4d_val(e))
#endif

#define pgd_ERROR(e)                                                    \
	pr_err("%s:%d: bad pgd %p(%016lx)\n", __FILE__, __LINE__, &(e), \
	       pgd_val(e))

struct mm_struct;

#define mm_p4d_folded mm_p4d_folded
static inline bool mm_p4d_folded(struct mm_struct *mm)
{
	return !pgtable_l5_enabled();
}

void set_pte_vaddr_p4d(p4d_t *p4d_page, unsigned long vaddr, pte_t new_pte);
void set_pte_vaddr_pud(pud_t *pud_page, unsigned long vaddr, pte_t new_pte);

#ifndef __DISABLE_EXPORTS
static inline int pts_x86_write_entry(void *slot, u64 value,
				      unsigned int level)
{
	unsigned long flags;
	bool checked = pts_owner_checking() && (value & _PAGE_PRESENT);
	int ret;

	if (checked) {
		ret = pts_owner_begin_contiguous(slot, value, level, 1, 0, &flags);
		if (ret)
			return ret;
	}
	WRITE_ONCE(*(u64 *)slot, value);
	if (checked)
		pts_owner_end_writes(flags);
	return 0;
}

static __always_inline void native_set_pte_raw(pte_t *ptep, pte_t pte)
{
	WRITE_ONCE(*ptep, pte);
}

static noinline unsigned long __pts_native_set_pte(unsigned long ptep_addr,
						   unsigned long pte_val_arg,
						   unsigned long a3,
						   unsigned long a4,
						   unsigned long a5)
{
	return pts_x86_write_entry((pte_t *)ptep_addr, pte_val_arg,
				   PTS_OWNER_PTE);
}

static inline long pts_x86_set_pte_checked(pte_t *ptep, pte_t pte)
{
	if (pts_monitor_pgd_ready)
		return pts_call_common(monitor_pgd_index,
				       (void (*)(void))__pts_native_set_pte,
				       (unsigned long[]){ (unsigned long)ptep,
							  pte_val(pte) },
				       2, this_cpu_read(pts_monitor_sp));

	if (pts_owner_checking())
		return pts_x86_write_entry(ptep, pte_val(pte), PTS_OWNER_PTE);
	native_set_pte_raw(ptep, pte);
	return 0;
}

static inline void native_set_pte(pte_t *ptep, pte_t pte)
{
	long ret = pts_x86_set_pte_checked(ptep, pte);

	if (pts_owner_checking() && unlikely(ret))
		panic("PTS: denied x86 PTE update (%ld)\n", ret);
}

#else
static inline void native_set_pte(pte_t *ptep, pte_t pte)
{
	WRITE_ONCE(*ptep, pte);
}
#endif

static inline void native_pte_clear(struct mm_struct *mm, unsigned long addr,
				    pte_t *ptep)
{
	native_set_pte(ptep, native_make_pte(0));
}

static inline void native_set_pte_atomic(pte_t *ptep, pte_t pte)
{
	native_set_pte(ptep, pte);
}

#ifndef __DISABLE_EXPORTS
static __always_inline void native_set_pmd_raw(pmd_t *pmdp, pmd_t pmd)
{
	WRITE_ONCE(*pmdp, pmd);
}

static noinline unsigned long __pts_native_set_pmd(unsigned long pmdp_addr,
						   unsigned long pmd_val_arg,
						   unsigned long a3,
						   unsigned long a4,
						   unsigned long a5)
{
	return pts_x86_write_entry((pmd_t *)pmdp_addr, pmd_val_arg,
				   PTS_OWNER_PMD);
}

static inline long pts_x86_set_pmd_checked(pmd_t *pmdp, pmd_t pmd)
{
	if (pts_monitor_pgd_ready)
		return pts_call_common(monitor_pgd_index,
				       (void (*)(void))__pts_native_set_pmd,
				       (unsigned long[]){ (unsigned long)pmdp,
							  pmd_val(pmd) },
				       2, this_cpu_read(pts_monitor_sp));

	if (pts_owner_checking())
		return pts_x86_write_entry(pmdp, pmd_val(pmd), PTS_OWNER_PMD);
	native_set_pmd_raw(pmdp, pmd);
	return 0;
}

static inline void native_set_pmd(pmd_t *pmdp, pmd_t pmd)
{
	long ret = pts_x86_set_pmd_checked(pmdp, pmd);

	if (pts_owner_checking() && unlikely(ret))
		panic("PTS: denied x86 PMD update (%ld)\n", ret);
}

#else
static inline void native_set_pmd(pmd_t *pmdp, pmd_t pmd)
{
	WRITE_ONCE(*pmdp, pmd);
}
#endif

static inline void native_pmd_clear(pmd_t *pmd)
{
	native_set_pmd(pmd, native_make_pmd(0));
}

static __always_inline unsigned long native_ptep_get_and_clear_raw(pte_t *xp)
{
	return xchg(&xp->pte, 0);
}

#ifndef __DISABLE_EXPORTS
static noinline unsigned long __pts_native_ptep_get_and_clear(unsigned long xp_addr,
							      unsigned long a2,
							      unsigned long a3,
							      unsigned long a4,
							      unsigned long a5)
{
	pte_t *xp = (pte_t *)xp_addr;

	return native_ptep_get_and_clear_raw(xp);
}
#endif

static inline pte_t native_ptep_get_and_clear(pte_t *xp)
{
#ifdef CONFIG_SMP
#ifndef __DISABLE_EXPORTS
	if (pts_monitor_pgd_ready) {
		unsigned long ret;

		ret = pts_call_common(monitor_pgd_index,
				      (void (*)(void))__pts_native_ptep_get_and_clear,
				      (unsigned long[]){ (unsigned long)xp },
				      1, this_cpu_read(pts_monitor_sp));
		return native_make_pte(ret);
	}
#endif
	return native_make_pte(native_ptep_get_and_clear_raw(xp));
#else
	/* native_local_ptep_get_and_clear,
	   but duplicated because of cyclic dependency */
	pte_t ret = *xp;
	native_pte_clear(NULL, 0, xp);
	return ret;
#endif
}

static inline pmd_t native_pmdp_get_and_clear(pmd_t *xp)
{
#ifdef CONFIG_SMP
	return native_make_pmd(xchg(&xp->pmd, 0));
#else
	/* native_local_pmdp_get_and_clear,
	   but duplicated because of cyclic dependency */
	pmd_t ret = *xp;
	native_pmd_clear(xp);
	return ret;
#endif
}

#ifndef __DISABLE_EXPORTS
static __always_inline void native_set_pud_raw(pud_t *pudp, pud_t pud)
{
	WRITE_ONCE(*pudp, pud);
}

static noinline unsigned long __pts_native_set_pud(unsigned long pudp_addr,
						   unsigned long pud_val_arg,
						   unsigned long a3,
						   unsigned long a4,
						   unsigned long a5)
{
	return pts_x86_write_entry((pud_t *)pudp_addr, pud_val_arg,
				   PTS_OWNER_PUD);
}

static inline long pts_x86_set_pud_checked(pud_t *pudp, pud_t pud)
{
	if (pts_monitor_pgd_ready)
		return pts_call_common(monitor_pgd_index,
				       (void (*)(void))__pts_native_set_pud,
				       (unsigned long[]){ (unsigned long)pudp,
							  pud_val(pud) },
				       2, this_cpu_read(pts_monitor_sp));

	if (pts_owner_checking())
		return pts_x86_write_entry(pudp, pud_val(pud), PTS_OWNER_PUD);
	native_set_pud_raw(pudp, pud);
	return 0;
}

static inline void native_set_pud(pud_t *pudp, pud_t pud)
{
	long ret = pts_x86_set_pud_checked(pudp, pud);

	if (pts_owner_checking() && unlikely(ret))
		panic("PTS: denied x86 PUD update (%ld)\n", ret);
}

#else
static inline void native_set_pud(pud_t *pudp, pud_t pud)
{
	WRITE_ONCE(*pudp, pud);
}
#endif

static inline void native_pud_clear(pud_t *pud)
{
	native_set_pud(pud, native_make_pud(0));
}

static inline pud_t native_pudp_get_and_clear(pud_t *xp)
{
#ifdef CONFIG_SMP
	return native_make_pud(xchg(&xp->pud, 0));
#else
	/* native_local_pudp_get_and_clear,
	 * but duplicated because of cyclic dependency
	 */
	pud_t ret = *xp;

	native_pud_clear(xp);
	return ret;
#endif
}

#ifndef __DISABLE_EXPORTS
#ifdef CONFIG_PAGE_TABLE_ISOLATION
static inline bool pgdp_maps_userspace(void *ptr);
static inline pgd_t *kernel_to_user_pgdp(pgd_t *pgdp);
#endif

static noinline unsigned long pts_x86_write_root(unsigned long slot,
						 unsigned long value,
						 unsigned long level,
						 unsigned long mirror,
						 unsigned long unused)
{
	pgd_t *pgdp = (pgd_t *)slot;
	pgd_t pgd = native_make_pgd(value);
	struct pts_owner_write writes[2] = {
		{ .slot = pgdp, .descriptor = value, .level = level },
	};
	unsigned int nr = 1;
	unsigned long flags;
	int ret;

#ifdef CONFIG_PAGE_TABLE_ISOLATION
	if (mirror && static_cpu_has(X86_FEATURE_PTI) &&
	    pgdp_maps_userspace(pgdp)) {
		writes[nr++] = (struct pts_owner_write) {
			.slot = kernel_to_user_pgdp(pgdp),
			.descriptor = value,
			.level = level,
		};
	}
#endif
	ret = pts_owner_begin_writes(writes, nr, &flags);
	if (ret)
		return ret;
	if (mirror)
		pgd = pti_set_user_pgtbl(pgdp, pgd);
	WRITE_ONCE(*pgdp, pgd);
	pts_owner_end_writes(flags);
	return 0;
}

static inline void pts_x86_set_root(void *slot, u64 value, unsigned int level,
				   bool mirror)
{
	long ret;

	if (pts_monitor_pgd_ready)
		ret = pts_call_common(monitor_pgd_index,
				      (void (*)(void))pts_x86_write_root,
				      (unsigned long[]){ (unsigned long)slot,
							 value, level, mirror },
				      4, this_cpu_read(pts_monitor_sp));
	else
		ret = pts_x86_write_root((unsigned long)slot, value, level,
					 mirror, 0);
	if (unlikely(ret))
		panic("PTS: denied x86 top-level update (%ld)\n", ret);
}
#endif

static inline void native_set_p4d(p4d_t *p4dp, p4d_t p4d)
{
	pgd_t pgd;

#ifndef __DISABLE_EXPORTS
	if (pts_owner_checking()) {
		pts_x86_set_root(p4dp, native_p4d_val(p4d), PTS_OWNER_P4D,
				 !pgtable_l5_enabled());
		return;
	}
#endif
	if (pgtable_l5_enabled() || !IS_ENABLED(CONFIG_PAGE_TABLE_ISOLATION)) {
		WRITE_ONCE(*p4dp, p4d);
		return;
	}

	pgd = native_make_pgd(native_p4d_val(p4d));
	pgd = pti_set_user_pgtbl((pgd_t *)p4dp, pgd);
	WRITE_ONCE(*p4dp, native_make_p4d(native_pgd_val(pgd)));
}

static inline void native_p4d_clear(p4d_t *p4d)
{
	native_set_p4d(p4d, native_make_p4d(0));
}

static inline void native_set_pgd(pgd_t *pgdp, pgd_t pgd)
{
#ifndef __DISABLE_EXPORTS
	if (pts_owner_checking()) {
		pts_x86_set_root(pgdp, native_pgd_val(pgd),
				 pgtable_l5_enabled() ? PTS_OWNER_PGD : PTS_OWNER_P4D,
				 true);
		return;
	}
#endif
	WRITE_ONCE(*pgdp, pti_set_user_pgtbl(pgdp, pgd));
}

static inline void native_pgd_clear(pgd_t *pgd)
{
	native_set_pgd(pgd, native_make_pgd(0));
}

/*
 * Conversion functions: convert a page and protection to a page entry,
 * and a page entry and page directory to the page they refer to.
 */

/* PGD - Level 4 access */

/* PUD - Level 3 access */

/* PMD - Level 2 access */

/* PTE - Level 1 access */

/*
 * Encode and de-code a swap entry
 *
 * |     ...            | 11| 10|  9|8|7|6|5| 4| 3|2| 1|0| <- bit number
 * |     ...            |SW3|SW2|SW1|G|L|D|A|CD|WT|U| W|P| <- bit names
 * | TYPE (59-63) | ~OFFSET (9-58)  |0|0|X|X| X| E|F|SD|0| <- swp entry
 *
 * G (8) is aliased and used as a PROT_NONE indicator for
 * !present ptes.  We need to start storing swap entries above
 * there.  We also need to avoid using A and D because of an
 * erratum where they can be incorrectly set by hardware on
 * non-present PTEs.
 *
 * SD Bits 1-4 are not used in non-present format and available for
 * special use described below:
 *
 * SD (1) in swp entry is used to store soft dirty bit, which helps us
 * remember soft dirty over page migration
 *
 * F (2) in swp entry is used to record when a pagetable is
 * writeprotected by userfaultfd WP support.
 *
 * E (3) in swp entry is used to remember PG_anon_exclusive.
 *
 * Bit 7 in swp entry should be 0 because pmd_present checks not only P,
 * but also L and G.
 *
 * The offset is inverted by a binary not operation to make the high
 * physical bits set.
 */
#define SWP_TYPE_BITS 5

#define SWP_OFFSET_FIRST_BIT (_PAGE_BIT_PROTNONE + 1)

/* We always extract/encode the offset by shifting it all the way up, and then down again */
#define SWP_OFFSET_SHIFT (SWP_OFFSET_FIRST_BIT + SWP_TYPE_BITS)

#define MAX_SWAPFILES_CHECK() BUILD_BUG_ON(MAX_SWAPFILES_SHIFT > SWP_TYPE_BITS)

/* Extract the high bits for type */
#define __swp_type(x) ((x).val >> (64 - SWP_TYPE_BITS))

/* Shift up (to get rid of type), then down to get value */
#define __swp_offset(x) (~(x).val << SWP_TYPE_BITS >> SWP_OFFSET_SHIFT)

/*
 * Shift the offset up "too far" by TYPE bits, then down again
 * The offset is inverted by a binary not operation to make the high
 * physical bits set.
 */
#define __swp_entry(type, offset)                                        \
	((swp_entry_t){ (~(unsigned long)(offset) << SWP_OFFSET_SHIFT >> \
			 SWP_TYPE_BITS) |                                \
			((unsigned long)(type) << (64 - SWP_TYPE_BITS)) })

#define __pte_to_swp_entry(pte) ((swp_entry_t){ pte_val((pte)) })
#define __pmd_to_swp_entry(pmd) ((swp_entry_t){ pmd_val((pmd)) })
#define __swp_entry_to_pte(x) (__pte((x).val))
#define __swp_entry_to_pmd(x) (__pmd((x).val))

extern void cleanup_highmap(void);

#define HAVE_ARCH_UNMAPPED_AREA
#define HAVE_ARCH_UNMAPPED_AREA_TOPDOWN

#define PAGE_AGP PAGE_KERNEL_NOCACHE
#define HAVE_PAGE_AGP 1

/* fs/proc/kcore.c */
#define kc_vaddr_to_offset(v) ((v) & __VIRTUAL_MASK)
#define kc_offset_to_vaddr(o) ((o) | ~__VIRTUAL_MASK)

#define __HAVE_ARCH_PTE_SAME

#define vmemmap ((struct page *)VMEMMAP_START)

extern void init_extra_mapping_uc(unsigned long phys, unsigned long size);
extern void init_extra_mapping_wb(unsigned long phys, unsigned long size);

#define gup_fast_permitted gup_fast_permitted
static inline bool gup_fast_permitted(unsigned long start, unsigned long end)
{
	if (end >> __VIRTUAL_MASK_SHIFT)
		return false;
	return true;
}

#include <asm/pgtable-invert.h>

#endif /* !__ASSEMBLY__ */
#endif /* _ASM_X86_PGTABLE_64_H */
