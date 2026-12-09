// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/bitops.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/errno.h>
#include <linux/overflow.h>
#include <linux/string.h>
#include <linux/kallsyms.h>
#include <linux/export.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/spinlock.h>

#include <asm/cacheflush.h>
#include <asm/insn.h>
#include <asm/mmu_context.h>
#include <asm/page.h>
#include <asm/patching.h>
#include <asm/pgtable.h>
#include <asm/sysreg.h>
#include <asm/pgalloc.h>
#include <asm/tlbflush.h>
#include <asm/processor.h>

#include <linux/pts.h>
#include <linux/pts_ownership.h>
#include <asm/pts.h>
#ifdef CONFIG_PTS
#include <asm/pts_entry.h>
#endif

#define PTS_STACK_SIZE	(8 * PAGE_SIZE)

typedef unsigned long (*pts_common_fn_t)(unsigned long, unsigned long,
					 unsigned long, unsigned long,
					 unsigned long, unsigned long);
typedef long (*pts_isolated_fn_t)(long, long, long, long, long, long);

void *pts_monitor_sp_point;
int pts_monitor_pgd_ready;

#ifdef CONFIG_PTS
int pts_owner_prepare_arch(void)
{
	if (!READ_ONCE(pts_monitor_pgd_ready))
		return -EAGAIN;

	return -EOPNOTSUPP;
}
#endif

DEFINE_PER_CPU(u64, pts_saved_ttbr_index) = 3; /* Default to kernel PGD. */
DEFINE_PER_CPU(u64, pts_saved_asid_mon);
DEFINE_PER_CPU(u64, pts_saved_flags);
DEFINE_PER_CPU(u16, pts_nested_count);

/* Debug state. */
DEFINE_PER_CPU(u64, pts_saved_ttbr1);
DEFINE_PER_CPU(void *, saved_sp);
DEFINE_PER_CPU(void *, pts_monitor_sp_base);
DEFINE_PER_CPU(void *, pts_monitor_sp);

DEFINE_PER_CPU(struct pts_stack, pts_saved_stack);

static DEFINE_RAW_SPINLOCK(list_lock);

/* AArch64 system-register encodings named by the PTS design. */
#define PTS_SYS_SCTLR_EL1	(SYS_SCTLR_EL1 >> 5)
#define PTS_SYS_SCTLR2_EL1	(sys_reg(3, 0, 1, 0, 3) >> 5)
#define PTS_SYS_TTBR0_EL1	(SYS_TTBR0_EL1 >> 5)
#define PTS_SYS_TTBR1_EL1	(SYS_TTBR1_EL1 >> 5)
#define PTS_SYS_TCR_EL1		(SYS_TCR_EL1 >> 5)
#define PTS_SYS_TCR2_EL1	(SYS_TCR2_EL1 >> 5)
#define PTS_SYS_MAIR_EL1	(SYS_MAIR_EL1 >> 5)
#define PTS_SYS_MAIR2_EL1	(SYS_MAIR2_EL1 >> 5)
#define PTS_SYS_AMAIR_EL1	(SYS_AMAIR_EL1 >> 5)
#define PTS_SYS_AMAIR2_EL1	(SYS_AMAIR2_EL1 >> 5)
#define PTS_SYS_PIRE0_EL1	(SYS_PIRE0_EL1 >> 5)
#define PTS_SYS_PIR_EL1		(SYS_PIR_EL1 >> 5)
#define PTS_SYS_POR_EL1		(SYS_POR_EL1 >> 5)
#define PTS_SYS_S2POR_EL1	(SYS_S2POR_EL1 >> 5)
#define PTS_SYS_VBAR_EL1	(SYS_VBAR_EL1 >> 5)
#define PTS_SYS_DAIF		(sys_reg(3, 3, 4, 2, 1) >> 5)
#define PTS_SYS_SCTLR_EL2	(SYS_SCTLR_EL2 >> 5)
#define PTS_SYS_SCTLR2_EL2	(SYS_SCTLR2_EL2 >> 5)
#define PTS_SYS_HCR_EL2		(SYS_HCR_EL2 >> 5)
#define PTS_SYS_HCRX_EL2	(SYS_HCRX_EL2 >> 5)
#define PTS_SYS_TTBR0_EL2	(SYS_TTBR0_EL2 >> 5)
#define PTS_SYS_TTBR1_EL2	(SYS_TTBR1_EL2 >> 5)
#define PTS_SYS_TCR_EL2		(SYS_TCR_EL2 >> 5)
#define PTS_SYS_TCR2_EL2	(SYS_TCR2_EL2 >> 5)
#define PTS_SYS_VTTBR_EL2	(SYS_VTTBR_EL2 >> 5)
#define PTS_SYS_VTCR_EL2	(SYS_VTCR_EL2 >> 5)
#define PTS_SYS_MAIR_EL2	(SYS_MAIR_EL2 >> 5)
#define PTS_SYS_MAIR2_EL2	(SYS_MAIR2_EL2 >> 5)
#define PTS_SYS_AMAIR_EL2	(SYS_AMAIR_EL2 >> 5)
#define PTS_SYS_AMAIR2_EL2	(SYS_AMAIR2_EL2 >> 5)
#define PTS_SYS_PIRE0_EL2	(sys_reg(3, 4, 10, 2, 2) >> 5)
#define PTS_SYS_PIR_EL2		(SYS_PIR_EL2 >> 5)
#define PTS_SYS_POR_EL2		(sys_reg(3, 4, 10, 2, 4) >> 5)
#define PTS_SYS_S2PIR_EL2	(SYS_S2PIR_EL2 >> 5)
#define PTS_SYS_VBAR_EL2	(SYS_VBAR_EL2 >> 5)
#define PTS_SYS_SCTLR_EL12	(SYS_SCTLR_EL12 >> 5)
#define PTS_SYS_SCTLR2_EL12	(SYS_SCTLR2_EL12 >> 5)
#define PTS_SYS_TTBR0_EL12	(SYS_TTBR0_EL12 >> 5)
#define PTS_SYS_TTBR1_EL12	(SYS_TTBR1_EL12 >> 5)
#define PTS_SYS_TCR_EL12	(SYS_TCR_EL12 >> 5)
#define PTS_SYS_TCR2_EL12	(SYS_TCR2_EL12 >> 5)
#define PTS_SYS_MAIR_EL12	(SYS_MAIR_EL12 >> 5)
#define PTS_SYS_AMAIR_EL12	(SYS_AMAIR_EL12 >> 5)
#define PTS_SYS_PIRE0_EL12	(SYS_PIRE0_EL12 >> 5)
#define PTS_SYS_PIR_EL12	(SYS_PIR_EL12 >> 5)
#define PTS_SYS_POR_EL12	(SYS_POR_EL12 >> 5)
#define PTS_SYS_VBAR_EL12	(SYS_VBAR_EL12 >> 5)

/*
 * Linux 6.8's sysreg metadata does not provide SYS_SCTLR2_EL1,
 * SYS_PIRE0_EL2 or SYS_POR_EL2.  Keep only those architectural encodings
 * local; all other extension registers above use the generated definitions.
 */

/* SYS opcodes with CRn == 8/9 encode the TLBI and TLBI NXS families. */
#define PTS_SYS_INSN_MASK	0xfff80000
#define PTS_SYS_INSN_VALUE	0xd5080000

notrace enum pts_sensitive_insn_type pts_classify_insn(u32 insn)
{
	u32 sysreg;
	u32 crn;

	/* ERET/ERETAA/ERETAB restore interrupt state from SPSR_ELx. */
	if (aarch64_insn_is_eret(insn) ||
	    aarch64_insn_is_eret_auth(insn))
		return PTS_INSN_INTERRUPT_CONTROL;

	/* DAIF, PAN and the other PSTATE fields use the immediate MSR form. */
	if (aarch64_insn_is_msr_imm(insn))
		return PTS_INSN_INTERRUPT_CONTROL;

	crn = (insn >> CRn_shift) & CRn_mask;
	if ((insn & PTS_SYS_INSN_MASK) == PTS_SYS_INSN_VALUE &&
	    (crn == 8 || crn == 9))
		return PTS_INSN_TLB_INVALIDATE;

	if (!aarch64_insn_is_msr_reg(insn) && !aarch64_insn_is_mrs(insn))
		return PTS_INSN_NONE;

	sysreg = aarch64_insn_extract_system_reg(insn);
	switch (sysreg) {
	case PTS_SYS_TTBR0_EL1:
	case PTS_SYS_TTBR1_EL1:
	case PTS_SYS_TTBR0_EL2:
	case PTS_SYS_TTBR1_EL2:
	case PTS_SYS_VTTBR_EL2:
	case PTS_SYS_TTBR0_EL12:
	case PTS_SYS_TTBR1_EL12:
		return PTS_INSN_PTBR;
	case PTS_SYS_SCTLR_EL1:
	case PTS_SYS_SCTLR2_EL1:
	case PTS_SYS_TCR_EL1:
	case PTS_SYS_TCR2_EL1:
	case PTS_SYS_MAIR_EL1:
	case PTS_SYS_MAIR2_EL1:
	case PTS_SYS_AMAIR_EL1:
	case PTS_SYS_AMAIR2_EL1:
	case PTS_SYS_PIRE0_EL1:
	case PTS_SYS_PIR_EL1:
	case PTS_SYS_POR_EL1:
	case PTS_SYS_S2POR_EL1:
	case PTS_SYS_SCTLR_EL2:
	case PTS_SYS_SCTLR2_EL2:
	case PTS_SYS_HCR_EL2:
	case PTS_SYS_HCRX_EL2:
	case PTS_SYS_TCR_EL2:
	case PTS_SYS_TCR2_EL2:
	case PTS_SYS_VTCR_EL2:
	case PTS_SYS_MAIR_EL2:
	case PTS_SYS_MAIR2_EL2:
	case PTS_SYS_AMAIR_EL2:
	case PTS_SYS_AMAIR2_EL2:
	case PTS_SYS_PIRE0_EL2:
	case PTS_SYS_PIR_EL2:
	case PTS_SYS_POR_EL2:
	case PTS_SYS_S2PIR_EL2:
	case PTS_SYS_SCTLR_EL12:
	case PTS_SYS_SCTLR2_EL12:
	case PTS_SYS_TCR_EL12:
	case PTS_SYS_TCR2_EL12:
	case PTS_SYS_MAIR_EL12:
	case PTS_SYS_AMAIR_EL12:
	case PTS_SYS_PIRE0_EL12:
	case PTS_SYS_PIR_EL12:
	case PTS_SYS_POR_EL12:
		return PTS_INSN_MMU_CONTROL;
	case PTS_SYS_VBAR_EL1:
	case PTS_SYS_VBAR_EL2:
	case PTS_SYS_VBAR_EL12:
	case PTS_SYS_DAIF:
		return PTS_INSN_INTERRUPT_CONTROL;
	default:
		return PTS_INSN_NONE;
	}
}

static notrace int pts_scan_exec_range_raw(const void *addr, size_t size,
				   struct pts_insn_scan_result *result)
{
	struct pts_insn_scan_result finding = { };
	size_t offset;
	u32 insn;
	int ret;

	if (!addr || !IS_ALIGNED((unsigned long)addr, AARCH64_INSN_SIZE) ||
	    !IS_ALIGNED(size, AARCH64_INSN_SIZE))
		return -EINVAL;

	for (offset = 0; offset < size; offset += AARCH64_INSN_SIZE) {
		ret = aarch64_insn_read((void *)addr + offset, &insn);
		if (ret)
			return ret;

		finding.type = pts_classify_insn(insn);
		if (finding.type == PTS_INSN_NONE)
			continue;

		finding.offset = offset;
		finding.instruction = insn;
		if (result)
			*result = finding;
		return -EPERM;
	}

	if (result)
		memset(result, 0, sizeof(*result));
	return 0;
}

static noinline notrace unsigned long
pts_scan_exec_range_monitor(unsigned long addr, unsigned long size,
			    unsigned long result_addr, unsigned long unused4,
			    unsigned long unused5, unsigned long unused6)
{
	/* Never let a common-kernel pointer become a PTSmon write primitive. */
	return (long)pts_scan_exec_range_raw((const void *)addr, size, NULL);
}

int pts_scan_exec_range(const void *addr, size_t size,
			struct pts_insn_scan_result *result)
{
	if (pts_monitor_pgd_ready &&
	    pts_is_private_index(READ_ONCE(monitor_pgd_index))) {
		int ret;

		ret = pts_call_common(monitor_pgd_index,
				       (void (*)(void))pts_scan_exec_range_monitor,
				       (unsigned long []) {
					       (unsigned long)addr, size
				       }, 2,
				       this_cpu_read(pts_monitor_sp));
		/* Diagnostic output is deliberately written in the common view. */
		if (result)
			(void)pts_scan_exec_range_raw(addr, size, result);
		return ret;
	}

	return pts_scan_exec_range_raw(addr, size, result);
}
EXPORT_SYMBOL_GPL(pts_scan_exec_range);

notrace int __pts_scan_exec_mapping(phys_addr_t phys, size_t size,
			    struct pts_insn_scan_result *result)
{
	phys_addr_t end;
	unsigned long pfn;

	if (!size || !IS_ALIGNED(phys, AARCH64_INSN_SIZE) ||
	    check_add_overflow(phys, size, &end))
		return -EINVAL;

	for (pfn = PHYS_PFN(phys); pfn <= PHYS_PFN(end - 1); pfn++)
		if (!pfn_valid(pfn))
			return -EINVAL;

	return pts_scan_exec_range_raw(__va(phys), size, result);
}

static noinline notrace unsigned long
pts_scan_exec_mapping_monitor(unsigned long phys, unsigned long size,
			      unsigned long result_addr, unsigned long unused4,
			      unsigned long unused5, unsigned long unused6)
{
	/* Never let a common-kernel pointer become a PTSmon write primitive. */
	return (long)__pts_scan_exec_mapping(phys, size, NULL);
}

int pts_scan_exec_mapping(phys_addr_t phys, size_t size,
			  struct pts_insn_scan_result *result)
{
	if (pts_monitor_pgd_ready &&
	    pts_is_private_index(READ_ONCE(monitor_pgd_index))) {
		int ret;

		ret = pts_call_common(monitor_pgd_index,
				       (void (*)(void))pts_scan_exec_mapping_monitor,
				       (unsigned long []) {
					       phys, size
				       }, 2,
				       this_cpu_read(pts_monitor_sp));
		/* Diagnostic output is deliberately written in the common view. */
		if (result)
			(void)__pts_scan_exec_mapping(phys, size, result);
		return ret;
	}

	return __pts_scan_exec_mapping(phys, size, result);
}
EXPORT_SYMBOL_GPL(pts_scan_exec_mapping);


#ifdef CONFIG_PTS_TEST
static bool pts_ptbr_linear __ro_after_init;

static int __init pts_ptbr_allocator_setup(char *mode)
{
	if (!mode)
		return -EINVAL;
	if (!strcmp(mode, "linear"))
		pts_ptbr_linear = true;
	else if (!strcmp(mode, "freelist"))
		pts_ptbr_linear = false;
	else
		return -EINVAL;
	return 0;
}
early_param("pts.ptbr_allocator", pts_ptbr_allocator_setup);

bool pts_ptbr_uses_linear_search(void)
{
	return pts_ptbr_linear;
}
#else
#define pts_ptbr_linear false
#endif

static unsigned int pts_shared_slot_start(void)
{
	return ALIGN(pts_asid_slots, BITS_PER_LONG);
}

static void pts_sample_shared_occupancy(struct pts_ptbr_occupancy *before)
{
#ifdef CONFIG_PTS_TEST
	if (before) {
		before->used = pts_ttbr_pool_used[PTS_TTBR_SHARED_POOL];
		before->capacity = PTS_TTBR_NR_ENTRIES - pts_shared_slot_start();
	}
#endif
}

static void pts_push_ttbr_slot(unsigned int pool, u32 index)
{
	pts_ttbr_next_free[index] = pts_ttbr_free_head[pool];
	pts_ttbr_free_head[pool] = index;
}

static void __init pts_init_ttbr_pool(unsigned int pool,
				    unsigned int first, unsigned int limit)
{
	/* Prepend in reverse order so the first private allocation is index 4. */
	while (limit > first) {
		unsigned int index = --limit;

		if (test_bit(index, ttbr_bitmap)) {
#ifdef CONFIG_PTS_TEST
			pts_ttbr_pool_used[pool]++;
#endif
			continue;
		}
		pts_push_ttbr_slot(pool, index);
	}
}

void __init pts_init_ttbr_free_lists(void)
{
	/* _trp_init() has installed the fixed getters. The ASID split is final. */
	pts_init_ttbr_pool(PTS_TTBR_PRIVATE_POOL, PTS_TTBR_FIRST_DYNAMIC,
			   pts_asid_slots);
	pts_init_ttbr_pool(PTS_TTBR_SHARED_POOL, pts_shared_slot_start(),
			   PTS_TTBR_NR_ENTRIES);
}

#ifdef CONFIG_PTS_RETENTION_TEST
/* Shared with the TRP assembly guard and host EL1 broadcast TLBI paths. */
u32 pts_trp_tlbi_guard;
EXPORT_SYMBOL_GPL(pts_trp_tlbi_guard);
#endif

static void pts_clean_ttbr_exec_slot(u64 index)
{
	unsigned long start;

	if (index >= PTS_TTBR_NR_ENTRIES)
		return;

	start = (unsigned long)ttbr_exec_list +
		index * PTS_TTBR_EXEC_ENTRY_SIZE;

	/*
	 * Slots share cache lines, so keep the writer and its local D-to-I
	 * synchronization under list_lock. This publishes the new instruction
	 * bytes to the PoU before another CPU can modify an adjacent slot.
	 */
	caches_clean_inval_pou(start, start + PTS_TTBR_EXEC_ENTRY_SIZE);
}

static void pts_encode_ttbr_exec_slot(u64 ttbr, u32 slot[5])
{
	slot[0] = 0xd2800002U | ((u32)(ttbr & 0xffff) << 5);
	slot[1] = 0xf2a00002U | ((u32)((ttbr >> 16) & 0xffff) << 5);
	slot[2] = 0xf2c00002U | ((u32)((ttbr >> 32) & 0xffff) << 5);
	slot[3] = 0xf2e00002U | ((u32)((ttbr >> 48) & 0xffff) << 5);
	slot[4] = 0xd61f0220U;
}

static unsigned long pts_recycle_ttbr_slot(unsigned long index);

/*
 * Allocate, verify, and cache-publish a getter without leaving PTSmon in
 * between.  _ttbr_add_entry() deliberately writes through the private alias
 * without performing D-to-I cache maintenance; this wrapper validates the
 * exact fixed-width MOVZ/MOVK/BR image before the normal cache-publication
 * point.  PTS instruction mediation must also prevent hostile cache
 * maintenance on another CPU during this interval.
 */
static noinline notrace unsigned long
pts_ttbr_add_entry_checked_raw(unsigned long ttbr, unsigned long set_asid,
			       unsigned long asid_base,
			       unsigned long asid_slots,
			       unsigned long asid_stride,
			       unsigned long linear)
{
	u32 expected[5] __aligned(AARCH64_INSN_SIZE);
	u32 *published;
	u64 effective_ttbr = ttbr;
	s64 index;
	int i;
	int ret;

	index = _ttbr_add_entry(ttbr, set_asid, asid_base, asid_slots,
				asid_stride, linear);
	if (index < 0)
		return index;
	if (index < PTS_TTBR_FIRST_DYNAMIC || index >= PTS_TTBR_NR_ENTRIES) {
		ret = -ERANGE;
		goto rollback;
	}

	if (set_asid) {
		u64 asid = (asid_base + index * asid_stride) & 0xffff;

		effective_ttbr &= GENMASK_ULL(47, 0);
		effective_ttbr |= asid << 48;
	}
	pts_encode_ttbr_exec_slot(effective_ttbr, expected);
	published = (u32 *)(ttbr_exec_list +
			      index * PTS_TTBR_EXEC_ENTRY_SIZE);

	/* Detect an encoder/layout mismatch before the cache publication point. */
	for (i = 0; i < ARRAY_SIZE(expected); i++) {
		if (READ_ONCE(published[i]) != expected[i]) {
			ret = -EUCLEAN;
			goto rollback;
		}
	}

	ret = pts_scan_exec_range_raw(published, PTS_TTBR_EXEC_ENTRY_SIZE,
				      NULL);
	if (ret)
		goto rollback;

	pts_clean_ttbr_exec_slot(index);
	return index;

rollback:
	if (pts_recycle_ttbr_slot(index))
		panic("PTS: failed to roll back rejected TTBR slot %lld\n",
		      index);
	return ret;
}

static u64 __used
pts_ttbr_add_entry_checked(u64 ttbr, bool sync, bool set_asid)
{
	unsigned long flags;
	s64 index;

	if (pts_monitor_pgd_ready && sync) {
		index = pts_call_common(monitor_pgd_index,
					(void (*)(void))sync_pgd_vmalloc,
					(unsigned long []) {
						(unsigned long)pts_monitor_pgd
					}, 1, this_cpu_read(pts_monitor_sp));
		if (pts_owner_checking() && index < 0)
			return PTS_INVALID_INDEX;
	}

	raw_spin_lock_irqsave(&list_lock, flags);
	if (pts_monitor_pgd_ready)
		index = pts_call_common(monitor_pgd_index,
					(void (*)(void))
					pts_ttbr_add_entry_checked_raw,
					(unsigned long []) {
						ttbr, set_asid, pts_asid_base,
						pts_asid_slots, pts_asid_stride,
						pts_ptbr_linear
					}, 6, this_cpu_read(pts_monitor_sp));
	else
		index = pts_ttbr_add_entry_checked_raw(ttbr, set_asid,
						   pts_asid_base,
						   pts_asid_slots,
						   pts_asid_stride,
						   pts_ptbr_linear);
	raw_spin_unlock_irqrestore(&list_lock, flags);

	if (index < 0) {
		pr_err_ratelimited("PTS: rejected or exhausted TTBR/ASID slot (%lld)\n",
				   index);
		return PTS_INVALID_INDEX;
	}
	return index;
}

void pts_init(void)
{
	_trp_init();
}
EXPORT_SYMBOL_GPL(pts_init);

static u64 pts_add_ttbr(u64 ttbr, bool sync, bool set_asid,
			struct pts_ptbr_occupancy *before)
{
	unsigned long flags;
	s64 index;

	if (pts_monitor_pgd_ready && sync) {
		index = pts_call_common(monitor_pgd_index,
				(void (*)(void))sync_pgd_vmalloc,
				(unsigned long []) {
					(unsigned long)pts_monitor_pgd
				}, 1, this_cpu_read(pts_monitor_sp));
		if (pts_owner_checking() && index < 0)
			return PTS_INVALID_INDEX;
	}

	raw_spin_lock_irqsave(&list_lock, flags);
	pts_sample_shared_occupancy(before);
	if (pts_monitor_pgd_ready) {
		index = pts_call_common(monitor_pgd_index,
					(void (*)(void))_ttbr_add_entry,
					(unsigned long []) {
						ttbr, set_asid, pts_asid_base,
						pts_asid_slots, pts_asid_stride,
						pts_ptbr_linear
					}, 6, this_cpu_read(pts_monitor_sp));
	} else {
		index = _ttbr_add_entry(ttbr, set_asid, pts_asid_base,
					pts_asid_slots, pts_asid_stride,
					pts_ptbr_linear);
	}
	if (index >= 0)
		pts_clean_ttbr_exec_slot(index);
	raw_spin_unlock_irqrestore(&list_lock, flags);

	if (index < 0) {
		pr_err_ratelimited("PTS: TTBR/ASID slot allocation failed\n");
		return PTS_INVALID_INDEX;
	}

	return (u64)index;
}

u64 ptbr_add_entry(u64 ttbr, bool sync, bool set_asid)
{
	return pts_add_ttbr(ttbr, sync, set_asid, NULL);
}
EXPORT_SYMBOL_GPL(ptbr_add_entry);

#ifdef CONFIG_PTS_TEST
u64 ptbr_add_entry_measured(u64 ttbr, struct pts_ptbr_occupancy *before)
{
	return pts_add_ttbr(ttbr, false, false, before);
}
#endif

static unsigned long pts_recycle_ttbr_slot(unsigned long index)
{
	unsigned int pool;

	if (index == monitor_pgd_index || index < PTS_TTBR_FIRST_DYNAMIC ||
	    index >= PTS_TTBR_NR_ENTRIES)
		return PTS_INVALID_INDEX;
	if (index < pts_asid_slots)
		pool = PTS_TTBR_PRIVATE_POOL;
	else if (index >= pts_shared_slot_start())
		pool = PTS_TTBR_SHARED_POOL;
	else
		return PTS_INVALID_INDEX;
	if (!test_bit(index, ttbr_bitmap))
		return PTS_INVALID_INDEX;

	/*
	 * Final teardown callers have already drained references to this index.
	 * Keep it allocated until getter cache synchronization and private ASID
	 * invalidation complete. list_lock covers the entire writer operation.
	 */
	_ttbr_invalidate_entry(index);
	pts_clean_ttbr_exec_slot(index);
	if (pool == PTS_TTBR_PRIVATE_POOL)
		flush_tlb_all();

	__clear_bit(index, ttbr_bitmap);
	if (!pts_ptbr_linear)
		pts_push_ttbr_slot(pool, index);
#ifdef CONFIG_PTS_TEST
	pts_ttbr_pool_used[pool]--;
#endif
	return 0;
}

static u64 pts_free_ttbr(u64 index, u16 sync,
			struct pts_ptbr_occupancy *before)
{
	unsigned long flags;
	u64 ret;

	if (pts_monitor_pgd_ready && sync)
		pts_call_common(monitor_pgd_index,
				(void (*)(void))sync_pgd_vmalloc,
				(unsigned long []) {
					(unsigned long)pts_monitor_pgd
				}, 1, this_cpu_read(pts_monitor_sp));

	raw_spin_lock_irqsave(&list_lock, flags);
	pts_sample_shared_occupancy(before);
	if (pts_monitor_pgd_ready) {
		ret = pts_call_common(monitor_pgd_index,
				      (void (*)(void))pts_recycle_ttbr_slot,
				      (unsigned long []) { index },
				      1, this_cpu_read(pts_monitor_sp));
	} else {
		ret = pts_recycle_ttbr_slot(index);
	}
	raw_spin_unlock_irqrestore(&list_lock, flags);

	return ret;
}

u64 ptbr_free_entry(u64 index, u16 sync)
{
	return pts_free_ttbr(index, sync, NULL);
}
EXPORT_SYMBOL_GPL(ptbr_free_entry);

#ifdef CONFIG_PTS_TEST
u64 ptbr_free_entry_measured(u64 index, struct pts_ptbr_occupancy *before)
{
	return pts_free_ttbr(index, 0, before);
}
#endif

u64 ptbr_get_entry(u64 index)
{
	return _ttbr_get_entry(index);
}
EXPORT_SYMBOL_GPL(ptbr_get_entry);

static unsigned long pts_read_array(const unsigned long *args[],
				    unsigned int arg_cnt,
				    unsigned long *dest)
{
	int i;

	for (i = 0; i < arg_cnt; i++)
		dest[i] = *(unsigned long *)(args[i]);

	return 0;
}

unsigned long pts_call_read(unsigned long index, const unsigned long *args,
			    unsigned int arg_cnt, unsigned long *dest,
			    void *sp)
{
	return pts_call_common(index, (void (*)(void))pts_read_array,
			       (unsigned long []) {
				       (unsigned long)args,
				       (unsigned long)arg_cnt,
				       (unsigned long)dest
			       }, 3, sp);
}

s64 pts_call_common(unsigned long index, void (*func)(void),
		    const unsigned long *args, unsigned int arg_cnt, void *sp)
{
	unsigned long vec[6] = { 0, 0, 0, 0, 0, 0 };
	unsigned long ret;
	unsigned long flags;
	void *call_sp;
	u64 *idx_ptr;
	u64 idx;
	u16 nested_count;
	unsigned int i;

	if (!func)
		return -ENULLPTSCALL;

	for (i = 0; i < arg_cnt && i < 6; i++)
		vec[i] = args[i];

	ret = 0;
	idx_ptr = &current->thread.kpgd_index;
	idx = *idx_ptr;

	if (index == 0 || idx == index) {
		pts_common_fn_t fn = (pts_common_fn_t)func;

		ret = fn(vec[0], vec[1], vec[2], vec[3], vec[4], vec[5]);
		return ret;
	}

	/* Select all per-CPU state only after pinning this execution to a CPU. */
	local_irq_save(flags);
	nested_count = __this_cpu_inc_return(pts_nested_count);
	if (nested_count == 1) {
		call_sp = __this_cpu_read(pts_monitor_sp);
		if (!call_sp)
			call_sp = sp;
	} else {
		/* A nested transition continues below the current PTS frame. */
		call_sp = NULL;
	}

	if (unlikely(nested_count == 1 && !call_sp)) {
		ret = -ENOMEM;
		goto out;
	}

	ret = __pts_call_common(index, func, vec, idx_ptr, call_sp);

out:
	__this_cpu_dec(pts_nested_count);
	local_irq_restore(flags);

	return ret;
}
EXPORT_SYMBOL_GPL(pts_call_common);

static void pts_switch_task_domain(u64 index)
{
	struct mm_struct *mm;
	unsigned long flags;

	local_irq_save(flags);
	mm = current->active_mm;
	WRITE_ONCE(current->thread.kpgd_index, index);
	if (mm && mm != &init_mm) {
		/* Validate/refresh the mm ASID and honor pending rollover flushes. */
		check_and_switch_context(mm, index);
		/* PTS_LKM is unavailable with software TTBR0 PAN (see Kconfig). */
		if (WARN_ON_ONCE(system_uses_ttbr0_pan()))
			cpu_do_switch_mm(mm->pgd_index, mm, index);
	} else {
		pts_install_init_mm_domain(index);
	}
	local_irq_restore(flags);
}

s64 pts_call_module(unsigned long index, void (*func)(void),
		    const unsigned long *args, unsigned int arg_cnt, void *sp)
{
	unsigned long vec[6] = { 0 };
	pts_common_fn_t fn = (pts_common_fn_t)func;
	u64 previous_index;
	s64 ret;
	unsigned int i;

	(void)sp;
	if (!func)
		return -ENULLPTSCALL;
	if (!pts_is_private_index(index))
		return -EINVAL;

	for (i = 0; i < arg_cnt && i < ARRAY_SIZE(vec); i++)
		vec[i] = args[i];

	previous_index = READ_ONCE(current->thread.kpgd_index);
	if (previous_index == index)
		return fn(vec[0], vec[1], vec[2], vec[3], vec[4], vec[5]);

	pts_switch_task_domain(index);
	ret = fn(vec[0], vec[1], vec[2], vec[3], vec[4], vec[5]);
	pts_switch_task_domain(previous_index);

	return ret;
}
EXPORT_SYMBOL_GPL(pts_call_module);

void pts_install_init_mm_domain(u64 index)
{
	u16 asid = pts_is_private_index(index) ?
		pts_asid_for_index(index) : 0;
	u16 cnp = !pts_is_private_index(index) && system_supports_cnp();

	ttbr0_install_ptbr_by_index(2, 0, 0);
	ttbr1_install_ptbr_by_index(index, asid, cnp);
	isb();
	post_ttbr_update_workaround();
}

inline void ttbr1_install_ptbr_by_index(u64 index, u16 asid, u16 cnp)
{
	_ttbr1_write_by_index_with_fields(index, asid, cnp);
}

inline void ttbr0_install_ptbr_by_index(u64 index, u16 asid, u16 cnp)
{
	_ttbr0_write_by_index_with_fields(index, asid, cnp);
}

#if defined(CONFIG_PTS_LKM) || defined(CONFIG_PTS_BPF)
static long pts_copy_common_root_checked(pgd_t *root)
{
	unsigned long flags;
	int ret;

	ret = pts_owner_begin_copy(root, init_mm.pgd, PAGE_SIZE / sizeof(*root),
				   PTS_OWNER_PGD, &flags);
	if (ret)
		return ret;
	memcpy(root, init_mm.pgd, PAGE_SIZE);
	pts_owner_end_writes(flags);
	return 0;
}

static int pts_copy_common_root(pgd_t *root)
{
	long ret;

	if (!pts_owner_checking()) {
		memcpy(root, init_mm.pgd, PAGE_SIZE);
		return 0;
	}
	if (!READ_ONCE(pts_monitor_pgd_ready))
		return -EOPNOTSUPP;

	preempt_disable();
	ret = pts_call_common(monitor_pgd_index,
			      (void (*)(void))pts_copy_common_root_checked,
			      (unsigned long[]){ (unsigned long)root },
			      1, this_cpu_read(pts_monitor_sp));
	preempt_enable();
	return ret;
}

struct pts_hidden_pte {
	unsigned long addr;
	pte_t old;
	struct list_head node;
};

static void pts_restore_hidden_ptes(struct list_head *hidden_ptes)
{
	struct pts_hidden_pte *hp;
	struct pts_hidden_pte *hp_next;
	bool restored = false;

	list_for_each_entry_safe(hp, hp_next, hidden_ptes, node) {
		pte_t *pte = lookup_pte(init_mm.pgd, hp->addr);

		if (unlikely(!pte))
			panic("PTS: lost common PTE while restoring %#lx\n",
			      hp->addr);

		WRITE_ONCE(*pte, hp->old);
		restored = true;

		list_del(&hp->node);
		kfree(hp);
	}

	if (restored)
		flush_tlb_all();
}

static void pts_free_private_pt_pages(struct list_head *pt_pages)
{
	struct pts_pt_page *pp;
	struct pts_pt_page *pp_next;

	list_for_each_entry_safe(pp, pp_next, pt_pages, node) {
		if (pp->page)
			free_page((unsigned long)pp->page);
		list_del(&pp->node);
		kfree(pp);
	}
}
#endif

#ifdef CONFIG_PTS_LKM
static bool pts_module_supported(const struct module *mod)
{
	return mod && (!strcmp(mod->name, "dm_zero") ||
		       !strcmp(mod->name, "null_blk") ||
		       !strcmp(mod->name, "veth") ||
		       !strcmp(mod->name, "macb"));
}

static inline bool pts_module_prepared(const struct module *mod)
{
	return mod && mod->pts_pgd && mod->ptbr_index;
}

static void pts_module_inflight_release(struct percpu_ref *ref)
{
	struct module *mod = container_of(ref, struct module, pts_inflight);

	complete(&mod->pts_inflight_done);
}

static int pts_module_publish(struct module *mod)
{
	u64 index;
	int ret;

	init_completion(&mod->pts_inflight_done);
	ret = percpu_ref_init(&mod->pts_inflight,
			      pts_module_inflight_release, 0, GFP_KERNEL);
	if (ret)
		return ret;

	index = ptbr_add_entry(phys_to_ttbr(virt_to_phys(mod->pts_pgd)),
			       true, true);
	if (index == PTS_INVALID_INDEX) {
		percpu_ref_exit(&mod->pts_inflight);
		return -ENOSPC;
	}

	/* pts_module_get() acquires the slot and its live callback ref. */
	smp_store_release(&mod->ptbr_index, index);
	return 0;
}

typedef int (*pts_module_page_fn_t)(struct module *mod, unsigned long addr,
				    void *data);

static int pts_module_for_each_private_page(struct module *mod,
					    pts_module_page_fn_t fn,
					    void *data)
{
	unsigned long mod_start = (unsigned long)mod;
	unsigned long mod_end = mod_start + sizeof(*mod);
	int t;

	for (t = 0; t < MOD_MEM_NUM_TYPES; t++) {
		unsigned long base = (unsigned long)mod->mem[t].base;
		unsigned long size = mod->mem[t].size;
		unsigned long addr;
		int ret;

		if (t != MOD_TEXT)
			continue;
		if (!base || !size)
			continue;

		for (addr = base & PAGE_MASK; addr < base + size;
		     addr += PAGE_SIZE) {
			/* struct module must remain reachable from the common PGD. */
			if (addr + PAGE_SIZE > mod_start && addr < mod_end)
				continue;

			ret = fn(mod, addr, data);
			if (ret)
				return ret;
		}
	}

	return 0;
}

static int pts_module_build_private_page(struct module *mod,
					 unsigned long addr, void *data)
{
	pte_t *common_pte;
	pte_t *private_pte;
	pte_t common;
	pte_t private;
	int ret;

	(void)data;
	ret = setup_private_4k_view(mod->pts_pgd, init_mm.pgd, addr,
				    &mod->pts_pt_pages);
	if (ret)
		return ret;

	common_pte = lookup_pte(init_mm.pgd, addr);
	private_pte = lookup_pte(mod->pts_pgd, addr);
	if (!common_pte || !private_pte || common_pte == private_pte)
		return -EINVAL;

	common = READ_ONCE(*common_pte);
	private = READ_ONCE(*private_pte);
	if (!pte_present(common) || !pte_present(private) ||
	    pte_pfn(common) != pte_pfn(private))
		return -EINVAL;

	return 0;
}

struct pts_module_private_ranges {
	/* Excluding struct module can divide MOD_TEXT into two ranges. */
	struct pts_owner_range ranges[2];
	size_t count;
};

static int pts_module_add_private_page(struct module *mod, unsigned long addr,
				       void *data)
{
	struct pts_module_private_ranges *layout = data;
	struct pts_owner_range *range;
	unsigned long end;

	if (check_add_overflow(addr, PAGE_SIZE, &end))
		return -EOVERFLOW;
	if (layout->count && layout->ranges[layout->count - 1].end == addr) {
		layout->ranges[layout->count - 1].end = end;
		return 0;
	}
	if (layout->count == ARRAY_SIZE(layout->ranges))
		return -E2BIG;

	range = &layout->ranges[layout->count++];
	range->start = addr;
	range->end = end;
	return 0;
}

static int pts_module_seal_owned(struct module *mod)
{
	struct pts_module_private_ranges layout = {};
	int ret;

	ret = pts_module_for_each_private_page(mod,
					      pts_module_add_private_page, &layout);
	if (ret)
		return ret;
	if (!layout.count)
		return -EINVAL;
	ret = pts_owner_register(mod->pts_pgd, layout.ranges, layout.count,
				 &mod->pts_owner_id);
	if (ret)
		return ret;

	ret = pts_module_publish(mod);
	if (ret) {
		pts_owner_unregister(mod->pts_pgd, mod->pts_owner_id);
		mod->pts_owner_id = 0;
		return ret;
	}

	WRITE_ONCE(mod->pts_sealed, true);
	return 0;
}

struct pts_module_hide_ctx {
	bool hidden;
};

static int pts_module_hide_common_page(struct module *mod,
				       unsigned long addr, void *data)
{
	struct pts_module_hide_ctx *ctx = data;
	struct pts_hidden_pte *hp;
	pte_t *common_pte;
	pte_t *private_pte;
	pte_t common;
	pte_t private;

	common_pte = lookup_pte(init_mm.pgd, addr);
	private_pte = lookup_pte(mod->pts_pgd, addr);
	if (!common_pte || !private_pte || common_pte == private_pte)
		return -EINVAL;

	common = READ_ONCE(*common_pte);
	private = READ_ONCE(*private_pte);
	if (!pte_present(common) || !pte_present(private) ||
	    pte_pfn(common) != pte_pfn(private))
		return -EINVAL;

	hp = kmalloc(sizeof(*hp), GFP_KERNEL);
	if (!hp)
		return -ENOMEM;

	/*
	 * This updates the common CPU mapping. Per-page DMA protection
	 * requires explicit range registration and a page pinned for the
	 * lifetime of the deny-list entry.
	 */

	hp->addr = addr;
	hp->old = common;
	list_add(&hp->node, &mod->pts_hidden_ptes);

	WRITE_ONCE(*common_pte,
		   clear_pte_bit(common, __pgprot(PTE_VALID)));
	ctx->hidden = true;

	return 0;
}

int pts_module_prepare(struct module *mod)
{
	pgd_t *pgd;
	bool owned;
	int ret;

	if (!mod)
		return 0;
	WRITE_ONCE(mod->ptbr_index, 0);
	mod->pts_pgd = NULL;
	mod->pts_sealed = false;
	mod->pts_owner_id = 0;
	owned = pts_owner_enabled(PTS_OWNER_LKM);
	if (!pts_module_supported(mod))
		return owned ? -EOPNOTSUPP : 0;
	if (owned) {
		ret = pts_owner_prepare_arch();
		if (ret)
			return ret;
	}

	pgd = (pgd_t *)__get_free_page(GFP_KERNEL | __GFP_ZERO);
	if (!pgd)
		return -ENOMEM;

	ret = pts_copy_common_root(pgd);
	if (ret) {
		free_page((unsigned long)pgd);
		return ret;
	}

	mod->pts_pgd = pgd;
	INIT_LIST_HEAD(&mod->pts_hidden_ptes);
	INIT_LIST_HEAD(&mod->pts_pt_pages);
	mod->sp_base = NULL;
	mod->sp = NULL;

	/*
	 * Build every private table descriptor before publishing this domain.
	 * Once ptbr_index is visible, callbacks may run concurrently and a live
	 * descriptor replacement would require break-before-make maintenance.
	 */
	ret = pts_module_for_each_private_page(mod,
					       pts_module_build_private_page, NULL);
	if (ret)
		goto rollback;

	alloc_pts_stack(&mod->sp_base, &mod->sp);
	if (!mod->sp) {
		ret = -ENOMEM;
		goto rollback;
	}

	/* The owned root stays staged until seal checks and claims its PFNs. */
	if (owned)
		return 0;
	ret = pts_module_publish(mod);
	if (!ret)
		return 0;

rollback:
	free_pts_stack(&mod->sp_base, &mod->sp);
	pts_free_private_pt_pages(&mod->pts_pt_pages);
	free_page((unsigned long)pgd);
	mod->pts_pgd = NULL;
	WRITE_ONCE(mod->ptbr_index, 0);
	return ret;
}
EXPORT_SYMBOL_GPL(pts_module_prepare);

int pts_module_seal_core(struct module *mod)
{
	struct pts_module_hide_ctx ctx = { };
	int ret;

	if (!mod || !mod->pts_pgd || mod->pts_sealed)
		return 0;
	if (pts_owner_enabled(PTS_OWNER_LKM))
		return pts_module_seal_owned(mod);
	if (!pts_module_prepared(mod))
		return 0;

	ret = pts_module_for_each_private_page(mod,
					       pts_module_hide_common_page, &ctx);
	if (ret)
		goto rollback;
	if (ctx.hidden)
		flush_tlb_all();

	mod->pts_sealed = true;

	return 0;

rollback:
	pts_restore_hidden_ptes(&mod->pts_hidden_ptes);
	return ret;
}
EXPORT_SYMBOL_GPL(pts_module_seal_core);

void pts_module_unseal(struct module *mod)
{
	if (!pts_module_prepared(mod) || !mod->pts_sealed)
		return;
	if (mod->pts_owner_id) {
		WRITE_ONCE(mod->pts_sealed, false);
		percpu_ref_kill(&mod->pts_inflight);
		wait_for_completion(&mod->pts_inflight_done);
		return;
	}

	pts_restore_hidden_ptes(&mod->pts_hidden_ptes);
	mod->pts_sealed = false;
}
EXPORT_SYMBOL_GPL(pts_module_unseal);

void pts_module_free(struct module *mod)
{
	u64 index;

	if (!mod || !mod->pts_pgd)
		return;
	if (mod->pts_sealed)
		pts_module_unseal(mod);

	/*
	 * Stop new callback-domain references and wait for hardirq, softirq and
	 * sleepable callbacks (including nested same-domain calls) to leave.
	 */
	index = smp_load_acquire(&mod->ptbr_index);
	if (index) {
		if (!mod->pts_owner_id) {
			percpu_ref_kill(&mod->pts_inflight);
			wait_for_completion(&mod->pts_inflight_done);
		}
		WRITE_ONCE(mod->ptbr_index, 0);
		if (ptbr_free_entry(index, true))
			panic("PTS: failed to remove TTBR slot for module %s\n",
			      mod->name);
		percpu_ref_exit(&mod->pts_inflight);
	}
	if (mod->pts_owner_id) {
		pts_owner_unregister(mod->pts_pgd, mod->pts_owner_id);
		mod->pts_owner_id = 0;
	}

	pts_free_private_pt_pages(&mod->pts_pt_pages);
	free_page((unsigned long)mod->pts_pgd);
	free_pts_stack(&mod->sp_base, &mod->sp);
	mod->pts_pgd = NULL;
}
EXPORT_SYMBOL_GPL(pts_module_free);

int pts_invoke_isolated(struct pts_call_args *pargs)
{
	struct module *target_mod;
	pts_isolated_fn_t fn;

	target_mod = pts_module_get((unsigned long)pargs->func);
	if (!pts_module_active(target_mod)) {
		fn = pargs->func;
		pargs->ret = fn(pargs->args[0], pargs->args[1],
				pargs->args[2], pargs->args[3],
				pargs->args[4], pargs->args[5]);
		return 0;
	}

	fn = pargs->func;
	pargs->ret = pts_module_call(target_mod,
				     (void (*)(void))fn, pargs->args,
				     ARRAY_SIZE(pargs->args), target_mod->sp);

	return 0;
}
EXPORT_SYMBOL(pts_invoke_isolated);
#endif /* CONFIG_PTS_LKM */

void alloc_pts_stack(void **sp_base, void **sp_top)
{
	void *base;
	void *top;

	base = kmalloc(PTS_STACK_SIZE + 64, GFP_KERNEL);
	if (!base) {
		*sp_base = NULL;
		*sp_top = NULL;
		return;
	}

	top = (void *)ALIGN_DOWN((unsigned long)base + PTS_STACK_SIZE + 64,
				 16);
	*sp_base = base;
	*sp_top = top;
}

void free_pts_stack(void **sp_base, void **sp_top)
{
	if (!sp_base || !*sp_base)
		return;

	kfree(*sp_base);
	*sp_base = NULL;
	*sp_top = NULL;
}

#ifdef CONFIG_PTS_BPF
static int pts_bpf_publish_root(struct bpf_prog *bpf)
{
	u64 index;

	index = ptbr_add_entry(phys_to_ttbr(virt_to_phys(bpf->pts_pgd)),
			       true, true);
	if (index == PTS_INVALID_INDEX)
		return -ENOSPC;
	bpf->ptbr_index = index;
	return 0;
}

int pts_bpf_prepare(struct bpf_prog *bpf)
{
	pgd_t *pgd;
	void *sp_base;
	void *sp_top;
	bool owned;
	int ret;

	if (!bpf)
		return 0;
	owned = pts_owner_enabled(PTS_OWNER_BPF);
	bpf->pts_owner_id = 0;
	if (owned) {
		ret = pts_owner_prepare_arch();
		if (ret)
			return ret;
	}

	pgd = (pgd_t *)__get_free_page(GFP_KERNEL | __GFP_ZERO);
	if (!pgd)
		return -ENOMEM;

	ret = pts_copy_common_root(pgd);
	if (ret) {
		free_page((unsigned long)pgd);
		return ret;
	}

	bpf->pts_pgd = pgd;
	bpf->ptbr_index = 0;
	bpf->pts_sealed = false;

	if (!owned) {
		ret = pts_bpf_publish_root(bpf);
		if (ret)
			goto free_root;
	}

	alloc_pts_stack(&sp_base, &sp_top);
	if (!sp_top) {
		if (bpf->ptbr_index && ptbr_free_entry(bpf->ptbr_index, true))
			panic("PTS: failed to remove BPF TTBR slot during prepare rollback\n");
		ret = -ENOMEM;
		goto free_root;
	}
	bpf->sp = sp_top;
	bpf->sp_base = sp_base;

	INIT_LIST_HEAD(&bpf->pts_hidden_ptes);
	INIT_LIST_HEAD(&bpf->pts_pt_pages);

	return 0;

free_root:
	free_page((unsigned long)pgd);
	bpf->pts_pgd = NULL;
	bpf->ptbr_index = 0;
	return ret;
}
EXPORT_SYMBOL_GPL(pts_bpf_prepare);

static int pts_bpf_seal_owned(struct bpf_prog *bpf, unsigned long entry,
			      unsigned long size)
{
	struct pts_owner_range range;
	unsigned long addr, end;
	int ret;

	/* The ARM JIT allocates a page-exclusive image per function. */
	if (!bpf->jited || !bpf->aux || bpf->aux->real_func_cnt > 1)
		return -EOPNOTSUPP;
	if (check_add_overflow(entry, size, &end) ||
	    check_add_overflow(end, PAGE_SIZE - 1, &end))
		return -EOVERFLOW;
	range.start = entry & PAGE_MASK;
	range.end = end & PAGE_MASK;

	for (addr = range.start; addr < range.end; addr += PAGE_SIZE) {
		ret = setup_private_4k_view(bpf->pts_pgd, init_mm.pgd, addr,
					    &bpf->pts_pt_pages);
		if (ret)
			return ret;
	}
	ret = pts_owner_register(bpf->pts_pgd, &range, 1, &bpf->pts_owner_id);
	if (ret)
		return ret;
	ret = pts_bpf_publish_root(bpf);
	if (ret)
		return ret;

	WRITE_ONCE(bpf->pts_sealed, true);
	return 0;
}

int pts_bpf_seal_core(struct bpf_prog *bpf)
{
	unsigned long bpf_jit_entry = (unsigned long)bpf->bpf_func;
	unsigned long bpf_jit_entry_size = bpf->jited_len;
	unsigned long addr;
	bool owned = pts_owner_enabled(PTS_OWNER_BPF);
	int ret;

	if (bpf->pts_sealed)
		return 0;

	if (owned) {
		if (bpf_jit_entry && bpf_jit_entry_size)
			ret = pts_bpf_seal_owned(bpf, bpf_jit_entry, bpf_jit_entry_size);
		else
			ret = -EINVAL;
		if (ret)
			pts_bpf_free(bpf);
		return ret;
	}
	if (!bpf_jit_entry || !bpf_jit_entry_size)
		return -EINVAL;

	for (addr = bpf_jit_entry & PAGE_MASK;
	     addr < bpf_jit_entry + bpf_jit_entry_size; addr += PAGE_SIZE) {
		struct pts_hidden_pte *hp;
		pte_t old;
		pte_t *pte;

		ret = setup_private_4k_view(bpf->pts_pgd, init_mm.pgd, addr,
					    &bpf->pts_pt_pages);
		if (ret)
			goto rollback;

		pte = lookup_pte(init_mm.pgd, addr);
		if (!pte) {
			ret = -EINVAL;
			goto rollback;
		}

		old = READ_ONCE(*pte);
		if (!pte_present(old))
			continue;

		hp = kmalloc(sizeof(*hp), GFP_KERNEL);
		if (!hp) {
			ret = -ENOMEM;
			goto rollback;
		}

		/*
		 * This removes the common CPU mapping of the JIT page.
		 * DMA protection requires explicit range registration and a
		 * page pinned for the lifetime of the deny-list entry.
		 */

		hp->addr = addr;
		hp->old = old;
		list_add(&hp->node, &bpf->pts_hidden_ptes);

		WRITE_ONCE(*pte, clear_pte_bit(old, __pgprot(PTE_VALID)));
	}

	flush_tlb_kernel_range(bpf_jit_entry & PAGE_MASK,
			       (bpf_jit_entry + bpf_jit_entry_size +
				PAGE_SIZE - 1) & PAGE_MASK);

	bpf->pts_sealed = true;

	return 0;

rollback:
	pts_restore_hidden_ptes(&bpf->pts_hidden_ptes);
	return ret;
}
EXPORT_SYMBOL_GPL(pts_bpf_seal_core);

void pts_bpf_unseal(struct bpf_prog *bpf)
{
	if (!bpf || !bpf->pts_sealed)
		return;

	if (!bpf->pts_owner_id)
		pts_restore_hidden_ptes(&bpf->pts_hidden_ptes);
	WRITE_ONCE(bpf->pts_sealed, false);
}
EXPORT_SYMBOL_GPL(pts_bpf_unseal);

void pts_bpf_free(struct bpf_prog *bpf)
{
	if (!bpf || !bpf->pts_pgd)
		return;
	if (bpf->pts_sealed)
		pts_bpf_unseal(bpf);

	if (bpf->ptbr_index && ptbr_free_entry(bpf->ptbr_index, true))
		panic("PTS: failed to remove TTBR slot for BPF program\n");
	if (bpf->pts_owner_id) {
		pts_owner_unregister(bpf->pts_pgd, bpf->pts_owner_id);
		bpf->pts_owner_id = 0;
	}

	pts_free_private_pt_pages(&bpf->pts_pt_pages);
	free_page((unsigned long)bpf->pts_pgd);
	free_pts_stack(&bpf->sp_base, &bpf->sp);

	bpf->pts_pgd = NULL;
	bpf->ptbr_index = 0;
}
EXPORT_SYMBOL_GPL(pts_bpf_free);
#endif /* CONFIG_PTS_BPF */

#ifdef CONFIG_PTS
static struct pts_entry_store pts_arm64_entry_table
	__section(".trp.bss.entries") __aligned(64);

static bool pts_arm64_entry_root_valid(unsigned long index, u64 address)
{
	unsigned long bytes = (unsigned long)ttbr_exec_list_end -
			      (unsigned long)ttbr_exec_list;

	return pts_is_private_index(index) &&
	       index < bytes / PTS_TTBR_EXEC_ENTRY_SIZE &&
	       address && !(address & ~PHYS_MASK) && IS_ALIGNED(address, PGD_SIZE);
}

static long pts_arm64_entry_set_pte(unsigned long ptep, unsigned long value)
{
	return set_pte_raw((pte_t *)ptep, value, PTS_OWNER_PTE);
}

static const struct pts_entry_spec pts_arm64_monitor_entries[] __initconst = {
	{ PTS_MON_PT_ALLOC, (pts_entry_fn)_ttbr_add_entry },
	{ PTS_MON_PT_FREE, (pts_entry_fn)pts_recycle_ttbr_slot },
	{ PTS_MON_SET_PTE, (pts_entry_fn)pts_arm64_entry_set_pte },
	{ PTS_MON_SET_PMD, (pts_entry_fn)set_pmd_raw },
#if CONFIG_PGTABLE_LEVELS > 2
	{ PTS_MON_SET_PUD, (pts_entry_fn)set_pud_raw },
#endif
#if CONFIG_PGTABLE_LEVELS > 3
	{ PTS_MON_WRITE_ROOT, (pts_entry_fn)set_p4d_raw },
#endif
	{ PTS_MON_PTE_GET_CLEAR, (pts_entry_fn)ptep_get_and_clear_raw },
	{ PTS_MON_SET_PTES, (pts_entry_fn)pts_set_ptes_raw },
	{ PTS_MON_MIRROR_VA, (pts_entry_fn)mirror_va },
	{ PTS_MON_READ_ARRAY, (pts_entry_fn)pts_read_array },
#if defined(CONFIG_PTS_LKM) || defined(CONFIG_PTS_BPF)
	{ PTS_MON_COPY_ROOT, (pts_entry_fn)pts_copy_common_root_checked },
#endif
};

int __init pts_arm64_entry_prepare_monitor(unsigned long index, u64 address)
{
	struct pts_entry_spec specs[PTS_ENTRY_MAX_FUNCTIONS];
	size_t count = ARRAY_SIZE(pts_arm64_monitor_entries);
	int nr;

	if (!pts_arm64_entry_root_valid(index, address))
		return -EINVAL;
	memcpy(specs, pts_arm64_monitor_entries, sizeof(pts_arm64_monitor_entries));
	nr = pts_mm_entry_specs(specs + count, ARRAY_SIZE(specs) - count);
	if (nr < 0)
		return nr;
	count += nr;
	nr = pts_owner_entry_specs(specs + count, ARRAY_SIZE(specs) - count);
	if (nr < 0)
		return nr;
	count += nr;
	return pts_entry_register(&pts_arm64_entry_table, PTS_ENTRY_MONITOR,
				  index, address, specs, count);
}

int __init pts_arm64_entry_prepare_manager(unsigned long index, u64 address,
					 const struct pts_entry_spec *specs,
					 size_t count)
{
	if (!pts_arm64_entry_root_valid(index, address))
		return -EINVAL;
	return pts_entry_register(&pts_arm64_entry_table, PTS_ENTRY_MANAGER,
				  index, address, specs, count);
}

int pts_arm64_entry_resolve(unsigned long validated_index, u64 validated_address,
			   unsigned long function_number, pts_entry_fn *entry)
{
	return pts_entry_resolve(&pts_arm64_entry_table, validated_index,
				 validated_address, function_number, entry);
}
#endif /* CONFIG_PTS */
