// arch/x86/pts.c
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/string.h>
#include <linux/kallsyms.h>
#include <linux/export.h>
#include <linux/overflow.h>
#include <linux/percpu.h>
#include <linux/pfn.h>
#include <linux/preempt.h>
#include <linux/pts_ownership.h>
#ifdef CONFIG_PTS_BPF
#include <linux/filter.h>
#endif

#include <asm/mmu_context.h>
#include <asm/page.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#include <asm/processor.h>
#include <asm/processor-flags.h>

#include <linux/pts.h>
#include <asm/pts.h>
#include <asm/pts_entry.h>

extern u64 _tlb_alloc_cr3_entry(u64 cr3, bool set_asid);

extern u64 _tlb_free_cr3_entry(u64 index);
extern u64 _tlb_get_cr3_entry(u64 index);

int pts_monitor_pgd_ready = 0;
unsigned long pts_monitor_pgd_pa = 0;

/* Keep the instruction-slot geometry synchronized with arch/x86/x86_trp.S. */
#define PTS_X86_PT_IMM_ENTRY_BYTES	20UL
#define PTS_X86_PT_IMM_VALUE_OFFSET	2UL
#define PTS_X86_CR3_ENTRY_BYTES		sizeof(u64)
#define PTS_X86_CR3_NR_ENTRIES		PTS_X86_PTBR_CAPACITY
#define PTS_X86_CR3_BITMAP_QWORDS	(PTS_X86_CR3_NR_ENTRIES / 64)
#define PTS_X86_CR3_PCID_MASK		0xfffULL

notrace int pts_x86_scan_mapping(phys_addr_t phys, size_t len,
			 struct pts_x86_scan_result *result)
{
	phys_addr_t last;
	unsigned long first_pfn, last_pfn, pfn;

	pts_x86_clear_scan_result(result, len);
	if (!len)
		return 0;
	if (check_add_overflow(phys, len - 1, &last))
		return -EOVERFLOW;

	first_pfn = PHYS_PFN(phys);
	last_pfn = PHYS_PFN(last);
	for (pfn = first_pfn; ; pfn++) {
		if (!pfn_valid(pfn))
			return -EFAULT;
		if (pfn == last_pfn)
			break;
	}

	return pts_x86_scan_instructions(__va(phys), len, result);
}
EXPORT_SYMBOL_GPL(pts_x86_scan_mapping);

#define PTS_X86_BOUNDARY_CONTEXT	(PTS_X86_MAX_INSN_SIZE - 1)
#define PTS_X86_BOUNDARY_WINDOW		(2 * PTS_X86_BOUNDARY_CONTEXT)

static notrace int
pts_x86_read_table_entry(phys_addr_t table, unsigned long index, u64 *entry)
{
	phys_addr_t entry_phys;

	if (!IS_ALIGNED(table, PAGE_SIZE) || index >= PTRS_PER_PTE ||
	    !pfn_valid(PHYS_PFN(table)) ||
	    check_add_overflow(table, index * sizeof(*entry), &entry_phys) ||
	    PHYS_PFN(entry_phys) != PHYS_PFN(table))
		return -EFAULT;

	*entry = READ_ONCE(*(u64 *)__va(entry_phys));
	return 0;
}

static notrace int
pts_x86_descend_table(u64 entry, phys_addr_t *table, bool *executable)
{
	phys_addr_t next = entry & PTE_PFN_MASK;

	if (!(entry & _PAGE_PRESENT))
		return -ENOENT;
	/* x86 has no PGD/P4D leaves; callers handle PUD/PMD leaves first. */
	if (entry & _PAGE_PSE)
		return -EFAULT;
	if (entry & _PAGE_NX)
		*executable = false;
	if (!IS_ALIGNED(next, PAGE_SIZE) || !pfn_valid(PHYS_PFN(next)))
		return -EFAULT;

	*table = next;
	return 0;
}

/*
 * Resolve one byte through a physically identified page table.  The monitor
 * callback authorizes the root separately; the checks here only ensure that
 * every page-table dereference uses a valid RAM direct-map address.  NX is
 * accumulated across all paging levels.
 */
static notrace int
pts_x86_read_exec_byte(phys_addr_t pgd_phys, unsigned long address, u8 *byte)
{
	phys_addr_t table = pgd_phys, leaf_phys;
	unsigned long leaf_size;
	bool executable = true;
	u64 entry;
	int ret;

	ret = pts_x86_read_table_entry(table, pgd_index(address), &entry);
	if (ret)
		return ret;
	ret = pts_x86_descend_table(entry, &table, &executable);
	if (ret)
		return ret;

	if (pgtable_l5_enabled()) {
		ret = pts_x86_read_table_entry(table, p4d_index(address), &entry);
		if (ret)
			return ret;
		ret = pts_x86_descend_table(entry, &table, &executable);
		if (ret)
			return ret;
	}

	ret = pts_x86_read_table_entry(table, pud_index(address), &entry);
	if (ret)
		return ret;
	if (!(entry & _PAGE_PRESENT))
		return -ENOENT;
	if (entry & _PAGE_NX)
		executable = false;
	if (entry & _PAGE_PSE) {
		leaf_phys = (phys_addr_t)pud_pfn(native_make_pud(entry)) <<
			    PAGE_SHIFT;
		leaf_size = PUD_SIZE;
		goto leaf;
	}
	ret = pts_x86_descend_table(entry, &table, &executable);
	if (ret)
		return ret;

	ret = pts_x86_read_table_entry(table, pmd_index(address), &entry);
	if (ret)
		return ret;
	if (!(entry & _PAGE_PRESENT))
		return -ENOENT;
	if (entry & _PAGE_NX)
		executable = false;
	if (entry & _PAGE_PSE) {
		leaf_phys = (phys_addr_t)pmd_pfn(native_make_pmd(entry)) <<
			    PAGE_SHIFT;
		leaf_size = PMD_SIZE;
		goto leaf;
	}
	ret = pts_x86_descend_table(entry, &table, &executable);
	if (ret)
		return ret;

	ret = pts_x86_read_table_entry(table, pte_index(address), &entry);
	if (ret)
		return ret;
	if (!(entry & _PAGE_PRESENT))
		return -ENOENT;
	if (entry & _PAGE_NX)
		executable = false;
	leaf_phys = (phys_addr_t)pte_pfn(native_make_pte(entry)) << PAGE_SHIFT;
	leaf_size = PAGE_SIZE;

leaf:
	if (!executable)
		return -ENOENT;
	if (check_add_overflow(leaf_phys, address & (leaf_size - 1),
			       &leaf_phys) ||
	    !pfn_valid(PHYS_PFN(leaf_phys)))
		return -EFAULT;

	*byte = READ_ONCE(*(u8 *)__va(leaf_phys));
	return 0;
}

/* Reject only instructions which actually span @boundary in @window. */
static notrace int
pts_x86_scan_crossing_boundary(const u8 *window, size_t len, size_t boundary,
			       struct pts_x86_scan_result *result)
{
	size_t offset;

	for (offset = 0; offset < boundary; offset++) {
		struct pts_x86_scan_result candidate;

		pts_x86_clear_scan_result(&candidate, len - offset);
		if (pts_x86_scan_one(window + offset, len - offset,
				     &candidate) != -EPERM)
			continue;
		if (offset + candidate.length <= boundary)
			continue;

		candidate.offset = offset;
		if (result)
			*result = candidate;
		return -EPERM;
	}

	return 0;
}

static notrace int
pts_x86_collect_left_context(phys_addr_t pgd_phys, unsigned long address,
			     u8 *context, size_t *context_len)
{
	size_t count = 0;

	while (count < PTS_X86_BOUNDARY_CONTEXT && address > count) {
		u8 byte;
		int ret;

		ret = pts_x86_read_exec_byte(pgd_phys, address - count - 1,
					     &byte);
		if (ret == -ENOENT)
			break;
		if (ret)
			return ret;
		context[PTS_X86_BOUNDARY_CONTEXT - count - 1] = byte;
		count++;
	}

	memmove(context, context + PTS_X86_BOUNDARY_CONTEXT - count, count);
	*context_len = count;
	return 0;
}

static notrace int
pts_x86_collect_right_context(phys_addr_t pgd_phys, unsigned long address,
			      u8 *context, size_t *context_len)
{
	size_t count = 0;

	while (count < PTS_X86_BOUNDARY_CONTEXT) {
		unsigned long current_address;
		u8 byte;
		int ret;

		if (check_add_overflow(address, count, &current_address))
			break;
		ret = pts_x86_read_exec_byte(pgd_phys, current_address, &byte);
		if (ret == -ENOENT)
			break;
		if (ret)
			return ret;
		context[count++] = byte;
	}

	*context_len = count;
	return 0;
}

/*
 * Scan the prospective extent and its virtual boundaries.  Boundary bytes
 * are resolved independently through the supplied page tables, so adjacent
 * virtual pages need not be physically contiguous.  Matches wholly in an
 * existing neighbour are ignored; that neighbour was outside this update.
 */
static notrace int
pts_x86_validate_exec_mapping_common(phys_addr_t pgd_phys,
				     unsigned long address, phys_addr_t phys,
				     size_t len,
				     struct pts_x86_scan_result *result)
{
	u8 window[PTS_X86_BOUNDARY_WINDOW];
	unsigned long end;
	size_t context_len, new_len;
	int ret;

	pts_x86_clear_scan_result(result, len);
	if (!len)
		return 0;
	if ((address ^ phys) & ~PAGE_MASK)
		return -EINVAL;
	if (check_add_overflow(address, len, &end))
		return -EOVERFLOW;

	ret = pts_x86_scan_mapping(phys, len, result);
	if (ret)
		return ret;

	ret = pts_x86_collect_left_context(pgd_phys, address, window,
					   &context_len);
	if (ret)
		return ret;
	if (context_len) {
		new_len = min_t(size_t, len, PTS_X86_BOUNDARY_CONTEXT);
		memcpy(window + context_len, __va(phys), new_len);
		ret = pts_x86_scan_crossing_boundary(window,
						     context_len + new_len,
						     context_len, result);
		if (ret)
			return ret;
	}

	ret = pts_x86_collect_right_context(pgd_phys, end, window +
						    PTS_X86_BOUNDARY_CONTEXT,
						    &context_len);
	if (ret)
		return ret;
	if (context_len) {
		new_len = min_t(size_t, len, PTS_X86_BOUNDARY_CONTEXT);
		memmove(window + new_len,
			window + PTS_X86_BOUNDARY_CONTEXT, context_len);
		memcpy(window, __va(phys + (len - new_len)), new_len);
		ret = pts_x86_scan_crossing_boundary(window,
						     new_len + context_len,
						     new_len, result);
		if (ret)
			return ret;
	}

	return 0;
}

static notrace bool pts_x86_pgd_is_authorized(phys_addr_t pgd_phys)
{
	phys_addr_t root = pgd_phys & PTE_PFN_MASK;
	unsigned long word;

	if (!pgd_phys || root != pgd_phys || !IS_ALIGNED(root, PAGE_SIZE) ||
	    !pfn_valid(PHYS_PFN(root)))
		return false;
	if (root == (__pa(init_mm.pgd) & PTE_PFN_MASK))
		return true;

	for (word = 0; word < PTS_X86_CR3_BITMAP_QWORDS; word++) {
		/* Pair with slot initialization before bitmap publication. */
		u64 allocated = smp_load_acquire(&cr3_bitmap[word]);

		while (allocated) {
			unsigned long bit = __ffs64(allocated);
			unsigned long index = word * 64 + bit;

			if ((_tlb_get_cr3_entry(index) & PTE_PFN_MASK) == root)
				return true;
			allocated &= allocated - 1;
		}
	}

	return false;
}

static noinline notrace unsigned long
pts_x86_validate_exec_mapping_monitor(unsigned long pgd_phys,
				      unsigned long address,
				      unsigned long phys, unsigned long len,
				      unsigned long unused5,
				      unsigned long unused6)
{
	/* Never write through a result pointer supplied by the common kernel. */
	if (!pts_x86_pgd_is_authorized(pgd_phys))
		return -EACCES;
	return (long)pts_x86_validate_exec_mapping_common(pgd_phys, address,
							  phys, len, NULL);
}

int pts_x86_validate_exec_mapping(phys_addr_t pgd_phys,
				  unsigned long address, phys_addr_t phys,
				  size_t len,
				  struct pts_x86_scan_result *result)
{
	if (pts_monitor_pgd_ready && READ_ONCE(monitor_pgd_index)) {
		int ret;

		ret = (long)pts_call_common(monitor_pgd_index,
				(void (*)(void))pts_x86_validate_exec_mapping_monitor,
				(unsigned long []) { pgd_phys, address, phys, len },
				4, this_cpu_read(pts_monitor_sp));
		/* Diagnostic output is deliberately produced in the common view. */
		if (result)
			(void)pts_x86_validate_exec_mapping_common(pgd_phys,
							    address, phys, len,
							    result);
		return ret;
	}

	return pts_x86_validate_exec_mapping_common(pgd_phys, address, phys,
						    len, result);
}
EXPORT_SYMBOL_GPL(pts_x86_validate_exec_mapping);

static noinline notrace unsigned long
pts_x86_scan_range_monitor(unsigned long code, unsigned long len,
			   unsigned long result_addr, unsigned long unused4,
			   unsigned long unused5, unsigned long unused6)
{
	/* Never let a common-kernel pointer become a monitor write primitive. */
	return (long)pts_x86_scan_instructions((const void *)code, len, NULL);
}

int pts_x86_validate_exec_range(const void *code, size_t len,
				struct pts_x86_scan_result *result)
{
	if (pts_monitor_pgd_ready && READ_ONCE(monitor_pgd_index)) {
		int ret;

		ret = (long)pts_call_common(monitor_pgd_index,
					     (void (*)(void))pts_x86_scan_range_monitor,
					     (unsigned long []) {
						     (unsigned long)code, len
					     }, 2,
					     this_cpu_read(pts_monitor_sp));
		/* Diagnostic output is deliberately written in the common view. */
		if (result)
			(void)pts_x86_scan_instructions(code, len, result);
		return ret;
	}

	return pts_x86_scan_instructions(code, len, result);
}
EXPORT_SYMBOL_GPL(pts_x86_validate_exec_range);

unsigned long monitor_pgd_index = 0;
pgd_t *pts_monitor_pgd = NULL;

DEFINE_PER_CPU(u64, pts_saved_asid);
DEFINE_PER_CPU(u64, pts_saved_flags);
DEFINE_PER_CPU(u64, pts_saved_pgd);
DEFINE_PER_CPU(u64, pts_saved_pgd_index);
DEFINE_PER_CPU(u16, pts_nested_count);
DEFINE_PER_CPU(u16, pts_call_nested_count);

static DEFINE_RAW_SPINLOCK(list_lock);

/* The allocator mode is fixed before the first allocation. */
bool pts_cr3_linear __ro_after_init;
static bool pts_cr3_allocator_started;
extern u32 cr3_free_head, cr3_next_free[], cr3_pool_used;

static int __init pts_allocator_setup(char *mode)
{
	if (!mode || pts_cr3_allocator_started)
		return -EINVAL;
	if (!strcmp(mode, "linear"))
		pts_cr3_linear = true;
	else if (!strcmp(mode, "freelist"))
		pts_cr3_linear = false;
	else
		return -EINVAL;
	return 0;
}
early_param("pts.ptbr_allocator", pts_allocator_setup);

/* list_lock serializes initialization and all list modifications. */
static void pts_cr3_allocator_init(void)
{
	u32 i;

	if (pts_cr3_allocator_started)
		return;
	if (!pts_cr3_linear) {
		for (i = 0; i < PTS_X86_CR3_NR_ENTRIES - 1; i++)
			cr3_next_free[i] = i + 1;
		cr3_next_free[i] = U32_MAX;
		cr3_free_head = 0;
	}
	pts_cr3_allocator_started = true;
}

const char *pts_ptbr_allocator_name(void)
{
	return pts_cr3_linear ? "linear" : "freelist";
}

u32 pts_ptbr_used(void)
{
	return READ_ONCE(cr3_pool_used);
}

#ifdef CONFIG_PTS
int pts_owner_prepare_arch(void)
{
	return -EOPNOTSUPP;
}
#endif

static notrace u64 *pts_x86_pt_imm_value(unsigned long index)
{
	return (u64 *)(PT_imm_table + index * PTS_X86_PT_IMM_ENTRY_BYTES +
			 PTS_X86_PT_IMM_VALUE_OFFSET);
}

#define PTS_X86_REPLACEMENT_CONTEXT	(PTS_X86_MAX_INSN_SIZE - 1)
#define PTS_X86_REPLACEMENT_WINDOW_SIZE	(PTS_X86_CR3_ENTRY_BYTES + \
					 2 * PTS_X86_REPLACEMENT_CONTEXT)

/*
 * Scan the bytes that would exist after replacing one qword in the executable
 * TRP mapping.  Fourteen bytes on each side are
 * sufficient because an x86 instruction is at most fifteen bytes long.
 * Only matches overlapping the replacement are relevant: a match wholly in
 * the unchanged context must not make an unrelated list update fail.
 */
static notrace int
pts_x86_scan_trp_qword_replacement(u64 *target, u64 replacement,
				   struct pts_x86_scan_result *result)
{
	u8 window[PTS_X86_REPLACEMENT_WINDOW_SIZE];
	unsigned long trp_start = (unsigned long)_tlb_resident_start;
	unsigned long trp_end = (unsigned long)_tlb_resident_end;
	unsigned long target_start = (unsigned long)target;
	unsigned long target_end;
	size_t before, after, replacement_offset, window_len, offset;

	pts_x86_clear_scan_result(result, 0);
	if (trp_end < trp_start ||
	    check_add_overflow(target_start, sizeof(*target), &target_end) ||
	    target_start < trp_start || target_end > trp_end)
		return -EINVAL;

	before = min_t(size_t, PTS_X86_REPLACEMENT_CONTEXT,
			 target_start - trp_start);
	after = min_t(size_t, PTS_X86_REPLACEMENT_CONTEXT,
			trp_end - target_end);
	replacement_offset = before;
	window_len = before + sizeof(replacement) + after;

	memcpy(window, (const void *)(target_start - before), before);
	memcpy(window + replacement_offset, &replacement, sizeof(replacement));
	memcpy(window + replacement_offset + sizeof(replacement),
	       (const void *)target_end, after);

	for (offset = 0; offset < window_len; offset++) {
		struct pts_x86_scan_result candidate;
		size_t candidate_end;

		pts_x86_clear_scan_result(&candidate, window_len - offset);
		if (pts_x86_scan_one(window + offset, window_len - offset,
				     &candidate) != -EPERM)
			continue;

		candidate_end = offset + candidate.length;
		if (offset >= replacement_offset + sizeof(replacement) ||
		    candidate_end <= replacement_offset)
			continue;

		candidate.offset = target_start - before - trp_start + offset;
		if (result)
			*result = candidate;
		return -EPERM;
	}

	pts_x86_clear_scan_result(result, window_len);
	return 0;
}

/* list_lock serializes all callers of these prospective-update callbacks. */
static noinline notrace unsigned long
pts_x86_ptlist_add_monitor(unsigned long cr3, unsigned long set_asid,
			   unsigned long unused3, unsigned long unused4,
			   unsigned long unused5, unsigned long unused6)
{
	struct pts_x86_scan_result result;
	u64 old_bitmap, new_bitmap, stored_cr3;
	unsigned long word, bit, index;
	int ret;

	if (pts_cr3_linear) {
		for (word = 0; word < PTS_X86_CR3_BITMAP_QWORDS; word++) {
			old_bitmap = READ_ONCE(cr3_bitmap[word]);
			if (~old_bitmap)
				break;
		}
		if (word == PTS_X86_CR3_BITMAP_QWORDS)
			return -ENOSPC;

		bit = __ffs64(~old_bitmap);
		index = word * 64 + bit;
	} else {
		index = cr3_free_head;
		if (index >= PTS_X86_CR3_NR_ENTRIES)
			return -ENOSPC;
		word = index / 64;
		bit = index % 64;
		old_bitmap = READ_ONCE(cr3_bitmap[word]);
		if (old_bitmap & BIT_ULL(bit))
			return -EINVAL;
	}
	new_bitmap = old_bitmap | BIT_ULL(bit);
	stored_cr3 = cr3;
	if (set_asid)
		stored_cr3 |= (index + 1024) & PTS_X86_CR3_PCID_MASK;

	/* Validate every qword this operation would change before publishing. */
	ret = pts_x86_scan_trp_qword_replacement(&cr3_bitmap[word],
						 new_bitmap, &result);
	if (ret)
		return ret;
	ret = pts_x86_scan_trp_qword_replacement(pts_x86_pt_imm_value(index),
						 stored_cr3, &result);
	if (ret)
		return ret;

	/* Publish the value before making the allocation visible in the bitmap. */
	WRITE_ONCE(*pts_x86_pt_imm_value(index), stored_cr3);
	/* Order slot initialization before bitmap publication. */
	smp_store_release(&cr3_bitmap[word], new_bitmap);
	if (!pts_cr3_linear)
		cr3_free_head = cr3_next_free[index];
	WRITE_ONCE(cr3_pool_used, cr3_pool_used + 1);
	return index;
}

static noinline notrace unsigned long
pts_x86_ptlist_free_monitor(unsigned long index, unsigned long unused2,
			    unsigned long unused3, unsigned long unused4,
			    unsigned long unused5, unsigned long unused6)
{
	struct pts_x86_scan_result result;
	u64 old_bitmap, new_bitmap;
	unsigned long word, bit;
	int ret;

	if (index >= PTS_X86_CR3_NR_ENTRIES)
		return -EINVAL;

	word = index / 64;
	bit = index % 64;
	old_bitmap = READ_ONCE(cr3_bitmap[word]);
	if (!(old_bitmap & BIT_ULL(bit)))
		return -ENOENT;
	new_bitmap = old_bitmap & ~BIT_ULL(bit);

	ret = pts_x86_scan_trp_qword_replacement(pts_x86_pt_imm_value(index), 0,
						 &result);
	if (ret)
		return ret;
	ret = pts_x86_scan_trp_qword_replacement(&cr3_bitmap[word],
						 new_bitmap, &result);
	if (ret)
		return ret;

	WRITE_ONCE(*pts_x86_pt_imm_value(index), 0);
	/* Order slot clearing before the bitmap permits index reuse. */
	smp_store_release(&cr3_bitmap[word], new_bitmap);
	if (!pts_cr3_linear) {
		cr3_next_free[index] = cr3_free_head;
		cr3_free_head = index;
	}
	WRITE_ONCE(cr3_pool_used, cr3_pool_used - 1);
	return 0;
}

u64 pts_x86_ptlist_add_checked(u64 cr3, bool set_asid)
{
	unsigned long flags;
	long index;

	raw_spin_lock_irqsave(&list_lock, flags);
	pts_cr3_allocator_init();
	if (READ_ONCE(pts_monitor_pgd_ready))
		index = (long)pts_call_common(monitor_pgd_index,
				(void (*)(void))pts_x86_ptlist_add_monitor,
				(unsigned long []) { cr3, set_asid }, 2,
				this_cpu_read(pts_monitor_sp));
	else
		index = (long)pts_x86_ptlist_add_monitor(cr3, set_asid,
							 0, 0, 0, 0);
	raw_spin_unlock_irqrestore(&list_lock, flags);

	if (index < 0)
		panic("TRP: checked CR3-list allocation rejected (%ld)\n",
		      index);

	return index;
}
EXPORT_SYMBOL_GPL(pts_x86_ptlist_add_checked);

u64 pts_x86_ptlist_free_checked(u64 index)
{
	unsigned long flags;
	long ret;

	raw_spin_lock_irqsave(&list_lock, flags);
	if (READ_ONCE(pts_monitor_pgd_ready))
		ret = (long)pts_call_common(monitor_pgd_index,
				(void (*)(void))pts_x86_ptlist_free_monitor,
				(unsigned long []) { index }, 1,
				this_cpu_read(pts_monitor_sp));
	else
		ret = (long)pts_x86_ptlist_free_monitor(index, 0, 0, 0, 0, 0);
	raw_spin_unlock_irqrestore(&list_lock, flags);

	if (ret < 0)
		panic("TRP: checked CR3-list free rejected (%ld)\n", ret);

	return (u64)ret;
}
EXPORT_SYMBOL_GPL(pts_x86_ptlist_free_checked);

static long ptbr_allocate(u64 cr3, bool set_asid, u32 *before)
{
	unsigned long flags;
	long index;

	raw_spin_lock_irqsave(&list_lock, flags);
	pts_cr3_allocator_init();
	if (before)
		*before = cr3_pool_used;
	if (pts_monitor_pgd_ready) {
		index = (long)pts_call_common(
			monitor_pgd_index, (void (*)(void))_tlb_alloc_cr3_entry,
			(unsigned long[]){ cr3, set_asid }, 2,
			this_cpu_read(pts_monitor_sp));
	} else {
		index = (long)_tlb_alloc_cr3_entry(cr3, set_asid);
	}
	raw_spin_unlock_irqrestore(&list_lock, flags);
	return index;
}

static long ptbr_add_entry_common(u64 cr3, bool set_asid)
{
	return ptbr_allocate(cr3, set_asid, NULL);
}

/* Same allocation path, but let measurements report table exhaustion. */
s64 pts_test_ptbr_add_entry(u64 cr3, bool set_asid)
{
	long index = ptbr_add_entry_common(cr3, set_asid);

	return index < 0 ? -ENOSPC : index;
}

s64 pts_test_ptbr_add_measured(u64 cr3, u32 *before)
{
	long index = ptbr_allocate(cr3, false, before);

	return index < 0 ? -ENOSPC : index;
}

u64 ptbr_add_entry(u64 cr3, bool set_asid)
{
	/* The live registry uses the common allocation path. */
	return (u64)ptbr_add_entry_common(cr3, set_asid);
}
EXPORT_SYMBOL_GPL(ptbr_add_entry);

static u64 ptbr_release(u64 index, u32 *before)
{
	unsigned long flags;
	long ret;

	raw_spin_lock_irqsave(&list_lock, flags);
	if (before)
		*before = cr3_pool_used;
	if (pts_monitor_pgd_ready) {
		ret = (long)pts_call_common(monitor_pgd_index,
					    (void (*)(void))_tlb_free_cr3_entry,
					    (unsigned long[]){ index }, 1,
					    this_cpu_read(pts_monitor_sp));
	} else {
		ret = (long)_tlb_free_cr3_entry(index);
	}
	raw_spin_unlock_irqrestore(&list_lock, flags);

	return (u64)ret;
}

u64 ptbr_free_entry(u64 index)
{
	return ptbr_release(index, NULL);
}
EXPORT_SYMBOL_GPL(ptbr_free_entry);

u64 pts_test_ptbr_free_measured(u64 index, u32 *before)
{
	return ptbr_release(index, before);
}

bool pts_test_ptbr_released(u64 index, u64 test_cr3)
{
	unsigned long flags;
	u64 entry;
	bool released;

	if (index >= PTS_X86_CR3_NR_ENTRIES)
		return false;

	raw_spin_lock_irqsave(&list_lock, flags);
	entry = _tlb_get_cr3_entry(index);
	if (cr3_bitmap[index / 64] & BIT_ULL(index % 64))
		released = (entry & CR3_ADDR_MASK) &&
			   (entry & CR3_ADDR_MASK) != (test_cr3 & CR3_ADDR_MASK);
	else
		released = !entry;
	raw_spin_unlock_irqrestore(&list_lock, flags);
	return released;
}

u64 ptbr_get_entry(u64 index)
{
	return _tlb_get_cr3_entry(index);
}
EXPORT_SYMBOL_GPL(ptbr_get_entry);

static unsigned long pts_read_array(const unsigned long *args[],
				    unsigned int arg_cnt, unsigned long *dest)
{
	for (int i = 0; i < arg_cnt; i++) {
		dest[i] = *(unsigned long *)(args[i]);
	}
	return 0;
}

unsigned long pts_call_read(unsigned long index, const unsigned long *args,
			    unsigned int arg_cnt, unsigned long *dest, void *sp)
{
	unsigned long ret = 0;
	ret = pts_call_common(index, (void (*)(void))pts_read_array,
			      (unsigned long[]){ (unsigned long)args,
						 (unsigned long)arg_cnt,
						 (unsigned long)dest },
			      3, sp);
	return ret;
}

extern u64 __pts_call_common(u64 target_index, void (*func)(void),
			     unsigned long *vec, u64 *idx_ptr, u64 old_index,
			     void *sp);

static __always_inline unsigned long pts_invoke_callback(void (*func)(void),
							const unsigned long *args)
{
	unsigned long (*callback)(unsigned long, unsigned long, unsigned long,
				  unsigned long, unsigned long, unsigned long) =
		(void *)func;

	return callback(args[0], args[1], args[2], args[3], args[4], args[5]);
}

static bool pts_nmi_caller_matches(u64 index, u64 cr3)
{
	u64 entry;

	if (index >= PTS_X86_PTBR_CAPACITY)
		return false;
	entry = ptbr_get_entry(index);
	/* The indexed gate restores the entry with the saved low CR3 bits. */
	return (entry & CR3_ADDR_MASK) && (entry | (cr3 & CR3_PCID_MASK)) == cr3;
}

/* The caller must hold the target alive and supply an NMI-safe callback. */
static bool pts_call_from_nmi(unsigned long index, void (*func)(void),
			      unsigned long *args, unsigned long *result)
{
	u64 *idx_ptr = &current->thread.kpgd_index;
	u64 caller_index, cr3;

	if (!index) {
		*result = pts_invoke_callback(func, args);
		return true;
	}
	if (index >= PTS_X86_PTBR_CAPACITY ||
	    !(ptbr_get_entry(index) & CR3_ADDR_MASK))
		return false;

	cr3 = __read_cr3();
	caller_index = READ_ONCE(*idx_ptr);
	if (!caller_index || !pts_nmi_caller_matches(caller_index, cr3)) {
		struct mm_struct *loaded_mm = this_cpu_read(cpu_tlbstate.loaded_mm);

		if (!loaded_mm || loaded_mm == LOADED_MM_SWITCHING)
			return false;
		caller_index = READ_ONCE(loaded_mm->pgd_index);
		if (!pts_nmi_caller_matches(caller_index, cr3))
			return false;
	}

	if (index == caller_index) {
		*result = pts_invoke_callback(func, args);
		return true;
	}

	/* The interrupted call may still be using the per-CPU monitor stack. */
	__this_cpu_inc(pts_call_nested_count);
	*result = __pts_call_common(index, func, args, idx_ptr, caller_index, NULL);
	__this_cpu_dec(pts_call_nested_count);
	return true;
}

#ifdef CONFIG_PTS_BPF
u32 pts_bpf_prog_run_nmi(const struct bpf_prog *prog, const void *ctx,
			bpf_dispatcher_fn dfunc)
{
	unsigned long args[6] = { (unsigned long)ctx, (unsigned long)prog->insnsi,
				  (unsigned long)prog->bpf_func };
	unsigned long result;

	if (!in_nmi() || !dfunc || !pts_call_from_nmi(prog->ptbr_index,
						    (void (*)(void))dfunc, args, &result))
		return 0;
	return result;
}
EXPORT_SYMBOL_GPL(pts_bpf_prog_run_nmi);
#endif

unsigned long pts_call_common_test(unsigned long index, void (*func)(void),
				   const unsigned long *args,
				   unsigned int arg_cnt, void *sp)
{
	return pts_call_common(index, func, args, arg_cnt, sp);
}
EXPORT_SYMBOL_GPL(pts_call_common_test);

unsigned long pts_call_common(unsigned long index, void (*func)(void),
			      const unsigned long *args, unsigned int arg_cnt,
			      void *sp)
{
	/* The common gate dispatches the caller's callback pointer. */
	unsigned long vec[6] = { 0, 0, 0, 0, 0, 0 };
	void *call_sp;
	unsigned long ret = 0;
	u64 *idx_ptr = &current->thread.kpgd_index;
	u64 idx = 0;
	u16 nested_count;
	u64 idx_ptr_value = 0;
	struct mm_struct *loaded_mm;

	if (!func)
		return -EINVAL;

	for (unsigned int i = 0; i < arg_cnt && i < 6; i++)
		vec[i] = args[i];

	if (unlikely(in_nmi()))
		return pts_call_from_nmi(index, func, vec, &ret) ? ret : -EAGAIN;

	idx_ptr_value = *idx_ptr;

	/* resolved current index */
	if (idx_ptr_value) {
		idx = idx_ptr_value;
	} else {
		loaded_mm = this_cpu_read(cpu_tlbstate.loaded_mm);
		if (loaded_mm)
			idx = loaded_mm->pgd_index;
	}

	if (index == 0 ||
	    (idx == index && ((__read_cr3() & CR3_ADDR_MASK) ==
			      (ptbr_get_entry(index) & CR3_ADDR_MASK))))
		return pts_invoke_callback(func, vec);

	/*
	 * Pin the per-CPU PTS stack. The callback inherits the caller's IRQ
	 * state. The gate masks IRQs while changing or restoring CR3 and the
	 * per-thread target index.
	 */
	preempt_disable();
	nested_count = __this_cpu_inc_return(pts_call_nested_count);
	if (nested_count == 1) {
		call_sp = __this_cpu_read(pts_monitor_sp);
		if (!call_sp)
			call_sp = sp;
	} else {
		/* A nested cross-PGD call continues on the active PTS stack. */
		call_sp = NULL;
	}

	if (unlikely(nested_count == 1 && !call_sp)) {
		ret = -ENOMEM;
		goto out;
	}

	ret = __pts_call_common(index, func, vec, idx_ptr, idx, call_sp);

out:
	__this_cpu_dec(pts_call_nested_count);
	preempt_enable();

	return ret;
}
EXPORT_SYMBOL_GPL(pts_call_common);

#ifdef CONFIG_PTS_LKM
unsigned long pts_call_isolated_owner(const void *owner, void *func,
				      const unsigned long *args,
				      unsigned int arg_cnt, bool *isolated)
{
	struct module *mod;
	unsigned long index;
	unsigned long ret;
	bool owned;
	void *sp;

	if (isolated)
		*isolated = false;
	if (!owner || !func)
		return -EINVAL;

	preempt_disable();
	mod = __module_address((unsigned long)owner);
	if (!mod || !smp_load_acquire(&mod->pts_sealed)) {
		preempt_enable();
		return 0;
	}
	owned = READ_ONCE(mod->pts_owner_id) != 0;
	/* Dropping an owned module reference may complete module teardown. */
	if (unlikely(owned && in_nmi())) {
		preempt_enable();
		if (isolated)
			*isolated = true;
		return -EAGAIN;
	}
	if (owned && !percpu_ref_tryget_live(&mod->pts_inflight)) {
		preempt_enable();
		return 0;
	}
	index = mod->ptbr_index;
	sp = mod->sp;
	preempt_enable();

	if (isolated)
		*isolated = true;

	ret = pts_call_common(index, (void (*)(void))func, args, arg_cnt, sp);
	if (owned)
		percpu_ref_put(&mod->pts_inflight);
	return ret;
}
EXPORT_SYMBOL_GPL(pts_call_isolated_owner);

unsigned long pts_call_isolated_module(void *func, const unsigned long *args,
				       unsigned int arg_cnt, bool *isolated)
{
	return pts_call_isolated_owner(func, func, args, arg_cnt, isolated);
}
EXPORT_SYMBOL_GPL(pts_call_isolated_module);
#endif

void install_monitor_pgd(void)
{
	int nested = this_cpu_read(pts_nested_count);
	if (nested) {
		this_cpu_write(pts_nested_count, nested + 1);
		return;
	}

	_cr3_write_by_index(monitor_pgd_index);

	this_cpu_write(pts_nested_count, 1);

}
EXPORT_SYMBOL_GPL(install_monitor_pgd);

void install_kernel_pgd(void)
{
	// Early exit for nested calls
	int nested = this_cpu_read(pts_nested_count);
	if (nested > 1) {
		this_cpu_write(pts_nested_count, nested - 1);
		return;
	}

	_cr3_write_by_index();

	// Clear in_trp_monitor flag
	this_cpu_write(pts_nested_count, 0);
}
EXPORT_SYMBOL_GPL(install_kernel_pgd);

pte_t *pts_lookup_pte(pgd_t *pgd, unsigned long va)
{
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	pgd += pgd_index(va);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;

	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;

	pud = pud_offset(p4d, va);
	if (pud_none(*pud) || pud_bad(*pud) || pud_large(*pud))
		return NULL;

	pmd = pmd_offset(pud, va);
	if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_large(*pmd))
		return NULL;

	return pte_offset_kernel(pmd, va);
}

struct pts_pt_page {
	void *page;
	struct list_head node;
};

static void *pts_alloc_pt_page(struct list_head *pages)
{
	struct pts_pt_page *tracked = NULL;
	void *page;

	if (pages) {
		tracked = kmalloc(sizeof(*tracked), GFP_KERNEL);
		if (!tracked)
			return NULL;
	}

	page = (void *)get_zeroed_page(GFP_KERNEL);
	if (!page) {
		kfree(tracked);
		return NULL;
	}

	if (tracked) {
		tracked->page = page;
		list_add(&tracked->node, pages);
	}
	return page;
}

static int pts_copy_4k_view(pgd_t *new_pgd, pgd_t *orig_pgd,
			    unsigned long va, struct list_head *pages)
{
	pgd_t *n_pgd, *o_pgd;
	pud_t *n_pud, *o_pud;
	pmd_t *n_pmd, *o_pmd;
	pte_t *n_pte, *o_pte;
	unsigned long pa;
	int i;

	/* 1. PGD Level */
	n_pgd = new_pgd + pgd_index(va);
	o_pgd = orig_pgd + pgd_index(va);

	if (pgd_none(*o_pgd))
		return -EINVAL;

	if (pgd_none(*n_pgd) || pgd_val(*n_pgd) == pgd_val(*o_pgd)) {
		pa = pgd_val(*o_pgd) & PHYSICAL_PAGE_MASK;

		o_pud = (pud_t *)__va(pa);
		n_pud = pts_alloc_pt_page(pages);
		if (!n_pud)
			return -ENOMEM;

		memcpy(n_pud, o_pud, PAGE_SIZE);

		*n_pgd = __pgd(__pa(n_pud) |
			       (pgd_val(*o_pgd) & ~PHYSICAL_PAGE_MASK));
	} else {
		pa = pgd_val(*n_pgd) & PHYSICAL_PAGE_MASK;
		n_pud = (pud_t *)__va(pa);

		pa = pgd_val(*o_pgd) & PHYSICAL_PAGE_MASK;
		o_pud = (pud_t *)__va(pa);
	}

	/* 2. PUD Level */
	n_pud = n_pud + pud_index(va);
	o_pud = o_pud + pud_index(va);

	if (pud_none(*o_pud) || pud_large(*o_pud))
		return -EINVAL;

	if (pud_none(*n_pud) || pud_val(*n_pud) == pud_val(*o_pud)) {
		pa = pud_val(*o_pud) & PHYSICAL_PAGE_MASK;

		o_pmd = (pmd_t *)__va(pa);
		n_pmd = pts_alloc_pt_page(pages);
		if (!n_pmd)
			return -ENOMEM;

		memcpy(n_pmd, o_pmd, PAGE_SIZE);

		*n_pud = __pud(__pa(n_pmd) |
			       (pud_val(*o_pud) & ~PHYSICAL_PAGE_MASK));
	} else {
		pa = pud_val(*n_pud) & PHYSICAL_PAGE_MASK;
		n_pmd = (pmd_t *)__va(pa);

		pa = pud_val(*o_pud) & PHYSICAL_PAGE_MASK;
		o_pmd = (pmd_t *)__va(pa);
	}

	/* 3. PMD Level: Handle Hugepage Split OR Table Copy */
	n_pmd = n_pmd + pmd_index(va);
	o_pmd = o_pmd + pmd_index(va);

	if (pmd_none(*o_pmd))
		return -EINVAL;

	/* Split a source 2 MiB leaf into private 4 KiB PTEs. */
	if (pmd_large(*o_pmd)) {
		if (pmd_none(*n_pmd) || pmd_large(*n_pmd)) {
			unsigned long base = pmd_val(*o_pmd) &
					     PHYSICAL_PAGE_MASK;
			unsigned long flags = pmd_val(*o_pmd) &
					      ~PHYSICAL_PAGE_MASK;

			n_pte = pts_alloc_pt_page(pages);
			if (!n_pte)
				return -ENOMEM;

			for (i = 0; i < PTRS_PER_PTE; i++) {
				unsigned long pte_pa = base + PAGE_SIZE * i;
				n_pte[i] = __pte((pte_pa & PHYSICAL_PAGE_MASK) |
						 (flags & ~_PAGE_PSE) |
						 _PAGE_PRESENT);
			}
			*n_pmd = __pmd(__pa(n_pte) | _KERNPG_TABLE);
		}
	}
	/* Copy the source PTE table when it is still shared. */
	else {
		if (pmd_none(*n_pmd) || pmd_val(*n_pmd) == pmd_val(*o_pmd)) {
			pa = pmd_val(*o_pmd) & PHYSICAL_PAGE_MASK;

			o_pte = (pte_t *)__va(pa);
			n_pte = pts_alloc_pt_page(pages);
			if (!n_pte)
				return -ENOMEM;

			memcpy(n_pte, o_pte, PAGE_SIZE);

			*n_pmd = __pmd(__pa(n_pte) |
				       (pmd_val(*o_pmd) & ~PHYSICAL_PAGE_MASK));
		}
	}
	return 0;
}

int setup_private_4k_view(pgd_t *new_pgd, pgd_t *orig_pgd, unsigned long va)
{
	if (pts_owner_checking())
		return -EOPNOTSUPP;
	return pts_copy_4k_view(new_pgd, orig_pgd, va, NULL);
}

#include <linux/module.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/kallsyms.h>

#include <asm/page.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#include <asm/special_insns.h>
#include <asm/processor.h>

#include <linux/pts.h>

struct pts_hidden_pte {
	unsigned long addr;
	pte_t old;
	struct list_head node;
};


pte_t *pts_lookup_pte_kernel(pgd_t *pgd_base, unsigned long addr)
{
	pgd_t *pgd = pgd_base + pgd_index(addr);
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;

	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;

	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud) || pud_large(*pud))
		return NULL;

	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_large(*pmd))
		return NULL;

	return pte_offset_kernel(pmd, addr);
}

#if defined(CONFIG_PTS_LKM) || defined(CONFIG_PTS_BPF)
static long pts_copy_common_root_checked(unsigned long root_arg)
{
	pgd_t *root = (pgd_t *)root_arg;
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
	unsigned long arg = (unsigned long)root;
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
			      &arg, 1, this_cpu_read(pts_monitor_sp));
	preempt_enable();
	return ret;
}

static void pts_free_pt_pages(struct list_head *pages)
{
	struct pts_pt_page *page, *next;

	list_for_each_entry_safe(page, next, pages, node) {
		free_page((unsigned long)page->page);
		list_del(&page->node);
		kfree(page);
	}
}

static void pts_restore_common_ptes(struct list_head *hidden)
{
	struct pts_hidden_pte *entry, *next;
	bool restored = false;

	list_for_each_entry_safe(entry, next, hidden, node) {
		pte_t *pte = pts_lookup_pte_kernel(init_mm.pgd, entry->addr);

		if (!WARN_ON_ONCE(!pte)) {
			WRITE_ONCE(*pte, entry->old);
			restored = true;
		}
		list_del(&entry->node);
		kfree(entry);
	}
	if (restored)
		flush_tlb_all();
}

static void pts_release_domain_slot(unsigned long index)
{
	if (!index)
		return;

	/* The caller has stopped users before making the PCID reusable. */
	flush_tlb_all();
	if (ptbr_free_entry(index))
		panic("PTS: failed to release x86 domain slot %lu\n", index);
}
#endif

#ifdef CONFIG_PTS_LKM

static __always_inline unsigned long pts_read_cr3(void)
{
	return __read_cr3();
}

static __always_inline void pts_write_cr3_pgd_pa(phys_addr_t pgd_pa)
{
	unsigned long old = pts_read_cr3();
	unsigned long newcr3 = (pgd_pa & PHYSICAL_PAGE_MASK) |
			       (old & ~PHYSICAL_PAGE_MASK);
	write_cr3(newcr3);
}

static inline bool pts_module_prepared(const struct module *mod)
{
	return mod && mod->pts_pgd;
}

static inline void pts_module_record_pt_page(struct module *mod, void *page)
{
	struct pts_pt_page *n;

	n = kmalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return;
	n->page = page;
	list_add(&n->node, &mod->pts_pt_pages);
}

/* Detach the page-table path for one address. */
static int pts_detach_tables_one_addr(struct module *mod, pgd_t *mod_pgd,
				      pgd_t *kern_pgd, unsigned long addr)
{
	pgd_t *n_pgd = mod_pgd + pgd_index(addr);
	pgd_t *o_pgd = kern_pgd + pgd_index(addr);
	p4d_t *n_p4d, *o_p4d;
	pud_t *n_pud, *o_pud;
	pmd_t *n_pmd, *o_pmd;

	unsigned long pa;
	void *new_page, *old_page;

	if (pgd_none(*o_pgd) || pgd_bad(*o_pgd))
		return -EINVAL;

	if (pgd_val(*n_pgd) == pgd_val(*o_pgd)) {
		pa = pgd_val(*o_pgd) & PHYSICAL_PAGE_MASK;
		old_page = __va(pa);

		new_page = (void *)get_zeroed_page(GFP_KERNEL);
		if (!new_page)
			return -ENOMEM;

		memcpy(new_page, old_page, PAGE_SIZE);
		set_pgd(n_pgd, __pgd((__pa(new_page) & PHYSICAL_PAGE_MASK) |
				     (pgd_val(*o_pgd) & ~PHYSICAL_PAGE_MASK)));
		pts_module_record_pt_page(mod, new_page);
	}

	n_pgd = mod_pgd + pgd_index(addr);
	o_pgd = kern_pgd + pgd_index(addr);

	o_p4d = p4d_offset(o_pgd, addr);
	n_p4d = p4d_offset(n_pgd, addr);
	if (p4d_none(*o_p4d) || p4d_bad(*o_p4d))
		return -EINVAL;

	if (p4d_val(*n_p4d) == p4d_val(*o_p4d)) {
		pa = p4d_val(*o_p4d) & PHYSICAL_PAGE_MASK;
		old_page = __va(pa);

		new_page = (void *)get_zeroed_page(GFP_KERNEL);
		if (!new_page)
			return -ENOMEM;

		memcpy(new_page, old_page, PAGE_SIZE);
		set_p4d(n_p4d, __p4d((__pa(new_page) & PHYSICAL_PAGE_MASK) |
				     (p4d_val(*o_p4d) & ~PHYSICAL_PAGE_MASK)));
		pts_module_record_pt_page(mod, new_page);
	}

	o_pud = pud_offset(o_p4d, addr);
	n_pud = pud_offset(n_p4d, addr);
	if (pud_none(*o_pud) || pud_bad(*o_pud) || pud_large(*o_pud))
		return -EINVAL;

	if (pud_val(*n_pud) == pud_val(*o_pud)) {
		pa = pud_val(*o_pud) & PHYSICAL_PAGE_MASK;
		old_page = __va(pa);

		new_page = (void *)get_zeroed_page(GFP_KERNEL);
		if (!new_page)
			return -ENOMEM;

		memcpy(new_page, old_page, PAGE_SIZE);
		set_pud(n_pud, __pud((__pa(new_page) & PHYSICAL_PAGE_MASK) |
				     (pud_val(*o_pud) & ~PHYSICAL_PAGE_MASK)));
		pts_module_record_pt_page(mod, new_page);
	}

	o_pmd = pmd_offset(o_pud, addr);
	n_pmd = pmd_offset(n_pud, addr);
	if (pmd_none(*o_pmd) || pmd_bad(*o_pmd) || pmd_large(*o_pmd))
		return -EINVAL;

	if (pmd_val(*n_pmd) == pmd_val(*o_pmd)) {
		pa = pmd_val(*o_pmd) & PHYSICAL_PAGE_MASK;
		old_page = __va(pa);

		new_page = (void *)get_zeroed_page(GFP_KERNEL);
		if (!new_page)
			return -ENOMEM;

		memcpy(new_page, old_page, PAGE_SIZE);
		set_pmd(n_pmd, __pmd((__pa(new_page) & PHYSICAL_PAGE_MASK) |
				     (pmd_val(*o_pmd) & ~PHYSICAL_PAGE_MASK)));
		pts_module_record_pt_page(mod, new_page);
	}

	pte_t *o_pte, *n_pte;

	o_pte = pte_offset_kernel(o_pmd, addr);
	n_pte = pte_offset_kernel(n_pmd, addr);

	if (pte_val(*n_pte) == pte_val(*o_pte)) {
		unsigned long pt_pa = pmd_val(*o_pmd) & PHYSICAL_PAGE_MASK;
		void *old_pt = __va(pt_pa);
		void *new_pt = (void *)get_zeroed_page(GFP_KERNEL);

		if (!new_pt)
			return -ENOMEM;

		memcpy(new_pt, old_pt, PAGE_SIZE);

		set_pmd(n_pmd, __pmd((__pa(new_pt) & PHYSICAL_PAGE_MASK) |
				     (pmd_val(*o_pmd) & ~PHYSICAL_PAGE_MASK)));

		pts_module_record_pt_page(mod, new_pt);
	}

	return 0;
}

static int pts_detach_range(struct module *mod, pgd_t *mod_pgd, pgd_t *kern_pgd,
			    unsigned long start, unsigned long end)
{
	unsigned long addr;

	for (addr = start; addr < end; addr += PAGE_SIZE) {
		int ret = pts_detach_tables_one_addr(mod, mod_pgd, kern_pgd,
						     addr);
		if (ret)
			return ret;
	}
	return 0;
}

#include <linux/module.h>
#include <linux/printk.h>
#include <linux/kallsyms.h>

static const char *pts_mod_mem_type_name(int t)
{
	switch (t) {
	case MOD_TEXT:
		return "MOD_TEXT";
	case MOD_DATA:
		return "MOD_DATA";
	case MOD_RODATA:
		return "MOD_RODATA";
	case MOD_RO_AFTER_INIT:
		return "MOD_RO_AFTER_INIT";
	case MOD_INIT_TEXT:
		return "MOD_INIT_TEXT";
	case MOD_INIT_DATA:
		return "MOD_INIT_DATA";
	case MOD_INIT_RODATA:
		return "MOD_INIT_RODATA";
	default:
		return "MOD_???";
	}
}

static int pts_memtype_of_addr(struct module *mod, unsigned long a)
{
	int t;

	for (t = 0; t < MOD_MEM_NUM_TYPES; t++) {
		unsigned long base = (unsigned long)mod->mem[t].base;
		unsigned long size = mod->mem[t].size;

		if (!base || !size)
			continue;

		if (a >= base && a < base + size)
			return t;
	}
	return -1;
}

static void pts_dump_mod_layout(struct module *mod)
{
	int t;

	pr_info("PTS: ---- module layout dump: %s ----\n", mod->name);
	pr_info("PTS: __this_module(mod)=%px\n", mod);

	for (t = 0; t < MOD_MEM_NUM_TYPES; t++) {
		unsigned long base = (unsigned long)mod->mem[t].base;
		unsigned long size = mod->mem[t].size;

		if (!base || !size) {
			pr_info("PTS: mem[%2d] %-16s base=%px size=%#lx (empty)\n",
				t, pts_mod_mem_type_name(t), (void *)base,
				size);
			continue;
		}

		pr_info("PTS: mem[%2d] %-16s base=%px end=%px size=%#lx\n", t,
			pts_mod_mem_type_name(t), (void *)base,
			(void *)(base + size), size);
	}
}

static void pts_dump_exports(struct module *mod)
{
	int t;

	pr_info("PTS: ---- export dump: %s ----\n", mod->name);

	pr_info("PTS: mod->syms=%px num_syms=%u\n", mod->syms, mod->num_syms);
	if (mod->syms) {
		t = pts_memtype_of_addr(mod, (unsigned long)mod->syms);
		pr_info("PTS:   syms memtype=%s(%d)\n",
			(t >= 0) ? pts_mod_mem_type_name(t) : "NON-MOD", t);
	}

	pr_info("PTS: mod->gpl_syms=%px num_gpl_syms=%u\n", mod->gpl_syms,
		mod->num_gpl_syms);
	if (mod->gpl_syms) {
		t = pts_memtype_of_addr(mod, (unsigned long)mod->gpl_syms);
		pr_info("PTS:   gpl_syms memtype=%s(%d)\n",
			(t >= 0) ? pts_mod_mem_type_name(t) : "NON-MOD", t);
	}

#ifdef CONFIG_UNUSED_SYMBOLS
	pr_info("PTS: mod->unused_syms=%px num_unused_syms=%u\n",
		mod->unused_syms, mod->num_unused_syms);
	if (mod->unused_syms) {
		t = pts_memtype_of_addr(mod, (unsigned long)mod->unused_syms);
		pr_info("PTS:   unused_syms memtype=%s(%d)\n",
			(t >= 0) ? pts_mod_mem_type_name(t) : "NON-MOD", t);
	}
#endif

#ifdef CONFIG_MODULE_UNLOAD
	pr_info("PTS: mod->refcnt=%px\n", &mod->refcnt);
	t = pts_memtype_of_addr(mod, (unsigned long)&mod->refcnt);
	pr_info("PTS:   &refcnt memtype=%s(%d)\n",
		(t >= 0) ? pts_mod_mem_type_name(t) : "NON-MOD", t);
#endif
}

static bool pts_module_supported(const struct module *mod)
{
	if (!strcmp(mod->name, "veth") || !strcmp(mod->name, "dm_zero") ||
	    !strcmp(mod->name, "null_blk"))
		return true;

	return IS_ENABLED(CONFIG_PTS_LKM_NIC_ISOLATION) &&
	       !pts_owner_enabled(PTS_OWNER_LKM) &&
	       (!strcmp(mod->name, "r8169") || !strcmp(mod->name, "igb"));
}

static int pts_module_range(const struct module *mod, enum mod_mem_type type,
			    struct pts_owner_range *range)
{
	const struct module_memory *mem = &mod->mem[type];
	unsigned long base = (unsigned long)mem->base;
	unsigned long end;

	if (!base || !mem->size)
		return -ENOENT;
	if (check_add_overflow(base, mem->size, &end) ||
	    end > ULONG_MAX - (PAGE_SIZE - 1))
		return -EOVERFLOW;

	range->start = base & PAGE_MASK;
	range->end = PAGE_ALIGN(end);
	return 0;
}

static void pts_module_owner_drained(struct percpu_ref *ref)
{
	struct module *mod = container_of(ref, struct module, pts_inflight);

	complete(&mod->pts_inflight_done);
}

static int pts_module_seal_owned(struct module *mod)
{
	unsigned long shared_start = (unsigned long)mod & PAGE_MASK;
	unsigned long shared_end = PAGE_ALIGN((unsigned long)mod + sizeof(*mod));
	struct pts_owner_range ranges[2];
	struct pts_owner_range text;
	unsigned int nr = 0;
	unsigned long addr;
	long index;
	int ret;
	int i;

	/* Writable module state and stack storage may be shared with the kernel. */
	if (!PAGE_ALIGNED((unsigned long)mod->mem[MOD_TEXT].base) ||
	    !PAGE_ALIGNED(mod->mem[MOD_TEXT].size))
		return -EOPNOTSUPP;
	ret = pts_module_range(mod, MOD_TEXT, &text);
	if (ret)
		return ret;
	if (text.start < shared_start) {
		ranges[nr].start = text.start;
		ranges[nr++].end = min(text.end, shared_start);
	}
	if (text.end > shared_end) {
		ranges[nr].start = max(text.start, shared_end);
		ranges[nr++].end = text.end;
	}
	if (!nr)
		return -EINVAL;

	for (i = 0; i < nr; i++) {
		for (addr = ranges[i].start; addr < ranges[i].end;
		     addr += PAGE_SIZE) {
			ret = pts_copy_4k_view(mod->pts_pgd, init_mm.pgd, addr,
					      &mod->pts_pt_pages);
			if (ret)
				return ret;
		}
	}

	init_completion(&mod->pts_inflight_done);
	ret = percpu_ref_init(&mod->pts_inflight, pts_module_owner_drained,
			      0, GFP_KERNEL);
	if (ret)
		return ret;

	ret = pts_owner_register(mod->pts_pgd, ranges, nr, &mod->pts_owner_id);
	if (ret)
		goto out_ref;

	index = ptbr_add_entry_common(__pa(mod->pts_pgd), true);
	if (index < 0) {
		ret = -ENOSPC;
		goto out_owner;
	}

	WRITE_ONCE(mod->ptbr_index, index);
	/* pts_module_get() acquires the slot and its live callback ref. */
	smp_store_release(&mod->pts_sealed, true);
	return 0;

out_owner:
	pts_owner_unregister(mod->pts_pgd, mod->pts_owner_id);
	mod->pts_owner_id = 0;
out_ref:
	percpu_ref_exit(&mod->pts_inflight);
	return ret;
}

int pts_module_prepare(struct module *mod)
{
	bool owned = pts_owner_enabled(PTS_OWNER_LKM);
	pgd_t *pgd;
	long index;
	int ret;

	if (!mod)
		return 0;
	if (owned) {
		if (!pts_module_supported(mod))
			return -EOPNOTSUPP;
		ret = pts_owner_prepare_arch();
		if (ret)
			return ret;
	}

	pgd = (pgd_t *)get_zeroed_page(GFP_KERNEL);
	if (!pgd)
		return -ENOMEM;
	ret = pts_copy_common_root(pgd);
	if (ret) {
		free_page((unsigned long)pgd);
		return ret;
	}

	alloc_pts_stack(&mod->sp_base, &mod->sp);
	if (!mod->sp) {
		free_page((unsigned long)pgd);
		return -ENOMEM;
	}
	index = owned ? 0 : ptbr_add_entry_common(__pa(pgd), true);
	if (index < 0) {
		free_pts_stack(&mod->sp_base, &mod->sp);
		free_page((unsigned long)pgd);
		return index;
	}
	INIT_LIST_HEAD(&mod->pts_hidden_ptes);
	INIT_LIST_HEAD(&mod->pts_pt_pages);
	mod->pts_pgd = pgd;
	mod->pts_sealed = false;
	mod->pts_owner_id = 0;
	mod->ptbr_index = index;
	return 0;
}

int pts_module_seal_core(struct module *mod)
{
	unsigned long mod_start, mod_end;
	int ret;
	int t;

	if (!pts_module_prepared(mod) || mod->pts_sealed || !pts_module_supported(mod))
		return 0;
	if (pts_owner_enabled(PTS_OWNER_LKM))
		return pts_module_seal_owned(mod);

	mod_start = (unsigned long)mod;
	mod_end = mod_start + sizeof(*mod);
	for (t = 0; t < MOD_MEM_NUM_TYPES; t++) {
		struct pts_owner_range range;
		unsigned long addr;

		if (t != MOD_TEXT && t != MOD_DATA)
			continue;
		ret = pts_module_range(mod, t, &range);
		if (ret == -ENOENT)
			continue;
		if (ret)
			goto restore;

		for (addr = range.start; addr < range.end; addr += PAGE_SIZE) {
			struct pts_hidden_pte *entry;
			pte_t *pte;
			pte_t old;

			if (addr + PAGE_SIZE > mod_start && addr < mod_end)
				continue;
			ret = pts_copy_4k_view(mod->pts_pgd, init_mm.pgd, addr,
					      &mod->pts_pt_pages);
			if (ret)
				goto restore;

			pte = pts_lookup_pte_kernel(init_mm.pgd, addr);
			if (!pte) {
				ret = -EINVAL;
				goto restore;
			}
			old = READ_ONCE(*pte);
			if (!pte_present(old))
				continue;

			entry = kmalloc(sizeof(*entry), GFP_KERNEL);
			if (!entry) {
				ret = -ENOMEM;
				goto restore;
			}
			entry->addr = addr;
			entry->old = old;
			list_add(&entry->node, &mod->pts_hidden_ptes);
			WRITE_ONCE(*pte, pte_clear_flags(old, _PAGE_PRESENT));
		}
		flush_tlb_kernel_range(range.start, range.end);
	}

	WRITE_ONCE(mod->pts_sealed, true);
	return 0;

restore:
	pts_restore_common_ptes(&mod->pts_hidden_ptes);
	return ret;
}

void pts_module_unseal(struct module *mod)
{
	if (!pts_module_prepared(mod) || !READ_ONCE(mod->pts_sealed))
		return;

	WRITE_ONCE(mod->pts_sealed, false);
	if (mod->pts_owner_id) {
		percpu_ref_kill(&mod->pts_inflight);
		wait_for_completion(&mod->pts_inflight_done);
		return;
	}
	pts_restore_common_ptes(&mod->pts_hidden_ptes);
}

void pts_module_free(struct module *mod)
{
	if (!pts_module_prepared(mod))
		return;

	pts_module_unseal(mod);
	pts_release_domain_slot(mod->ptbr_index);
	WRITE_ONCE(mod->ptbr_index, 0);
	if (mod->pts_owner_id) {
		pts_owner_unregister(mod->pts_pgd, mod->pts_owner_id);
		mod->pts_owner_id = 0;
		percpu_ref_exit(&mod->pts_inflight);
	}

	pts_free_pt_pages(&mod->pts_pt_pages);
	free_page((unsigned long)mod->pts_pgd);
	free_pts_stack(&mod->sp_base, &mod->sp);
	mod->pts_pgd = NULL;
}

EXPORT_SYMBOL_GPL(pts_module_prepare);
EXPORT_SYMBOL_GPL(pts_module_seal_core);
EXPORT_SYMBOL_GPL(pts_module_unseal);
EXPORT_SYMBOL_GPL(pts_module_free);
EXPORT_SYMBOL_GPL(pts_lookup_pte_kernel);

#endif /* CONFIG_PTS_LKM */

#define PTS_STACK_SIZE (8 * PAGE_SIZE)
void *pts_monitor_sp_point;

DEFINE_PER_CPU(void *, saved_sp);
DEFINE_PER_CPU(void *, pts_monitor_sp_base);
DEFINE_PER_CPU(void *, pts_monitor_sp);

void alloc_pts_stack(void **sp_base, void **sp_top)
{
	void *base, *top;
	base = kmalloc(PTS_STACK_SIZE + 64, GFP_KERNEL);
	if (!base) {
		pr_err("PTS: Failed to allocate PTS stack\n");
		*sp_base = NULL;
		*sp_top = NULL;
		return;
	}
	top = (void *)ALIGN_DOWN((unsigned long)base + PTS_STACK_SIZE + 64, 16);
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

int pts_bpf_prepare(struct bpf_prog *bpf)
{
	pgd_t *pgd;
	long index;
	int ret;

	if (!bpf)
		return 0;

	bpf->ptbr_index = 0;
	bpf->pts_sealed = false;
	bpf->pts_owner_id = 0;
	/* The x86 JIT pack may share physical pages with other programs. */
	if (pts_owner_enabled(PTS_OWNER_BPF))
		return -EOPNOTSUPP;
	if (!pts_monitor_pgd_ready)
		return 0;

	pgd = (pgd_t *)get_zeroed_page(GFP_KERNEL);
	if (!pgd)
		return -ENOMEM;
	ret = pts_copy_common_root(pgd);
	if (ret) {
		free_page((unsigned long)pgd);
		return ret;
	}

	alloc_pts_stack(&bpf->sp_base, &bpf->sp);
	if (!bpf->sp) {
		free_page((unsigned long)pgd);
		return -ENOMEM;
	}
	index = ptbr_add_entry_common(__pa(pgd), true);
	if (index < 0) {
		free_pts_stack(&bpf->sp_base, &bpf->sp);
		free_page((unsigned long)pgd);
		return index;
	}
	INIT_LIST_HEAD(&bpf->pts_hidden_ptes);
	INIT_LIST_HEAD(&bpf->pts_pt_pages);
	bpf->pts_pgd = pgd;
	bpf->ptbr_index = index;
	return 0;
}

int pts_bpf_seal_core(struct bpf_prog *bpf)
{
	unsigned long base, end, addr;
	int ret;

	if (!pts_monitor_pgd_ready || !bpf->pts_pgd || bpf->pts_sealed)
		return 0;
	if (bpf->aux && strcmp(bpf->aux->name, "xdp_dispatcher") &&
	    strcmp(bpf->aux->name, "socket_handler") &&
	    strcmp(bpf->aux->name, "trace_func_entr") &&
	    strcmp(bpf->aux->name, "trace_func_retu"))
		return 0;

	base = (unsigned long)bpf->bpf_func;
	if (!base || !bpf->jited_len)
		return -EINVAL;
	if (check_add_overflow(base, (unsigned long)bpf->jited_len, &end) ||
	    end > ULONG_MAX - (PAGE_SIZE - 1))
		return -EOVERFLOW;

	for (addr = base & PAGE_MASK; addr < end; addr += PAGE_SIZE) {
		ret = pts_copy_4k_view(bpf->pts_pgd, init_mm.pgd, addr,
				      &bpf->pts_pt_pages);
		if (ret)
			return ret;
		if (!pts_lookup_pte_kernel(init_mm.pgd, addr))
			return -EINVAL;
	}

	flush_tlb_kernel_range(base & PAGE_MASK, PAGE_ALIGN(end));
	WRITE_ONCE(bpf->pts_sealed, true);
	return 0;
}

void pts_bpf_unseal(struct bpf_prog *bpf)
{
	if (bpf)
		WRITE_ONCE(bpf->pts_sealed, false);
}

void pts_bpf_free(struct bpf_prog *bpf)
{
	if (!bpf || !bpf->pts_pgd)
		return;

	pts_bpf_unseal(bpf);
	/* Deferred BPF destruction runs after program references are drained. */
	pts_release_domain_slot(bpf->ptbr_index);
	bpf->ptbr_index = 0;
	pts_free_pt_pages(&bpf->pts_pt_pages);
	free_page((unsigned long)bpf->pts_pgd);
	free_pts_stack(&bpf->sp_base, &bpf->sp);
	bpf->pts_pgd = NULL;
}

EXPORT_SYMBOL_GPL(pts_bpf_prepare);
EXPORT_SYMBOL_GPL(pts_bpf_seal_core);
EXPORT_SYMBOL_GPL(pts_bpf_unseal);
EXPORT_SYMBOL_GPL(pts_bpf_free);

#endif /* CONFIG_PTS_BPF */

#ifdef CONFIG_PTS
/* The monitor uses the current instruction-embedded CR3 table. */
static bool __init pts_x86_entry_index_valid(unsigned long index)
{
	return index && index < PTS_X86_CR3_NR_ENTRIES;
}

static struct pts_entry_store pts_x86_entry_table
	__section(".trp.bss.entries") __aligned(64);

int __init pts_x86_entry_prepare_monitor(unsigned long index, u64 address)
{
	struct pts_entry_spec specs[PTS_ENTRY_MAX_FUNCTIONS] = {
		{ PTS_MON_PT_ALLOC, (pts_entry_fn)_tlb_alloc_cr3_entry },
		{ PTS_MON_PT_FREE, (pts_entry_fn)_tlb_free_cr3_entry },
		{ PTS_MON_SET_PTE, (pts_entry_fn)__pts_native_set_pte },
		{ PTS_MON_SET_PMD, (pts_entry_fn)__pts_native_set_pmd },
		{ PTS_MON_SET_PUD, (pts_entry_fn)__pts_native_set_pud },
		{ PTS_MON_WRITE_ROOT, (pts_entry_fn)pts_x86_write_root },
		{ PTS_MON_PTE_GET_CLEAR, (pts_entry_fn)__pts_native_ptep_get_and_clear },
		{ PTS_MON_SET_PTES, (pts_entry_fn)pts_x86_set_ptes_raw },
		{ PTS_MON_MIRROR_VA, (pts_entry_fn)mirror_va },
		{ PTS_MON_READ_ARRAY, (pts_entry_fn)pts_read_array },
	};
	size_t count = 10;
	int nr;

	if (!pts_x86_entry_index_valid(index))
		return -EINVAL;
#if defined(CONFIG_PTS_LKM) || defined(CONFIG_PTS_BPF)
	specs[count++] = (struct pts_entry_spec) {
		PTS_MON_COPY_ROOT, (pts_entry_fn)pts_copy_common_root_checked,
	};
#endif
	nr = pts_mm_entry_specs(specs + count, ARRAY_SIZE(specs) - count);
	if (nr < 0)
		return nr;
	count += nr;
	nr = pts_owner_entry_specs(specs + count, ARRAY_SIZE(specs) - count);
	if (nr < 0)
		return nr;
	count += nr;
	return pts_entry_register(&pts_x86_entry_table, PTS_ENTRY_MONITOR,
				  index, address, specs, count);
}

int __init pts_x86_entry_prepare_manager(unsigned long index, u64 address,
				       const struct pts_entry_spec *specs, size_t count)
{
	if (!pts_x86_entry_index_valid(index))
		return -EINVAL;
	return pts_entry_register(&pts_x86_entry_table, PTS_ENTRY_MANAGER,
				  index, address, specs, count);
}

int pts_x86_entry_resolve(unsigned long validated_index, u64 validated_address,
			 unsigned long function_number, pts_entry_fn *entry)
{
	return pts_entry_resolve(&pts_x86_entry_table, validated_index,
				 validated_address, function_number, entry);
}
#endif /* CONFIG_PTS */
