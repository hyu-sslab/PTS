// SPDX-License-Identifier: GPL-2.0-only
/* PTS DMA protection policy. */

#define __DISABLE_TRACE_MMIO__

#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/cache.h>
#include <linux/export.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/iommu.h>
#include <linux/kprobes.h>
#include <linux/limits.h>
#include <linux/memblock.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/percpu.h>
#include <linux/pgtable.h>
#include <linux/pts.h>
#include <linux/string.h>

#include <asm/memory.h>
#include <asm/pts.h>

#define PTS_DMA_MAX_RANGES	64
#define PTS_DMA_MAX_MMIO_RANGES	16
#define PTS_DMA_PERMANENT_RANGES	2
/* Leave room for one post-activation lower-page-table path. */
#define PTS_DMA_RUNTIME_RANGE_RESERVE	4
#define PTS_DMA_MAX_BOOTSTRAP_PT_PAGES \
	(PTS_DMA_MAX_RANGES - PTS_DMA_PERMANENT_RANGES - \
	 PTS_DMA_RUNTIME_RANGE_RESERVE)
#define PTS_DMA_STATE_MAGIC	0x50545344U
#define PTS_DMA_MMIO_NEW	0
#define PTS_DMA_MMIO_DUPLICATE	1
#define PTS_DMA_MMIO_PENDING	2

/* Immutable ARM SMMUv2 layout packed into one monitor-call argument. */
#define PTS_DMA_SMMUV2_META_TAG		BIT_ULL(63)
#define PTS_DMA_SMMUV2_PGSHIFT_SHIFT	0
#define PTS_DMA_SMMUV2_PGSHIFT_MASK	0x1fULL
#define PTS_DMA_SMMUV2_NUMPAGE_SHIFT	5
#define PTS_DMA_SMMUV2_NUMPAGE_MASK	0x1ffULL
#define PTS_DMA_SMMUV2_NUMCBS_SHIFT	14
#define PTS_DMA_SMMUV2_NUMCBS_MASK	0xffULL
#define PTS_DMA_SMMUV2_NUMSMRGS_SHIFT	22
#define PTS_DMA_SMMUV2_NUMSMRGS_MASK	0x1ffffULL
#define PTS_DMA_SMMUV2_META_MASK		(PTS_DMA_SMMUV2_META_TAG | \
					 (PTS_DMA_SMMUV2_PGSHIFT_MASK << \
					  PTS_DMA_SMMUV2_PGSHIFT_SHIFT) | \
					 (PTS_DMA_SMMUV2_NUMPAGE_MASK << \
					  PTS_DMA_SMMUV2_NUMPAGE_SHIFT) | \
					 (PTS_DMA_SMMUV2_NUMCBS_MASK << \
					  PTS_DMA_SMMUV2_NUMCBS_SHIFT) | \
					 (PTS_DMA_SMMUV2_NUMSMRGS_MASK << \
					  PTS_DMA_SMMUV2_NUMSMRGS_SHIFT))

/* ARM SMMUv2 architectural register offsets used by the fail-closed policy. */
#define PTS_DMA_SMMUV2_SCR0		0x000
#define PTS_DMA_SMMUV2_SCR0_USFCFG	BIT(10)
#define PTS_DMA_SMMUV2_SCR0_CLIENTPD	BIT(0)
#define PTS_DMA_SMMUV2_GFSR		0x048
#define PTS_DMA_SMMUV2_GFSR_CLEAR	0x800001ffU
#define PTS_DMA_SMMUV2_TLBIVMID		0x064
#define PTS_DMA_SMMUV2_TLBIALLNSNH	0x068
#define PTS_DMA_SMMUV2_TLBIALLH		0x06c
#define PTS_DMA_SMMUV2_TLBGSYNC		0x070
#define PTS_DMA_SMMUV2_S2CR_BASE	0x0c00
#define PTS_DMA_SMMUV2_S2CR_TYPE_MASK	GENMASK(17, 16)
#define PTS_DMA_SMMUV2_S2CR_TYPE_SHIFT	16
#define PTS_DMA_SMMUV2_S2CR_TRANS	0
#define PTS_DMA_SMMUV2_S2CR_FAULT	2
#define PTS_DMA_SMMUV2_S2CR_CBNDX_MASK	GENMASK(7, 0)

#define PTS_DMA_SMMUV2_CB_FSR		0x058
#define PTS_DMA_SMMUV2_CB_FSR_FAULT	0xc00001feU
#define PTS_DMA_SMMUV2_CB_FSR_IMAGE	0xc00007feU
#define PTS_DMA_SMMUV2_CB_S1_TLBIVA	0x600
#define PTS_DMA_SMMUV2_CB_S1_TLBIASID	0x610
#define PTS_DMA_SMMUV2_CB_S1_TLBIVAL	0x620
#define PTS_DMA_SMMUV2_CB_S2_TLBIIPAS2	0x630
#define PTS_DMA_SMMUV2_CB_S2_TLBIIPAS2L	0x638
#define PTS_DMA_SMMUV2_CB_TLBSYNC	0x7f0

struct pts_dma_range {
	phys_addr_t start;
	phys_addr_t last;
	unsigned long owner;
	u32 refs;
	bool used;
};

struct pts_dma_mmio_range {
	unsigned long va_start;
	unsigned long va_last;
	phys_addr_t phys_start;
	phys_addr_t phys_last;
	phys_addr_t page_start;
	phys_addr_t page_last;
	unsigned long owner;
	u64 smmuv2_meta;
	u32 refs;
	bool used;
	bool pending;
};

struct pts_dma_mmio_bounds {
	unsigned long va_start;
	unsigned long va_last;
	phys_addr_t phys_start;
	phys_addr_t phys_last;
	phys_addr_t page_start;
	phys_addr_t page_last;
};

struct pts_dma_pending_mmio {
	unsigned long va_start;
	phys_addr_t phys_start;
	size_t size;
	unsigned long owner;
	u64 smmuv2_meta;
	u32 refs;
	bool used;
};

struct pts_dma_state {
	atomic_t lock;
	u32 magic;
	u16 nr_ranges;
	u16 nr_mmio_ranges;
	bool active;
	bool policy_failed;
	bool bootstrap_complete;
	bool bootstrap_queue_closed;
	bool bootstrap_queue_failed;
	u16 nr_bootstrap_pt_pages;
	phys_addr_t bootstrap_pt_pages[PTS_DMA_MAX_BOOTSTRAP_PT_PAGES];
	struct pts_dma_range ranges[PTS_DMA_MAX_RANGES];
	struct pts_dma_mmio_range mmio[PTS_DMA_MAX_MMIO_RANGES];
};

/* Keep attacker-influenced policy bytes out of the executable TRP PMD. */
union pts_dma_state_page {
	struct pts_dma_state state;
	u8 bytes[PAGE_SIZE];
};

/*
 * The page comes from the page-granular linear map, so it has no second
 * writable kernel-image alias.  The pointer becomes immutable at the end of
 * init; pts_monitor_protect_range() later makes the page common-RO/monitor-RW
 * while preserving NX in both views.
 */
static union pts_dma_state_page *pts_dma_page __ro_after_init;

static DEFINE_MUTEX(pts_dma_init_lock);
static DEFINE_MUTEX(pts_dma_mmio_lock);
static struct pts_dma_pending_mmio
	pts_dma_pending_mmio[PTS_DMA_MAX_MMIO_RANGES];

static __always_inline struct pts_dma_state *pts_dma_state(void)
{
	return pts_dma_page ? &pts_dma_page->state : NULL;
}

/* Reserve while memblock and .data..ro_after_init are still writable. */
int __init pts_dma_prepare(void)
{
	phys_addr_t phys;

	if (pts_dma_page)
		return 0;
	phys = memblock_phys_alloc(PAGE_SIZE, PAGE_SIZE);
	if (!phys)
		return -ENOMEM;
	pts_dma_page = __va(phys);
	memset(pts_dma_page, 0, PAGE_SIZE);
	return 0;
}

/* Monitor-local lock: raw atomics cannot invoke lockdep or trace callbacks. */
static __always_inline void pts_dma_state_lock(struct pts_dma_state *state)
{
	while (raw_atomic_cmpxchg_acquire(&state->lock, 0, 1))
		asm volatile("yield" ::: "memory");
}

static __always_inline void pts_dma_state_unlock(struct pts_dma_state *state)
{
	raw_atomic_set_release(&state->lock, 0);
}

/* Volatile stores keep monitor callbacks from lowering this to memset(). */
static __always_inline void pts_dma_monitor_zero(void *ptr, size_t size)
{
	u8 *byte = ptr;

	while (size--)
		WRITE_ONCE(*byte++, 0);
}

static __always_inline bool pts_dma_intersects(phys_addr_t start,
					       phys_addr_t last,
					       phys_addr_t other_start,
					       phys_addr_t other_last)
{
	return start <= other_last && other_start <= last;
}

static __always_inline int pts_dma_check_domain_type(unsigned long type)
{
	if (type == IOMMU_DOMAIN_BLOCKED)
		return 0;
	if ((type & (__IOMMU_DOMAIN_PT | __IOMMU_DOMAIN_PLATFORM)) ||
	    !(type & __IOMMU_DOMAIN_PAGING))
		return -EPERM;

	return 0;
}

static __always_inline int pts_dma_phys_last(phys_addr_t start, size_t size,
					     phys_addr_t *last)
{
	phys_addr_t span;

	if (!size)
		return -EINVAL;

	span = size - 1;
	if ((size_t)span != size - 1 ||
	    check_add_overflow(start, span, last))
		return -EOVERFLOW;

	return 0;
}

static __always_inline int pts_dma_ulong_last(unsigned long start, size_t size,
					      unsigned long *last)
{
	unsigned long span;

	if (!size)
		return -EINVAL;

	span = size - 1;
	if ((size_t)span != size - 1 ||
	    check_add_overflow(start, span, last))
		return -EOVERFLOW;

	return 0;
}

static __always_inline unsigned int pts_dma_smmuv2_pgshift(u64 meta)
{
	return (meta >> PTS_DMA_SMMUV2_PGSHIFT_SHIFT) &
	       PTS_DMA_SMMUV2_PGSHIFT_MASK;
}

static __always_inline unsigned int pts_dma_smmuv2_numpage(u64 meta)
{
	return (meta >> PTS_DMA_SMMUV2_NUMPAGE_SHIFT) &
	       PTS_DMA_SMMUV2_NUMPAGE_MASK;
}

static __always_inline unsigned int pts_dma_smmuv2_numcbs(u64 meta)
{
	return (meta >> PTS_DMA_SMMUV2_NUMCBS_SHIFT) &
	       PTS_DMA_SMMUV2_NUMCBS_MASK;
}

static __always_inline unsigned int pts_dma_smmuv2_numsmrgs(u64 meta)
{
	return (meta >> PTS_DMA_SMMUV2_NUMSMRGS_SHIFT) &
	       PTS_DMA_SMMUV2_NUMSMRGS_MASK;
}

static __always_inline int
pts_dma_validate_smmuv2_layout(phys_addr_t phys, size_t size, u64 meta)
{
	unsigned int num_context_banks;
	unsigned int num_mapping_groups;
	unsigned int pgshift;
	unsigned int numpage;
	size_t global_size;
	size_t expected_size;

	if (!(meta & PTS_DMA_SMMUV2_META_TAG) ||
	    (meta & ~PTS_DMA_SMMUV2_META_MASK))
		return -EINVAL;

	pgshift = pts_dma_smmuv2_pgshift(meta);
	numpage = pts_dma_smmuv2_numpage(meta);
	num_context_banks = pts_dma_smmuv2_numcbs(meta);
	num_mapping_groups = pts_dma_smmuv2_numsmrgs(meta);

	if ((pgshift != 12 && pgshift != 16) ||
	    numpage < 2 || numpage > 256 || (numpage & (numpage - 1)) ||
	    !num_context_banks || num_context_banks > 128 ||
	    num_context_banks > numpage || !num_mapping_groups ||
	    num_mapping_groups > 65536)
		return -EINVAL;
	if (!IS_ALIGNED(phys, 1ULL << pgshift))
		return -EINVAL;

	global_size = (size_t)numpage << pgshift;
	expected_size = global_size << 1;
	if (size != expected_size || global_size <= PTS_DMA_SMMUV2_S2CR_BASE ||
	    num_mapping_groups >
	    (global_size - PTS_DMA_SMMUV2_S2CR_BASE) / sizeof(u32))
		return -EINVAL;

	return 0;
}

static int
pts_dma_pack_smmuv2_meta(phys_addr_t phys, size_t size,
			 unsigned int pgshift, unsigned int numpage,
			 unsigned int num_context_banks,
			 unsigned int num_mapping_groups, u64 *meta)
{
	u64 packed;

	if (pgshift > PTS_DMA_SMMUV2_PGSHIFT_MASK ||
	    numpage > PTS_DMA_SMMUV2_NUMPAGE_MASK ||
	    num_context_banks > PTS_DMA_SMMUV2_NUMCBS_MASK ||
	    num_mapping_groups > PTS_DMA_SMMUV2_NUMSMRGS_MASK)
		return -EINVAL;

	packed = PTS_DMA_SMMUV2_META_TAG |
		 ((u64)pgshift << PTS_DMA_SMMUV2_PGSHIFT_SHIFT) |
		 ((u64)numpage << PTS_DMA_SMMUV2_NUMPAGE_SHIFT) |
		 ((u64)num_context_banks << PTS_DMA_SMMUV2_NUMCBS_SHIFT) |
		 ((u64)num_mapping_groups << PTS_DMA_SMMUV2_NUMSMRGS_SHIFT);
	if (pts_dma_validate_smmuv2_layout(phys, size, packed))
		return -EINVAL;

	*meta = packed;
	return 0;
}

static int
pts_dma_validate_bootstrap_map(phys_addr_t phys, size_t size, int prot)
{
	phys_addr_t trp_start = __pa_symbol(_trp_start);
	phys_addr_t state_start = 0;
	phys_addr_t last;
	phys_addr_t trp_last;
	phys_addr_t state_last;
	int ret;

	ret = pts_dma_phys_last(phys, size, &last);
	if (ret)
		return ret;
	if (!(prot & (IOMMU_READ | IOMMU_WRITE)))
		return 0;
	ret = pts_dma_phys_last(trp_start, _trp_end - _trp_start, &trp_last);
	if (ret)
		return ret;
	if (pts_dma_intersects(phys, last, trp_start, trp_last))
		return -EPERM;
	if (READ_ONCE(pts_dma_page)) {
		state_start = __pa(pts_dma_page);
		ret = pts_dma_phys_last(state_start, PAGE_SIZE, &state_last);
		if (ret)
			return ret;
		if (pts_dma_intersects(phys, last, state_start, state_last))
			return -EPERM;
	}

	return 0;
}

static __always_inline int
pts_dma_get_mmio_bounds(unsigned long va_start, phys_addr_t phys_start,
			size_t size, struct pts_dma_mmio_bounds *bounds)
{
	phys_addr_t page_last;
	int ret;

	ret = pts_dma_ulong_last(va_start, size, &bounds->va_last);
	if (ret)
		return ret;
	ret = pts_dma_phys_last(phys_start, size, &bounds->phys_last);
	if (ret)
		return ret;
	if (offset_in_page(va_start) != offset_in_page(phys_start))
		return -EINVAL;

	bounds->va_start = va_start;
	bounds->phys_start = phys_start;
	bounds->page_start = round_down(phys_start, (phys_addr_t)PAGE_SIZE);
	page_last = round_down(bounds->phys_last, (phys_addr_t)PAGE_SIZE);
	if (check_add_overflow(page_last, (phys_addr_t)PAGE_SIZE - 1,
			       &bounds->page_last))
		return -EOVERFLOW;

	return 0;
}

static int pts_dma_lookup_pte(pgd_t *root, unsigned long addr,
			      pte_t **entry_ptr, pte_t *entry)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *pte;

	if (!root)
		return -EFAULT;
	pgd = pgd_offset_pgd(root, addr);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return -EFAULT;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d) || p4d_leaf(*p4d))
		return -EFAULT;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud) || pud_leaf(*pud))
		return -EFAULT;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_leaf(*pmd))
		return -EFAULT;
	pte = pte_offset_kernel(pmd, addr);
	*entry = ptep_get(pte);
	if (entry_ptr)
		*entry_ptr = pte;

	return pte_valid(*entry) ? 0 : -EFAULT;
}

static int
pts_dma_validate_mmio_mapping(const struct pts_dma_mmio_bounds *bounds,
			      bool protected)
{
	pteval_t device_attr = pgprot_val(pgprot_device(PAGE_KERNEL)) &
			       PTE_ATTRINDX_MASK;
	pteval_t strict_device_attr = pgprot_val(pgprot_noncached(PAGE_KERNEL)) &
				      PTE_ATTRINDX_MASK;
	phys_addr_t phys_page = bounds->page_start;
	unsigned long va_page = bounds->va_start & PAGE_MASK;

	for (;;) {
		pte_t *kernel_pte;
		pteval_t attr;
		phys_addr_t mapped_page;
		pte_t pte;
		int ret;

		ret = pts_dma_lookup_pte(init_mm.pgd, va_page, &kernel_pte, &pte);
		if (ret)
			return ret;

		mapped_page = (phys_addr_t)pte_pfn(pte) << PAGE_SHIFT;
		if (mapped_page != phys_page)
			return -EXDEV;

		attr = pte_val(pte) & PTE_ATTRINDX_MASK;
		if (attr != device_attr && attr != strict_device_attr)
			return -EPERM;
		if (pfn_is_map_memory(__phys_to_pfn(phys_page)))
			return -EPERM;

		if (protected) {
			pte_t *monitor_pte;
			pte_t monitor_entry;

			if (pte_write(pte))
				return -EACCES;
			ret = pts_dma_lookup_pte(pts_monitor_pgd, va_page,
						 &monitor_pte, &monitor_entry);
			if (ret)
				return ret;
			if (monitor_pte == kernel_pte || !pte_write(monitor_entry) ||
			    pte_pfn(monitor_entry) != pte_pfn(pte) ||
			    (pte_val(monitor_entry) & PTE_ATTRINDX_MASK) != attr)
				return -EACCES;
		}

		if (phys_page == bounds->page_last)
			break;
		phys_page += PAGE_SIZE;
		va_page += PAGE_SIZE;
	}

	return 0;
}

static __always_inline bool pts_dma_started(void)
{
	struct pts_dma_state *state = pts_dma_state();

	/* Pairs with the release which publishes initialized policy state. */
	return state && smp_load_acquire(&state->active);
}

static __always_inline bool
pts_dma_policy_is_failed(const struct pts_dma_state *state)
{
	/* Pairs with the release store which makes a failure permanent. */
	return smp_load_acquire(&state->policy_failed);
}

static __always_inline bool pts_dma_active(void)
{
	struct pts_dma_state *state = pts_dma_state();

	return pts_dma_started() &&
	       READ_ONCE(state->magic) == PTS_DMA_STATE_MAGIC &&
	       !pts_dma_policy_is_failed(state);
}

static __always_inline bool pts_dma_bootstrap_complete(void)
{
	struct pts_dma_state *state = pts_dma_state();

	if (!pts_dma_active())
		return false;

	/* Pairs with the release after all pending MMIO ranges are drained. */
	return smp_load_acquire(&state->bootstrap_complete);
}

static int pts_dma_monitor_call(void (*fn)(void),
				const unsigned long *args, unsigned int nr_args)
{
	s64 ret;

	if (!READ_ONCE(pts_monitor_pgd_ready) ||
	    !pts_is_private_index(READ_ONCE(monitor_pgd_index)))
		return -EACCES;

	ret = pts_call_common(monitor_pgd_index, fn, args, nr_args,
			      this_cpu_read(pts_monitor_sp));
	if (ret < INT_MIN || ret > INT_MAX)
		return -ERANGE;

	return ret;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_queue_bootstrap_pt_page(unsigned long phys_arg,
				  unsigned long unused2,
				  unsigned long unused3,
				  unsigned long unused4,
				  unsigned long unused5,
				  unsigned long unused6)
{
	struct pts_dma_state *state = pts_dma_state();
	phys_addr_t phys = phys_arg;
	phys_addr_t last;
	int ret;
	int i;

	if (!state)
		return -ENOMEM;
	ret = pts_dma_phys_last(phys, PAGE_SIZE, &last);
	if (ret || !IS_ALIGNED(phys, PAGE_SIZE)) {
		pts_dma_state_lock(state);
		if (!READ_ONCE(state->active) &&
		    !READ_ONCE(state->bootstrap_queue_closed))
			state->bootstrap_queue_failed = true;
		pts_dma_state_unlock(state);
		return ret ? ret : -EINVAL;
	}

	pts_dma_state_lock(state);
	if (READ_ONCE(state->active)) {
		ret = -EALREADY;
		goto out_unlock;
	}
	if (state->bootstrap_queue_closed) {
		ret = -EBUSY;
		goto out_unlock;
	}
	if (state->bootstrap_queue_failed) {
		ret = -EUCLEAN;
		goto out_unlock;
	}

	for (i = 0; i < state->nr_bootstrap_pt_pages; i++) {
		if (state->bootstrap_pt_pages[i] == phys) {
			ret = 0;
			goto out_unlock;
		}
	}
	if (state->nr_bootstrap_pt_pages ==
	    PTS_DMA_MAX_BOOTSTRAP_PT_PAGES) {
		state->bootstrap_queue_failed = true;
		ret = -ENOSPC;
		goto out_unlock;
	}

	state->bootstrap_pt_pages[state->nr_bootstrap_pt_pages++] = phys;
	ret = 0;

out_unlock:
	pts_dma_state_unlock(state);
	return ret;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_activate(unsigned long trp_phys, unsigned long trp_size,
		   unsigned long state_phys, unsigned long state_size,
		   unsigned long unused5, unsigned long unused6)
{
	struct pts_dma_state *state = pts_dma_state();
	struct pts_dma_range *trp_range;
	struct pts_dma_range *state_range;
	phys_addr_t trp_last;
	phys_addr_t state_last;
	u16 nr_bootstrap;
	int i;
	int j;
	int ret;

	if (!state)
		return -ENOMEM;
	ret = pts_dma_phys_last(trp_phys, trp_size, &trp_last);
	if (ret)
		return ret;
	if (trp_phys != __pa_symbol_nodebug(_trp_start) ||
	    trp_size != (unsigned long)(_trp_end - _trp_start) ||
	    !IS_ALIGNED(trp_phys, PAGE_SIZE) ||
	    !IS_ALIGNED(trp_size, PAGE_SIZE))
		return -EINVAL;
	ret = pts_dma_phys_last(state_phys, state_size, &state_last);
	if (ret)
		return ret;
	/* Avoid CONFIG_DEBUG_VIRTUAL's out-of-TRP address helper here. */
	if (state_phys != __pa_nodebug(pts_dma_page) ||
	    state_size != PAGE_SIZE ||
	    !IS_ALIGNED(state_phys, PAGE_SIZE) ||
	    pts_dma_intersects(trp_phys, trp_last, state_phys, state_last))
		return -EINVAL;

	/* Freeze and validate the pre-activation monitor page-table queue. */
	pts_dma_state_lock(state);
	if (READ_ONCE(state->active)) {
		ret = READ_ONCE(state->magic) == PTS_DMA_STATE_MAGIC &&
		      !READ_ONCE(state->policy_failed) ? 0 : -EUCLEAN;
		goto out_unlock_queue;
	}
	state->bootstrap_queue_closed = true;
	if (state->bootstrap_queue_failed ||
	    state->nr_bootstrap_pt_pages > PTS_DMA_MAX_BOOTSTRAP_PT_PAGES) {
		ret = -EUCLEAN;
		goto out_unlock_queue;
	}

	nr_bootstrap = state->nr_bootstrap_pt_pages;
	for (i = 0; i < nr_bootstrap; i++) {
		phys_addr_t page = state->bootstrap_pt_pages[i];
		phys_addr_t page_last;

		ret = pts_dma_phys_last(page, PAGE_SIZE, &page_last);
		if (ret || !IS_ALIGNED(page, PAGE_SIZE) ||
		    pts_dma_intersects(page, page_last, trp_phys, trp_last) ||
		    pts_dma_intersects(page, page_last, state_phys, state_last)) {
			state->bootstrap_queue_failed = true;
			ret = ret ? ret : -EUCLEAN;
			goto out_unlock_queue;
		}
		for (j = 0; j < i; j++) {
			if (state->bootstrap_pt_pages[j] == page) {
				state->bootstrap_queue_failed = true;
				ret = -EUCLEAN;
				goto out_unlock_queue;
			}
		}
	}

	/*
	 * Keep the queue lock through initialization and publication.  A racing
	 * queue callback must not enter while the registry is being rebuilt or have
	 * its lock word cleared underneath it.
	 */
	state->magic = 0;
	state->nr_ranges = 0;
	state->nr_mmio_ranges = 0;
	state->active = false;
	state->policy_failed = false;
	state->bootstrap_complete = false;
	pts_dma_monitor_zero(state->ranges, sizeof(state->ranges));
	pts_dma_monitor_zero(state->mmio, sizeof(state->mmio));

	/* The TRP region and the detached policy page are permanent deny ranges. */
	trp_range = &state->ranges[0];
	trp_range->start = trp_phys;
	trp_range->last = trp_last;
	trp_range->owner = (unsigned long)pts_dma_page;
	trp_range->refs = 1;
	trp_range->used = true;
	state_range = &state->ranges[1];
	state_range->start = state_phys;
	state_range->last = state_last;
	state_range->owner = (unsigned long)pts_dma_page;
	state_range->refs = 1;
	state_range->used = true;
	state->nr_ranges = PTS_DMA_PERMANENT_RANGES;
	for (i = 0; i < nr_bootstrap; i++) {
		struct pts_dma_range *range =
			&state->ranges[PTS_DMA_PERMANENT_RANGES + i];

		range->start = state->bootstrap_pt_pages[i];
		range->last = state->bootstrap_pt_pages[i] + PAGE_SIZE - 1;
		range->owner = (unsigned long)pts_monitor_pgd;
		range->refs = 1;
		range->used = true;
		state->nr_ranges++;
	}
	pts_dma_monitor_zero(state->bootstrap_pt_pages,
			     sizeof(state->bootstrap_pt_pages));
	state->nr_bootstrap_pt_pages = 0;
	state->bootstrap_queue_failed = false;
	state->bootstrap_queue_closed = true;
	state->magic = PTS_DMA_STATE_MAGIC;
	/* Publish only after the lock, registry, and magic are initialized. */
	smp_store_release(&state->active, true);
	pts_dma_state_unlock(state);

	return 0;

out_unlock_queue:
	pts_dma_state_unlock(state);
	return ret;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_fail(unsigned long unused1, unsigned long unused2,
	       unsigned long unused3, unsigned long unused4,
	       unsigned long unused5, unsigned long unused6)
{
	struct pts_dma_state *state = pts_dma_state();
	int ret;

	if (!state)
		return -ENOMEM;

	pts_dma_state_lock(state);
	if (!READ_ONCE(state->active) ||
	    READ_ONCE(state->magic) != PTS_DMA_STATE_MAGIC) {
		ret = -EACCES;
		goto out_unlock;
	}

	/* This bit is deliberately monotonic after activation. */
	smp_store_release(&state->policy_failed, true);
	ret = 0;

out_unlock:
	pts_dma_state_unlock(state);
	return ret;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_finish_bootstrap(unsigned long unused1, unsigned long unused2,
			   unsigned long unused3, unsigned long unused4,
			   unsigned long unused5, unsigned long unused6)
{
	struct pts_dma_state *state = pts_dma_state();
	int i;

	if (!READ_ONCE(state->active) ||
	    READ_ONCE(state->magic) != PTS_DMA_STATE_MAGIC)
		return -EACCES;
	if (pts_dma_policy_is_failed(state))
		return -EUCLEAN;

	pts_dma_state_lock(state);
	if (READ_ONCE(state->policy_failed)) {
		pts_dma_state_unlock(state);
		return -EUCLEAN;
	}
	for (i = 0; i < PTS_DMA_MAX_MMIO_RANGES; i++) {
		if (state->mmio[i].used && state->mmio[i].pending) {
			pts_dma_state_unlock(state);
			return -EBUSY;
		}
	}
	pts_dma_state_unlock(state);

	/* Publish only after every queued MMIO range is protected. */
	smp_store_release(&state->bootstrap_complete, true);
	return 0;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_protect_range(unsigned long phys_arg, unsigned long size_arg,
			unsigned long owner, unsigned long unused4,
			unsigned long unused5, unsigned long unused6)
{
	struct pts_dma_state *state = pts_dma_state();
	struct pts_dma_range *free_range = NULL;
	phys_addr_t phys = phys_arg;
	phys_addr_t last;
	int ret;
	int i;

	if (!READ_ONCE(state->active) ||
	    READ_ONCE(state->magic) != PTS_DMA_STATE_MAGIC)
		return -EACCES;
	if (pts_dma_policy_is_failed(state))
		return -EUCLEAN;
	if (!owner)
		return -EINVAL;
	if (!READ_ONCE(state->bootstrap_complete) &&
	    owner != (unsigned long)pts_monitor_pgd)
		return -EACCES;

	ret = pts_dma_phys_last(phys, size_arg, &last);
	if (ret)
		return ret;

	pts_dma_state_lock(state);
	if (READ_ONCE(state->policy_failed)) {
		ret = -EUCLEAN;
		goto out_unlock;
	}
	for (i = 0; i < PTS_DMA_MAX_MMIO_RANGES; i++) {
		struct pts_dma_mmio_range *range = &state->mmio[i];

		if (range->used &&
		    pts_dma_intersects(phys, last, range->page_start,
				       range->page_last)) {
			ret = -EBUSY;
			goto out_unlock;
		}
	}

	for (i = 0; i < PTS_DMA_MAX_RANGES; i++) {
		struct pts_dma_range *range = &state->ranges[i];

		if (!range->used) {
			if (!free_range)
				free_range = range;
			continue;
		}
		if (range->start != phys || range->last != last ||
		    range->owner != owner)
			continue;
		if (range->refs == U32_MAX) {
			ret = -EOVERFLOW;
			goto out_unlock;
		}
		range->refs++;
		ret = 0;
		goto out_unlock;
	}

	if (!free_range || state->nr_ranges == PTS_DMA_MAX_RANGES) {
		ret = -ENOSPC;
		goto out_unlock;
	}

	free_range->start = phys;
	free_range->last = last;
	free_range->owner = owner;
	free_range->refs = 1;
	free_range->used = true;
	state->nr_ranges++;
	ret = 0;

out_unlock:
	pts_dma_state_unlock(state);
	return ret;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_validate_map(unsigned long phys_arg,
		       unsigned long size_arg, unsigned long prot_arg,
		       unsigned long unused4, unsigned long unused5,
		       unsigned long unused6)
{
	struct pts_dma_state *state = pts_dma_state();
	phys_addr_t phys = phys_arg;
	phys_addr_t last;
	int ret;
	int i;

	if (!READ_ONCE(state->active) ||
	    READ_ONCE(state->magic) != PTS_DMA_STATE_MAGIC ||
	    !READ_ONCE(state->bootstrap_complete))
		return -EACCES;
	if (pts_dma_policy_is_failed(state))
		return -EUCLEAN;

	ret = pts_dma_phys_last(phys, size_arg, &last);
	if (ret)
		return ret;
	if (!(prot_arg & (IOMMU_READ | IOMMU_WRITE)))
		return 0;

	pts_dma_state_lock(state);
	if (READ_ONCE(state->policy_failed)) {
		ret = -EUCLEAN;
		goto out_unlock;
	}
	for (i = 0; i < PTS_DMA_MAX_RANGES; i++) {
		struct pts_dma_range *range = &state->ranges[i];

		if (range->used &&
		    pts_dma_intersects(phys, last,
				       range->start, range->last)) {
			ret = -EPERM;
			goto out_unlock;
		}
	}
	for (i = 0; i < PTS_DMA_MAX_MMIO_RANGES; i++) {
		struct pts_dma_mmio_range *range = &state->mmio[i];

		if (range->used &&
		    pts_dma_intersects(phys, last, range->page_start,
				       range->page_last)) {
			ret = -EPERM;
			goto out_unlock;
		}
	}
	ret = 0;

out_unlock:
	pts_dma_state_unlock(state);
	return ret;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_validate_domain(unsigned long type, unsigned long unused2,
			  unsigned long unused3, unsigned long unused4,
			  unsigned long unused5, unsigned long unused6)
{
	struct pts_dma_state *state = pts_dma_state();

	if (!READ_ONCE(state->active) ||
	    READ_ONCE(state->magic) != PTS_DMA_STATE_MAGIC ||
	    !READ_ONCE(state->bootstrap_complete))
		return -EACCES;
	if (pts_dma_policy_is_failed(state))
		return -EUCLEAN;

	return pts_dma_check_domain_type(type);
}

static __always_inline int
pts_dma_smmuv2_strict_state(const struct pts_dma_mmio_range *range)
{
	void __iomem *base = (void __iomem *)range->va_start;
	unsigned int num_context_banks;
	unsigned int num_mapping_groups;
	u32 reg;
	unsigned int i;

	num_context_banks = pts_dma_smmuv2_numcbs(range->smmuv2_meta);
	num_mapping_groups = pts_dma_smmuv2_numsmrgs(range->smmuv2_meta);

	reg = readl_relaxed(base + PTS_DMA_SMMUV2_SCR0);
	if ((reg & (PTS_DMA_SMMUV2_SCR0_CLIENTPD |
		    PTS_DMA_SMMUV2_SCR0_USFCFG)) !=
	    PTS_DMA_SMMUV2_SCR0_USFCFG)
		return -EPERM;

	for (i = 0; i < num_mapping_groups; i++) {
		unsigned int type;

		reg = readl_relaxed(base + PTS_DMA_SMMUV2_S2CR_BASE +
				    i * sizeof(reg));
		type = (reg & PTS_DMA_SMMUV2_S2CR_TYPE_MASK) >>
		       PTS_DMA_SMMUV2_S2CR_TYPE_SHIFT;
		if (type == PTS_DMA_SMMUV2_S2CR_FAULT)
			continue;
		if (type != PTS_DMA_SMMUV2_S2CR_TRANS ||
		    (reg & PTS_DMA_SMMUV2_S2CR_CBNDX_MASK) >=
		    num_context_banks)
			return -EPERM;
	}

	return 0;
}

static __always_inline bool
pts_dma_smmuv2_fault_clear_allowed(unsigned long addr,
				   unsigned long value, u32 image_mask,
				   u32 reset_literal)
{
	u32 requested = value;
	u32 live;

	if (value != requested || (requested & ~image_mask))
		return false;
	if (reset_literal && requested == reset_literal)
		return true;

	live = readl_relaxed((void __iomem *)addr);
	return !(requested & ~live);
}

static __always_inline bool
pts_dma_smmuv2_write_allowed(const struct pts_dma_mmio_range *range,
			     unsigned long addr, unsigned long value,
			     unsigned long width)
{
	unsigned int num_context_banks;
	unsigned int pgshift;
	unsigned int numpage;
	unsigned long offset;
	unsigned long reg;
	unsigned long page;

	pgshift = pts_dma_smmuv2_pgshift(range->smmuv2_meta);
	numpage = pts_dma_smmuv2_numpage(range->smmuv2_meta);
	num_context_banks = pts_dma_smmuv2_numcbs(range->smmuv2_meta);
	offset = addr - range->va_start;
	page = offset >> pgshift;
	reg = offset & ((1UL << pgshift) - 1);

	if (page == 0) {
		if (width != sizeof(u32))
			return false;
		switch (reg) {
		case PTS_DMA_SMMUV2_GFSR:
			return pts_dma_smmuv2_fault_clear_allowed(addr, value,
					PTS_DMA_SMMUV2_GFSR_CLEAR, 0);
		case PTS_DMA_SMMUV2_TLBIVMID:
		case PTS_DMA_SMMUV2_TLBIALLNSNH:
		case PTS_DMA_SMMUV2_TLBIALLH:
		case PTS_DMA_SMMUV2_TLBGSYNC:
			return true;
		default:
			return false;
		}
	}

	/* GR1 and unused global pages contain routing/configuration state. */
	if (page < numpage || page - numpage >= num_context_banks)
		return false;

	switch (reg) {
	case PTS_DMA_SMMUV2_CB_FSR:
		if (width != sizeof(u32))
			return false;
		return pts_dma_smmuv2_fault_clear_allowed(addr, value,
				PTS_DMA_SMMUV2_CB_FSR_IMAGE,
				PTS_DMA_SMMUV2_CB_FSR_FAULT);
	case PTS_DMA_SMMUV2_CB_S1_TLBIASID:
	case PTS_DMA_SMMUV2_CB_TLBSYNC:
		return width == sizeof(u32);
	case PTS_DMA_SMMUV2_CB_S1_TLBIVA:
	case PTS_DMA_SMMUV2_CB_S1_TLBIVAL:
	case PTS_DMA_SMMUV2_CB_S2_TLBIIPAS2:
	case PTS_DMA_SMMUV2_CB_S2_TLBIIPAS2L:
		return width == sizeof(u32) || width == sizeof(u64);
	default:
		return false;
	}
}

/* Return one of PTS_DMA_MMIO_* for a successful registration attempt. */
static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_register_mmio(unsigned long va_start, unsigned long size_arg,
			unsigned long phys_arg, unsigned long owner,
			unsigned long refs_arg, unsigned long smmuv2_meta)
{
	struct pts_dma_state *state = pts_dma_state();
	struct pts_dma_mmio_range *free_range = NULL;
	struct pts_dma_mmio_bounds bounds;
	int ret;
	int i;

	if (!READ_ONCE(state->active) ||
	    READ_ONCE(state->magic) != PTS_DMA_STATE_MAGIC)
		return -EACCES;
	if (pts_dma_policy_is_failed(state))
		return -EUCLEAN;
	if (!owner || !refs_arg)
		return -EINVAL;
	if (refs_arg > U32_MAX)
		return -EOVERFLOW;

	ret = pts_dma_get_mmio_bounds(va_start, phys_arg, size_arg, &bounds);
	if (ret)
		return ret;
	ret = pts_dma_validate_smmuv2_layout(phys_arg, size_arg, smmuv2_meta);
	if (ret)
		return ret;

	pts_dma_state_lock(state);
	if (READ_ONCE(state->policy_failed)) {
		ret = -EUCLEAN;
		goto out_unlock;
	}
	for (i = 0; i < PTS_DMA_MAX_RANGES; i++) {
		struct pts_dma_range *range = &state->ranges[i];

		if (range->used &&
		    pts_dma_intersects(bounds.page_start, bounds.page_last,
				       range->start, range->last)) {
			ret = -EPERM;
			goto out_unlock;
		}
	}

	for (i = 0; i < PTS_DMA_MAX_MMIO_RANGES; i++) {
		struct pts_dma_mmio_range *range = &state->mmio[i];

		if (!range->used) {
			if (!free_range)
				free_range = range;
			continue;
		}

		if (range->va_start == bounds.va_start &&
		    range->va_last == bounds.va_last &&
		    range->phys_start == bounds.phys_start &&
		    range->phys_last == bounds.phys_last) {
			if (range->owner != owner ||
			    range->smmuv2_meta != smmuv2_meta) {
				ret = -EEXIST;
				goto out_unlock;
			}
			if (range->pending) {
				/*
				 * A failed protection attempt may be retried after
				 * additional boot-time registrations accumulated.
				 * Pending references are monotonic; never accept a
				 * stale or corrupted lower count.
				 */
				if (refs_arg < range->refs) {
					ret = -EUCLEAN;
					goto out_unlock;
				}
				range->refs = refs_arg;
				ret = PTS_DMA_MMIO_PENDING;
				goto out_unlock;
			}
			if (refs_arg > U32_MAX - range->refs) {
				ret = -EOVERFLOW;
				goto out_unlock;
			}
			range->refs += refs_arg;
			ret = PTS_DMA_MMIO_DUPLICATE;
			goto out_unlock;
		}

		if ((bounds.va_start <= range->va_last &&
		     range->va_start <= bounds.va_last) ||
		    pts_dma_intersects(bounds.page_start, bounds.page_last,
				       range->page_start, range->page_last)) {
			ret = -EBUSY;
			goto out_unlock;
		}
	}

	if (!free_range ||
	    state->nr_mmio_ranges == PTS_DMA_MAX_MMIO_RANGES) {
		ret = -ENOSPC;
		goto out_unlock;
	}

	free_range->va_start = bounds.va_start;
	free_range->va_last = bounds.va_last;
	free_range->phys_start = bounds.phys_start;
	free_range->phys_last = bounds.phys_last;
	free_range->page_start = bounds.page_start;
	free_range->page_last = bounds.page_last;
	free_range->owner = owner;
	free_range->smmuv2_meta = smmuv2_meta;
	free_range->refs = refs_arg;
	free_range->used = true;
	free_range->pending = true;
	state->nr_mmio_ranges++;
	ret = PTS_DMA_MMIO_NEW;

out_unlock:
	pts_dma_state_unlock(state);
	return ret;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_commit_mmio(unsigned long va_start, unsigned long size_arg,
		      unsigned long phys_arg, unsigned long owner,
		      unsigned long unused5, unsigned long smmuv2_meta)
{
	struct pts_dma_state *state = pts_dma_state();
	phys_addr_t phys_start = phys_arg;
	phys_addr_t phys_last;
	unsigned long va_last;
	int ret;
	int i;

	if (!READ_ONCE(state->active) ||
	    READ_ONCE(state->magic) != PTS_DMA_STATE_MAGIC)
		return -EACCES;
	if (pts_dma_policy_is_failed(state))
		return -EUCLEAN;
	if (!owner)
		return -EINVAL;

	ret = pts_dma_ulong_last(va_start, size_arg, &va_last);
	if (ret)
		return ret;
	ret = pts_dma_phys_last(phys_start, size_arg, &phys_last);
	if (ret)
		return ret;

	pts_dma_state_lock(state);
	if (READ_ONCE(state->policy_failed)) {
		ret = -EUCLEAN;
		goto out_unlock;
	}
	for (i = 0; i < PTS_DMA_MAX_MMIO_RANGES; i++) {
		struct pts_dma_mmio_range *range = &state->mmio[i];

		if (!range->used || !range->pending ||
		    range->va_start != va_start || range->va_last != va_last ||
		    range->phys_start != phys_start ||
		    range->phys_last != phys_last || range->owner != owner ||
		    range->smmuv2_meta != smmuv2_meta)
			continue;

		ret = pts_dma_smmuv2_strict_state(range);
		if (ret)
			goto out_unlock;
		range->pending = false;
		ret = 0;
		goto out_unlock;
	}
	ret = -ENOENT;

out_unlock:
	pts_dma_state_unlock(state);
	return ret;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_drop_mmio_refs(unsigned long va_start, unsigned long size_arg,
			 unsigned long phys_arg, unsigned long owner,
			 unsigned long refs_arg, unsigned long smmuv2_meta)
{
	struct pts_dma_state *state = pts_dma_state();
	phys_addr_t phys_start = phys_arg;
	phys_addr_t phys_last;
	unsigned long va_last;
	int ret;
	int i;

	if (!READ_ONCE(state->active) ||
	    READ_ONCE(state->magic) != PTS_DMA_STATE_MAGIC)
		return -EACCES;
	if (pts_dma_policy_is_failed(state))
		return -EUCLEAN;
	if (!owner || !refs_arg)
		return -EINVAL;
	if (refs_arg > U32_MAX)
		return -EOVERFLOW;

	ret = pts_dma_ulong_last(va_start, size_arg, &va_last);
	if (ret)
		return ret;
	ret = pts_dma_phys_last(phys_start, size_arg, &phys_last);
	if (ret)
		return ret;

	pts_dma_state_lock(state);
	if (READ_ONCE(state->policy_failed)) {
		ret = -EUCLEAN;
		goto out_unlock;
	}
	for (i = 0; i < PTS_DMA_MAX_MMIO_RANGES; i++) {
		struct pts_dma_mmio_range *range = &state->mmio[i];

		if (!range->used || range->va_start != va_start ||
		    range->va_last != va_last ||
		    range->phys_start != phys_start ||
		    range->phys_last != phys_last || range->owner != owner ||
		    range->smmuv2_meta != smmuv2_meta)
			continue;

		if (range->pending || range->refs <= refs_arg) {
			ret = -EUCLEAN;
			goto out_unlock;
		}
		range->refs -= refs_arg;
		ret = 0;
		goto out_unlock;
	}
	ret = -ENOENT;

out_unlock:
	pts_dma_state_unlock(state);
	return ret;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_validate_kernel_mapping(unsigned long phys_arg,
				  unsigned long size_arg,
				  unsigned long writable,
				  unsigned long unused4,
				  unsigned long unused5,
				  unsigned long unused6)
{
	struct pts_dma_state *state = pts_dma_state();
	phys_addr_t phys = phys_arg;
	phys_addr_t last;
	int ret;
	int i;

	if (!READ_ONCE(state->active) ||
	    READ_ONCE(state->magic) != PTS_DMA_STATE_MAGIC ||
	    !READ_ONCE(state->bootstrap_complete))
		return -EACCES;
	if (pts_dma_policy_is_failed(state))
		return -EUCLEAN;

	ret = pts_dma_phys_last(phys, size_arg, &last);
	if (ret)
		return ret;
	if (!writable)
		return 0;

	pts_dma_state_lock(state);
	if (READ_ONCE(state->policy_failed)) {
		ret = -EUCLEAN;
		goto out_unlock;
	}
	for (i = 0; i < PTS_DMA_MAX_MMIO_RANGES; i++) {
		struct pts_dma_mmio_range *range = &state->mmio[i];

		if (range->used &&
		    pts_dma_intersects(phys, last, range->page_start,
				       range->page_last)) {
			ret = -EPERM;
			goto out_unlock;
		}
	}
	ret = 0;

out_unlock:
	pts_dma_state_unlock(state);
	return ret;
}

static noinline notrace __section(".trp.text.pts_dma") unsigned long
__pts_dma_mmio_write(unsigned long owner, unsigned long addr,
		     unsigned long value, unsigned long width,
		     unsigned long unused5, unsigned long unused6)
{
	struct pts_dma_state *state = pts_dma_state();
	unsigned long addr_last;
	int ret;
	int i;

	if (!READ_ONCE(state->active) ||
	    READ_ONCE(state->magic) != PTS_DMA_STATE_MAGIC ||
	    !READ_ONCE(state->bootstrap_complete))
		return -EACCES;
	if (pts_dma_policy_is_failed(state))
		return -EUCLEAN;
	if (!owner || (width != sizeof(u32) && width != sizeof(u64)) ||
	    !IS_ALIGNED(addr, width) ||
	    check_add_overflow(addr, width - 1, &addr_last))
		return -EINVAL;

	pts_dma_state_lock(state);
	if (READ_ONCE(state->policy_failed)) {
		ret = -EUCLEAN;
		goto out_unlock;
	}
	for (i = 0; i < PTS_DMA_MAX_MMIO_RANGES; i++) {
		struct pts_dma_mmio_range *range = &state->mmio[i];

		if (!range->used || range->pending || range->owner != owner ||
		    addr < range->va_start || addr_last > range->va_last)
			continue;
		if (!pts_dma_smmuv2_write_allowed(range, addr, value, width)) {
			ret = -EPERM;
			goto out_unlock;
		}

		if (width == sizeof(u32))
			writel((u32)value, (void __iomem *)addr);
		else
			writeq((u64)value, (void __iomem *)addr);
		ret = 0;
		goto out_unlock;
	}
	ret = -EPERM;

out_unlock:
	pts_dma_state_unlock(state);
	return ret;
}

NOKPROBE_SYMBOL(__pts_dma_activate);
NOKPROBE_SYMBOL(__pts_dma_queue_bootstrap_pt_page);
NOKPROBE_SYMBOL(__pts_dma_fail);
NOKPROBE_SYMBOL(__pts_dma_finish_bootstrap);
NOKPROBE_SYMBOL(__pts_dma_protect_range);
NOKPROBE_SYMBOL(__pts_dma_validate_map);
NOKPROBE_SYMBOL(__pts_dma_validate_domain);
NOKPROBE_SYMBOL(__pts_dma_register_mmio);
NOKPROBE_SYMBOL(__pts_dma_commit_mmio);
NOKPROBE_SYMBOL(__pts_dma_drop_mmio_refs);
NOKPROBE_SYMBOL(__pts_dma_validate_kernel_mapping);
NOKPROBE_SYMBOL(__pts_dma_mmio_write);

static int
pts_dma_queue_mmio_locked(unsigned long va_start, phys_addr_t phys_start,
			  size_t size, unsigned long owner, u64 smmuv2_meta)
{
	struct pts_dma_pending_mmio *free_pending = NULL;
	struct pts_dma_mmio_bounds bounds;
	int ret;
	int i;

	ret = pts_dma_get_mmio_bounds(va_start, phys_start, size, &bounds);
	if (ret)
		return ret;
	ret = pts_dma_validate_smmuv2_layout(phys_start, size, smmuv2_meta);
	if (ret)
		return ret;
	ret = pts_dma_validate_mmio_mapping(&bounds, false);
	if (ret)
		return ret;

	for (i = 0; i < PTS_DMA_MAX_MMIO_RANGES; i++) {
		struct pts_dma_pending_mmio *pending = &pts_dma_pending_mmio[i];
		struct pts_dma_mmio_bounds other;

		if (!pending->used) {
			if (!free_pending)
				free_pending = pending;
			continue;
		}

		ret = pts_dma_get_mmio_bounds(pending->va_start,
					      pending->phys_start,
					      pending->size, &other);
		if (WARN_ON_ONCE(ret))
			return -EUCLEAN;

		if (bounds.va_start == other.va_start &&
		    bounds.va_last == other.va_last &&
		    bounds.phys_start == other.phys_start &&
		    bounds.phys_last == other.phys_last) {
			if (pending->owner != owner ||
			    pending->smmuv2_meta != smmuv2_meta)
				return -EEXIST;
			if (pending->refs == U32_MAX)
				return -EOVERFLOW;
			pending->refs++;
			return 0;
		}

		if ((bounds.va_start <= other.va_last &&
		     other.va_start <= bounds.va_last) ||
		    pts_dma_intersects(bounds.page_start, bounds.page_last,
				       other.page_start, other.page_last))
			return -EBUSY;
	}

	if (!free_pending)
		return -ENOSPC;

	free_pending->va_start = va_start;
	free_pending->phys_start = phys_start;
	free_pending->size = size;
	free_pending->owner = owner;
	free_pending->smmuv2_meta = smmuv2_meta;
	free_pending->refs = 1;
	free_pending->used = true;
	return 0;
}

static int
pts_dma_register_mmio_active_locked(unsigned long va_start,
				    phys_addr_t phys_start, size_t size,
				    unsigned long owner, u32 refs,
				    u64 smmuv2_meta)
{
	struct pts_dma_mmio_range policy_range = {
		.va_start = va_start,
		.smmuv2_meta = smmuv2_meta,
	};
	struct pts_dma_mmio_bounds bounds;
	unsigned long args[] = {
		va_start, size, phys_start, owner, refs, smmuv2_meta
	};
	int rollback_ret;
	int registration;
	int ret;

	ret = pts_dma_get_mmio_bounds(va_start, phys_start, size, &bounds);
	if (ret)
		return ret;
	ret = pts_dma_validate_smmuv2_layout(phys_start, size, smmuv2_meta);
	if (ret)
		return ret;
	ret = pts_dma_validate_mmio_mapping(&bounds, false);
	if (ret)
		return ret;
	/* Avoid making a known-unsafe aperture RO before the final monitor check. */
	ret = pts_dma_smmuv2_strict_state(&policy_range);
	if (ret)
		return ret;

	registration = pts_dma_monitor_call((void (*)(void))
					    __pts_dma_register_mmio,
					    args, ARRAY_SIZE(args));
	if (registration < 0)
		return registration;
	if (registration != PTS_DMA_MMIO_NEW &&
	    registration != PTS_DMA_MMIO_DUPLICATE &&
	    registration != PTS_DMA_MMIO_PENDING)
		return -EUCLEAN;

	ret = pts_monitor_protect_range(va_start, size);
	if (ret) {
		/* A partial private-view construction must never become retryable. */
		if (pts_dma_monitor_call((void (*)(void))__pts_dma_fail,
					 NULL, 0))
			ret = -EUCLEAN;
		goto rollback;
	}
	ret = pts_dma_validate_mmio_mapping(&bounds, true);
	if (ret) {
		/* The PTEs have changed; preserve failure as a terminal state. */
		if (pts_dma_monitor_call((void (*)(void))__pts_dma_fail,
					 NULL, 0))
			ret = -EUCLEAN;
		goto rollback;
	}
	if (registration == PTS_DMA_MMIO_DUPLICATE)
		return 0;

	ret = pts_dma_monitor_call((void (*)(void))__pts_dma_commit_mmio,
				   args, ARRAY_SIZE(args));
	if (ret)
		pr_err("PTS DMA: MMIO registration commit failed: %d\n", ret);
	return ret;

rollback:
	/* A new/pending entry must remain tracked after a possibly partial protect. */
	if (registration != PTS_DMA_MMIO_DUPLICATE)
		return ret;

	rollback_ret = pts_dma_monitor_call((void (*)(void))
					    __pts_dma_drop_mmio_refs,
					    args, ARRAY_SIZE(args));
	if (rollback_ret)
		pr_err("PTS DMA: MMIO registration rollback failed: %d\n",
		       rollback_ret);
	return ret;
}

static int pts_dma_drain_pending_mmio_locked(void)
{
	int ret;
	int i;

	for (i = 0; i < PTS_DMA_MAX_MMIO_RANGES; i++) {
		struct pts_dma_pending_mmio *pending = &pts_dma_pending_mmio[i];

		if (!pending->used)
			continue;

		ret = pts_dma_register_mmio_active_locked(pending->va_start,
							  pending->phys_start,
							  pending->size,
							  pending->owner,
							  pending->refs,
							  pending->smmuv2_meta);
		if (ret)
			return ret;

		memset(pending, 0, sizeof(*pending));
	}

	return pts_dma_monitor_call((void (*)(void))
				    __pts_dma_finish_bootstrap, NULL, 0);
}

int pts_dma_init(void)
{
	unsigned long args[4];
	int ret;

	BUILD_BUG_ON(sizeof(struct pts_dma_state) > PAGE_SIZE);

	mutex_lock(&pts_dma_init_lock);
	if (!pts_dma_page) {
		ret = -ENOMEM;
		goto out_unlock;
	}
	if (pts_dma_started() && !pts_dma_active()) {
		ret = -EUCLEAN;
		goto out_unlock;
	}

	args[0] = __pa_symbol(_trp_start);
	args[1] = (unsigned long)(_trp_end - _trp_start);
	args[2] = __pa(pts_dma_page);
	args[3] = PAGE_SIZE;
	if (!pts_dma_active()) {
		/*
		 * Revoke the common writable alias before publishing active state.
		 * The activation callback initializes through the monitor-writable,
		 * NX alias, so there is no common-kernel mutation window.
		 */
		ret = pts_monitor_protect_range((unsigned long)pts_dma_page,
						PAGE_SIZE);
		if (ret)
			goto out_unlock;
		/* Queue the root only after the policy page is common read-only. */
		ret = pts_dma_protect_monitor_pt_page(__pa(pts_monitor_pgd));
		if (ret)
			goto out_unlock;
		ret = pts_dma_monitor_call((void (*)(void))__pts_dma_activate,
					   args, ARRAY_SIZE(args));
		if (ret)
			goto out_unlock;
	}
	if (pts_dma_bootstrap_complete()) {
		ret = 0;
		goto out_unlock;
	}

	mutex_lock(&pts_dma_mmio_lock);
	ret = pts_dma_drain_pending_mmio_locked();
	mutex_unlock(&pts_dma_mmio_lock);

out_unlock:
	mutex_unlock(&pts_dma_init_lock);
	return ret;
}

int pts_dma_protect_range(phys_addr_t phys, size_t size, const void *owner)
{
	unsigned long args[] = { phys, size, (unsigned long)owner };

	if (!pts_dma_started())
		return -EAGAIN;
	if (!pts_dma_active())
		return -EUCLEAN;
	if (!pts_dma_bootstrap_complete() && owner != pts_monitor_pgd)
		return -EAGAIN;

	return pts_dma_monitor_call((void (*)(void))__pts_dma_protect_range,
				    args, ARRAY_SIZE(args));
}
EXPORT_SYMBOL_GPL(pts_dma_protect_range);

int pts_dma_protect_monitor_pt_page(phys_addr_t phys)
{
	unsigned long args[] = { phys };
	int fail_ret;
	int ret;

	if (!READ_ONCE(pts_dma_page))
		return 0;
	if (pts_dma_started())
		goto protect_active;

	ret = pts_dma_monitor_call((void (*)(void))
				   __pts_dma_queue_bootstrap_pt_page,
				   args, ARRAY_SIZE(args));
	if (ret != -EALREADY && ret != -EBUSY)
		return ret;

	/* Activation raced the queue operation; register in active state instead. */
	if (!pts_dma_started())
		return -EUCLEAN;

protect_active:
	ret = pts_dma_protect_range(phys, PAGE_SIZE, pts_monitor_pgd);
	if (!ret)
		return 0;

	/* Prevent a later retry from committing with an untracked private table. */
	fail_ret = pts_dma_monitor_call((void (*)(void))__pts_dma_fail,
					NULL, 0);
	return fail_ret ? -EUCLEAN : ret;
}

int pts_dma_validate_map(const struct iommu_domain *domain, phys_addr_t phys,
			 size_t size, int prot)
{
	unsigned long args[] = { phys, size, prot };

	/* A NULL domain intentionally denotes a direct-DMA mapping. */
	(void)domain;
	if (!pts_dma_started())
		return pts_dma_validate_bootstrap_map(phys, size, prot);
	if (!pts_dma_active())
		return -EUCLEAN;
	if (!pts_dma_bootstrap_complete())
		return -EACCES;

	return pts_dma_monitor_call((void (*)(void))__pts_dma_validate_map,
				    args, ARRAY_SIZE(args));
}
EXPORT_SYMBOL_GPL(pts_dma_validate_map);

int pts_dma_validate_domain(const struct iommu_domain *domain)
{
	unsigned long args[1];
	unsigned long type;

	if (!domain)
		return -EINVAL;
	type = READ_ONCE(domain->type);
	if (!pts_dma_started())
		return pts_dma_check_domain_type(type);
	if (!pts_dma_active())
		return -EUCLEAN;
	if (!pts_dma_bootstrap_complete())
		return -EACCES;

	args[0] = type;
	return pts_dma_monitor_call((void (*)(void))__pts_dma_validate_domain,
				    args, ARRAY_SIZE(args));
}
EXPORT_SYMBOL_GPL(pts_dma_validate_domain);

int pts_dma_register_smmuv2_mmio(void __iomem *base, phys_addr_t phys,
				 size_t size, const void *owner,
				 unsigned int pgshift,
				 unsigned int numpage,
				 unsigned int num_context_banks,
				 unsigned int num_mapping_groups)
{
	unsigned long va_start = (unsigned long)base;
	unsigned long owner_token = (unsigned long)owner;
	u64 smmuv2_meta;
	int ret;

	if (!base || !owner)
		return -EINVAL;
	ret = pts_dma_pack_smmuv2_meta(phys, size, pgshift, numpage,
				       num_context_banks, num_mapping_groups,
				       &smmuv2_meta);
	if (ret)
		return ret;

	mutex_lock(&pts_dma_mmio_lock);
	if (pts_dma_started() && !pts_dma_active())
		ret = -EUCLEAN;
	else if (pts_dma_bootstrap_complete())
		ret = -EPERM;
	else
		ret = pts_dma_queue_mmio_locked(va_start, phys, size,
						owner_token, smmuv2_meta);

	mutex_unlock(&pts_dma_mmio_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(pts_dma_register_smmuv2_mmio);

int pts_dma_validate_kernel_mapping(phys_addr_t phys, size_t size,
				    bool writable)
{
	unsigned long args[] = { phys, size, writable };

	if (!pts_dma_started())
		return 0;
	if (!pts_dma_active())
		return -EUCLEAN;
	if (!pts_dma_bootstrap_complete())
		return -EACCES;

	return pts_dma_monitor_call((void (*)(void))
				    __pts_dma_validate_kernel_mapping,
				    args, ARRAY_SIZE(args));
}
EXPORT_SYMBOL_GPL(pts_dma_validate_kernel_mapping);

int pts_dma_mmio_write32(const void *owner, void __iomem *addr, u32 value)
{
	unsigned long args[] = {
		(unsigned long)owner, (unsigned long)addr, value, sizeof(value)
	};

	if (!pts_dma_started())
		return -EAGAIN;
	if (!pts_dma_active())
		return -EUCLEAN;
	if (!pts_dma_bootstrap_complete())
		return -EACCES;

	return pts_dma_monitor_call((void (*)(void))__pts_dma_mmio_write,
				    args, ARRAY_SIZE(args));
}
EXPORT_SYMBOL_GPL(pts_dma_mmio_write32);

int pts_dma_mmio_write64(const void *owner, void __iomem *addr, u64 value)
{
	unsigned long args[] = {
		(unsigned long)owner, (unsigned long)addr,
		(unsigned long)value, sizeof(value)
	};

	if (!pts_dma_started())
		return -EAGAIN;
	if (!pts_dma_active())
		return -EUCLEAN;
	if (!pts_dma_bootstrap_complete())
		return -EACCES;

	return pts_dma_monitor_call((void (*)(void))__pts_dma_mmio_write,
				    args, ARRAY_SIZE(args));
}
EXPORT_SYMBOL_GPL(pts_dma_mmio_write64);
