/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __ASM_PTS_H
#define __ASM_PTS_H

#define PTS_ASID_BASE_8	0x80
#define PTS_ASID_COUNT_8	0x60
#define PTS_ASID_BASE_16	0x8000
#define PTS_ASID_COUNT_16	0x6000
#define PTS_TTBR_NR_ENTRIES	77824
#define PTS_TTBR_EXEC_ENTRY_SIZE	20
#define PTS_TTBR_FIRST_DYNAMIC	4
#define PTS_TTBR_SHARED_POOL	0
#define PTS_TTBR_PRIVATE_POOL	1
#define PTS_TTBR_NR_POOLS	2

#ifndef __ASSEMBLY__
#include <linux/list.h>
#include <linux/types.h>

#define PTS_INVALID_INDEX	(~0ULL)

struct pts_stack {
	unsigned long old_sp;
	void *sp;
};

struct pts_pt_page {
	void *page;
	struct list_head node;
};

/* PTS instruction-scanner finding classes. */
enum pts_sensitive_insn_type {
	PTS_INSN_NONE,
	PTS_INSN_PTBR,
	PTS_INSN_MMU_CONTROL,
	PTS_INSN_INTERRUPT_CONTROL,
	PTS_INSN_TLB_INVALIDATE,
};

struct pts_insn_scan_result {
	size_t offset;
	u32 instruction;
	enum pts_sensitive_insn_type type;
};

extern char __pts_vectors[];
extern char _tlb_resident_data[];
extern char _tlb_resident_data_end[];
extern char _trp_start[];
extern char _trp_end[];
extern char _trp_data[];
extern char _trp_data_end[];
extern char ttbr_exec_list[];
extern char ttbr_exec_list_end[];
/* TRP data, writable only in the monitor after boot. */
extern unsigned long ttbr_bitmap[];
extern u32 pts_ttbr_free_head[PTS_TTBR_NR_POOLS];
extern u32 pts_ttbr_next_free[PTS_TTBR_NR_ENTRIES];
extern unsigned long monitor_pgd_index;
extern u16 pts_asid_base;
extern u16 pts_asid_count;
extern u16 pts_asid_slots;
extern u16 pts_asid_stride;
extern void *pts_monitor_sp_point;
extern pgd_t *pts_monitor_pgd;
extern int pts_monitor_pgd_ready;
bool pts_is_protected_table_page(unsigned long addr, unsigned int level);

static inline bool pts_is_private_index(u64 index)
{
	return index >= PTS_TTBR_FIRST_DYNAMIC && index < pts_asid_slots;
}

static inline u16 pts_asid_for_index(u64 index)
{
	return pts_asid_base + index * pts_asid_stride;
}

void _trp_init(void);
u64 _ttbr_add_entry(u64 ttbr, bool set_asid, u16 asid_base,
		    u16 asid_slots, u16 asid_stride, bool linear);
void _ttbr_invalidate_entry(u64 index);
u64 _ttbr_get_entry(u64 index);
void _ttbr0_install_reserved_pg_dir(void);
void _ttbr1_write_by_index(u64 index);
void _ttbr1_install_trp_monitor_with_fields(u64 asid, u64 cnp);
void _ttbr1_write_by_index_with_fields(u64 index, u64 asid, u64 cnp);
void _ttbr0_write_by_index_with_fields(u64 index, u64 asid, u64 cnp);
void mte_load(void);
void mte_store(void);
void exception_stub(void);
u64 __pts_call_common(u64 index, void (*func)(void), unsigned long *vec,
		      u64 *idx_ptr, void *sp);

u64 ptbr_add_entry(u64 ptbr, bool sync, bool set_asid);
u64 ptbr_get_entry(u64 index);
u64 ptbr_free_entry(u64 index, u16 sync);

struct pts_ptbr_occupancy {
	u32 used;
	u32 capacity;
};

#ifdef CONFIG_PTS_TEST
extern u32 pts_ttbr_pool_used[PTS_TTBR_NR_POOLS];
/* Both measurement wrappers report occupancy of the ordinary PGD pool. */
u64 ptbr_add_entry_measured(u64 ttbr, struct pts_ptbr_occupancy *before);
u64 ptbr_free_entry_measured(u64 index, struct pts_ptbr_occupancy *before);
bool pts_ptbr_uses_linear_search(void);
void pts_ptbr_selftest_run(void);
#endif

/* ARM64 PTS functions */
void pts_init(void);
void pts_init_ttbr_free_lists(void);
void reserve_asid_for_pts(void);

void ttbr1_install_ptbr_by_index(u64 index, u16 asid, u16 cnp);
void ttbr0_install_ptbr_by_index(u64 index, u16 asid, u16 cnp);
void pts_install_init_mm_domain(u64 index);

unsigned long pts_call_read(unsigned long index,
			    const unsigned long *args, unsigned int arg_cnt,
			    unsigned long *dest, void *sp);

s64 pts_call_common(unsigned long index, void (*func)(void),
		    const unsigned long *args, unsigned int arg_cnt, void *sp);
s64 pts_call_module(unsigned long index, void (*func)(void),
		    const unsigned long *args, unsigned int arg_cnt, void *sp);

long sync_pgd_vmalloc(pgd_t *sync_pgd);

pte_t *lookup_pte(pgd_t *pgd, unsigned long va);
int setup_private_4k_view(pgd_t *dst_pgd, pgd_t *src_pgd, unsigned long va,
			  struct list_head *pt_pages);
void set_pgd_ro(pgd_t *pgd, unsigned long start, unsigned long end);
void set_pgd_rx(pgd_t *pgd, unsigned long start, unsigned long end);

long mirror_va(unsigned long va);
int pts_monitor_protect_range(unsigned long start, size_t size);

enum pts_sensitive_insn_type pts_classify_insn(u32 insn);
int pts_scan_exec_range(const void *addr, size_t size,
			struct pts_insn_scan_result *result);
int pts_scan_exec_mapping(phys_addr_t phys, size_t size,
			  struct pts_insn_scan_result *result);
/* PTSmon-internal primitive used by atomic page-table publication helpers. */
int __pts_scan_exec_mapping(phys_addr_t phys, size_t size,
			    struct pts_insn_scan_result *result);

void pts_run_test(void);

DECLARE_PER_CPU(void *, pts_monitor_sp_base);
DECLARE_PER_CPU(void *, pts_monitor_sp);

void alloc_pts_stack(void **sp_base, void **sp_top);
void free_pts_stack(void **sp_base, void **sp_top);

#endif /* !__ASSEMBLY__ */
#endif /* __ASM_PTS_H */
