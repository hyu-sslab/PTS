/* arch/x86/include/asm/pts.h */
#pragma once
#ifndef __ASM_PTS_H
#define __ASM_PTS_H

#include <linux/types.h>
#include <asm/pts_exec_scan.h>
//#include <asm/pgtable_types.h>

#define phys_to_ttbr(addr) (addr)

/* Validate RAM PFNs, then scan the corresponding x86 direct-map bytes. */
int pts_x86_scan_mapping(phys_addr_t phys, size_t len,
			 struct pts_x86_scan_result *result);
/* Execute a virtual-range scan in the PTSmon address space when available. */
int pts_x86_validate_exec_range(const void *code, size_t len,
				struct pts_x86_scan_result *result);
/*
 * Validate a prospective executable mapping in the address space rooted at
 * @pgd_phys.  In addition to the new physical extent, this checks both
 * virtual boundaries with the existing executable neighbours.  Once PTSmon
 * is active, @pgd_phys must identify init_mm or an active CR3-list entry;
 * every walked page-table page is also RAM-checked before dereferencing it.
 */
int pts_x86_validate_exec_mapping(phys_addr_t pgd_phys,
				  unsigned long address, phys_addr_t phys,
				  size_t len,
				  struct pts_x86_scan_result *result);

u64 pts_x86_ptlist_add_checked(u64 cr3, bool set_asid);
u64 pts_x86_ptlist_free_checked(u64 index);

struct kobject;

u64 ptbr_add_entry(u64 ptbr, bool set_asid);
s64 pts_test_ptbr_add_entry(u64 ptbr, bool set_asid);
#define PTS_X86_PTBR_CAPACITY 78592
extern bool pts_cr3_linear;
const char *pts_ptbr_allocator_name(void);
u32 pts_ptbr_used(void);
s64 pts_test_ptbr_add_measured(u64 cr3, u32 *before);
u64 pts_test_ptbr_free_measured(u64 index, u32 *before);
bool pts_test_ptbr_released(u64 index, u64 test_cr3);
int pts_overhead_blocks_init(struct kobject *kobj);
#ifdef CONFIG_PTS_RETENTION_TEST
int pts_retention_init(struct kobject *kobj);
#else
static inline int pts_retention_init(struct kobject *kobj) { return 0; }
#endif
extern unsigned long exception_stub(unsigned long ip);
extern char cr3_critical_start[];
//u64 ptbr_add_entry_asid(u64 ptbr);
u64 ptbr_get_entry(u64 index);
u64 ptbr_free_entry(u64 index);

//// ARM64 PTS functions
//void pts_init(void);
//int reserve_asid_for_trp(void);
//u16 get_new_asid_for_trp(void);

void install_monitor_pgd(void);
void install_kernel_pgd(void);
//void debug_monitor_and_kernel_pgd(void);

//DECLARE_PER_CPU(u16, is_in_trp_monitor);

//extern char __pts_vectors[];
extern pgd_t *pts_monitor_pgd;
extern unsigned long monitor_pgd_index;
extern unsigned long pts_monitor_pgd_pa;
extern int pts_monitor_pgd_ready;

/* Executable TRP bounds and instruction-embedded x86 PTBR storage. */
extern char _tlb_resident_start[];
extern char _tlb_resident_end[];
extern u8 PT_imm_table[];
extern u64 cr3_bitmap[];

//void sync_monitor_pgd(void);

unsigned long pts_call_read(unsigned long index,
    const unsigned long *args, unsigned int arg_cnt, unsigned long* dest,
    void* sp);
unsigned long pts_call_common(unsigned long index, void (*func)(void),
			      const unsigned long *args, unsigned int arg_cnt,
			      void *sp);
#define pts_call_module pts_call_common
unsigned long pts_call_common_test(unsigned long index, void (*func)(void),
			      const unsigned long *args, unsigned int arg_cnt,
			      void *sp);

pte_t *pts_lookup_pte(pgd_t *pgd, unsigned long va);
pte_t *pts_lookup_pte_kernel(pgd_t *pgd_base, unsigned long addr);
int setup_private_4k_view(pgd_t *new_pgd, pgd_t *orig_pgd, unsigned long va);
void set_pgd_ro(pgd_t* pgd, unsigned long start, unsigned long end);
void set_pgd_rx(pgd_t* pgd, unsigned long start, unsigned long end);

long mirror_va(unsigned long va);

void pts_run_test(void);

extern void *pts_monitor_sp_point;
DECLARE_PER_CPU(void *, pts_monitor_sp_base);
DECLARE_PER_CPU(void *, pts_monitor_sp);

void alloc_pts_stack(void **sp_base, void **sp_top);
void free_pts_stack(void **sp_base, void **sp_top);


#endif /* __ASM_PTS_H */
