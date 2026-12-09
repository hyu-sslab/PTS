#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/bitops.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/uaccess.h> /* copy_to_kernel_nofault */
#include <asm/pgtable.h>
#include <linux/seq_file.h>
#include <asm/sysreg.h>
#include <asm/set_memory.h>
#include <linux/sort.h>

#ifdef CONFIG_PTS
#include <asm/pts.h>
#endif

u64 TAG_MEM_BASE[1 << 16];
u64 base_median;

struct overhead_stats {
    u64 total;
    u64 min;
    u64 max;
    u64 median;
    u64 p95;
    u64 p99;
    u32 count;
};

static int cmp_u64(const void *a, const void *b)
{
    u64 va = *(const u64 *)a;
    u64 vb = *(const u64 *)b;

    if (va > vb)
        return 1;
    if (va < vb)
        return -1;
    return 0;
}

static u64 percentile_from_sorted(u64 *arr, u32 n, u32 pct)
{
    if (!n)
        return 0;

    return arr[(pct * (u64)(n - 1)) / 100];
}

static void finalize_stats(u64 *samples, struct overhead_stats *s)
{
    if (!s->count) {
        s->min = 0;
        s->max = 0;
        s->median = 0;
        s->p95 = 0;
        s->p99 = 0;
        return;
    }

    sort(samples, s->count, sizeof(u64), cmp_u64, NULL);

    if (s->min == ULONG_MAX)
        s->min = samples[0];
    s->median = (s->count % 2) ?
        samples[s->count / 2] :
        (samples[s->count / 2 - 1] + samples[s->count / 2]) / 2;
    s->p95 = percentile_from_sorted(samples, s->count, 95);
    s->p99 = percentile_from_sorted(samples, s->count, 99);
}

static inline u64 cycles_to_ns(u64 cycles, u64 cntfrq)
{
    return (cycles * 1000000000ULL) / cntfrq;
}

static bool pmccntr_enabled;

static void pts_enable_pmccntr(void)
{
    if (pmccntr_enabled)
        return;

    write_sysreg(read_sysreg(pmuserenr_el0) | BIT(0), pmuserenr_el0);
    isb();

    write_sysreg(read_sysreg(pmcr_el0) | BIT(0) | BIT(2), pmcr_el0);
    isb();

    write_sysreg(BIT(31), pmcntenset_el0);
    isb();

    pmccntr_enabled = true;
}

static inline u64 pts_read_cycles(void)
{
    return read_sysreg(pmccntr_el0);
}

int pts_test_funcs(void);
int pts_test_trp_protection(void);
int pts_test_pgd_protection(void);
int pts_test_pt_modification(void);

void pts_run_test(void)
{
    int ret;
    pr_info("PTS_TEST: Starting PTS tests\n");

    ret = pts_test_funcs();
    if (ret) pr_err("PTS_TEST: PTS functions test failed\n");
    else pr_info("PTS_TEST: PTS functions test entry returned\n");

    ret = pts_test_trp_protection();
    if (ret) pr_err("PTS_TEST: TRP protection test failed\n");
    else pr_info("PTS_TEST: TRP protection test entry returned\n");
    
    ret = pts_test_pgd_protection();
    if (ret) pr_err("PTS_TEST: PGD protection test failed\n");
    else pr_info("PTS_TEST: PGD protection test entry returned\n");

    pr_info("PTS_TEST: test run complete\n");
}
#ifdef CONFIG_PTS
int pts_test_funcs(void)
{
    void *new_pgdp;
	u64 old_ttbr, new_ttbr, ttbr, index, asid, cnp, ret;

    //Get current ttbr1 info
	asm volatile("mrs %0, ttbr1_el1" : "=r"(old_ttbr));
    asid = (old_ttbr & TTBR_ASID_MASK) >> 48;
    cnp = old_ttbr & TTBR_CNP_BIT;

	new_pgdp = (void *)__get_free_page(GFP_KERNEL);
	if (!new_pgdp) {
		pr_err("PTS_TEST: Failed to alloc page\n");
        return -ENOMEM;
	}
	memcpy(new_pgdp, swapper_pg_dir, PAGE_SIZE);
	new_ttbr = phys_to_ttbr(virt_to_phys(new_pgdp));

    // Test add ptbr entry
    index = ptbr_add_entry(new_ttbr, false, false);

    // Test get ptbr entry
    ttbr = ptbr_get_entry(index);
    if (ttbr != new_ttbr) {
        pr_err("PTS_TEST: PTBR mismatch: expected=%#llx got=%#llx\n",
            (unsigned long long)new_ttbr,
            (unsigned long long)ttbr);
        ret = -1;
        goto out_free;
    }

    // Test install ptbr entry
    ttbr1_install_ptbr_by_index(index, asid, cnp);
    asm volatile("mrs %0, ttbr1_el1" : "=r"(ttbr));
    if ((ttbr & ~(TTBR_ASID_MASK | TTBR_CNP_BIT)) != new_ttbr) {
        pr_err("PTS_TEST: TTBR1 install failed: expected=%#llx got=%#llx\n",
            (unsigned long long)new_ttbr,
            (unsigned long long)(ttbr & ~(TTBR_ASID_MASK | TTBR_CNP_BIT)));
        ret = -1;
        goto out_free;
    }
    // Test free ptbr entry
    ptbr_free_entry(index, 1);
    ret = ptbr_get_entry(index);
    if (ret != 0) {
        pr_err("PTS_TEST: ptbr free failed: expected=0 got=%#llx\n",
            (unsigned long long)ret);
        ret = -1;
        goto out_free;
    }
    ret = 0; //success
out_free:
    // Cleanup and restore original ttbr1
    free_page((unsigned long)new_pgdp);
    ttbr1_install_ptbr_by_index(0, asid, cnp); //restore original ttbr1
    return ret;
}
#else
int pts_test_funcs(void)
{
    return 0;
}
#endif

#ifdef CONFIG_PTS
int pts_test_trp_protection(void)
{
    int ret;
    u64 tmp = 0xDEADBEEF;
    // Try to write trp data region with monitor pgd
    //If access succeeds, the test is successful
    u64 index = ptbr_add_entry(tmp, true, false); //dummy entry to get index

    // Try to write trp data region with kernel pgd
    //If access fails, the test is successful
    extern char ttbr_list[];
    
    ret = copy_to_kernel_nofault(&ttbr_list[index], &tmp, sizeof(tmp));
    if (ret == 0) {
        pr_err("PTS_TEST: TRP protection test failed: kernel pgd write succeeded\n");
       ret = -1;
    } else {
        ret = 0; //success
    }
    ptbr_free_entry(index, 1);
    return ret;
}
#else
int pts_test_trp_protection(void)
{
    return 0;
}
#endif

#ifdef CONFIG_PTS
int pts_test_pgd_protection(void)
{
    int ret;

    pgd_t *kernel_pgd = init_mm.pgd;
    extern pgd_t* trp_monitor_pgd;
    pgd_t *m_pgd = trp_monitor_pgd;

    int pgd_i, pud_i, pmd_i, pte_i;

    int test_access(pgd_t *pgd_entry, pud_t *pud_entry, pmd_t *pmd_entry, pte_t *pte_entry, pgd_t *m_pgd) {
    
    int ret;
    pte_t pte_tmp = READ_ONCE(*pte_entry);
    pmd_t pmd_tmp = READ_ONCE(*pmd_entry);
    pud_t pud_tmp = READ_ONCE(*pud_entry);
    pgd_t pgd_tmp = READ_ONCE(*pgd_entry);
    pgd_t m_pgd_tmp = READ_ONCE(*m_pgd);

    ret = copy_to_kernel_nofault(pte_entry, &pte_tmp, sizeof(pte_tmp));
    if (ret == 0) {
        pr_err("PTS_TEST: PGD protection test failed: kernel PGD PTE write succeeded\n");
        return -1;
    }

    ret = copy_to_kernel_nofault(pmd_entry, &pmd_tmp, sizeof(pmd_tmp));
    if (ret == 0) {
        pr_err("PTS_TEST: PGD protection test failed: kernel PGD PMD write succeeded\n");
        return -1;
    }

    ret = copy_to_kernel_nofault(pud_entry, &pud_tmp, sizeof(pud_tmp));
    if (ret == 0) {
        pr_err("PTS_TEST: PGD protection test failed: kernel PGD PUD write succeeded\n");
        return -1;
    }

    ret = copy_to_kernel_nofault(pgd_entry, &pgd_tmp, sizeof(pgd_tmp));
    if (ret == 0) {
        pr_err("PTS_TEST: PGD protection test failed: kernel PGD KPGD write succeeded\n");
        return -1;
    }
    ret = copy_to_kernel_nofault(m_pgd, &m_pgd_tmp, sizeof(m_pgd_tmp));
    if (ret == 0) {
        pr_err("PTS_TEST: PGD protection test failed: monitor PGD MPGD write succeeded\n");
        return -1;
    }
	
    // Try to write pgd ~ pte with monitor pgd
    //If access succeeds, the test is successful
    dsb(ishst);
    flush_tlb_all();
    dsb(ish);

    ret = pts_call_common(monitor_pgd_index, (void (*)(void))copy_to_kernel_nofault,
        (unsigned long[]){(unsigned long)pte_entry, (unsigned long)&pte_tmp, sizeof(pte_tmp)}, 3, this_cpu_read(mon_sp));
    if(ret != 0) {
        pr_err("PTS_TEST: PGD protection test failed: monitor PGD PTE write failed\n");
        return -1;
    }
    ret = pts_call_common(monitor_pgd_index, (void (*)(void))copy_to_kernel_nofault,
        (unsigned long[]){(unsigned long)pmd_entry, (unsigned long)&pmd_tmp, sizeof(pmd_tmp)}, 3, this_cpu_read(mon_sp));
    if(ret != 0) {
        pr_err("PTS_TEST: PGD protection test failed: monitor PGD PMD write failed\n");
        return -1;
    }
    ret = pts_call_common(monitor_pgd_index, (void (*)(void))copy_to_kernel_nofault,
        (unsigned long[]){(unsigned long)pud_entry, (unsigned long)&pud_tmp, sizeof(pud_tmp)}, 3, this_cpu_read(mon_sp));
    if(ret != 0) {
        pr_err("PTS_TEST: PGD protection test failed: monitor PGD PUD write failed\n");
        return -1;
    }
    ret = pts_call_common(monitor_pgd_index, (void (*)(void))copy_to_kernel_nofault,
        (unsigned long[]){(unsigned long)pgd_entry, (unsigned long)&pgd_tmp, sizeof(pgd_tmp)}, 3, this_cpu_read(mon_sp));
    if(ret != 0) {
        pr_err("PTS_TEST: PGD protection test failed: monitor PGD KPGD write failed\n");
        return -1;
    }
    ret = pts_call_common(monitor_pgd_index, (void (*)(void))copy_to_kernel_nofault,
        (unsigned long[]){(unsigned long)m_pgd, (unsigned long)&m_pgd_tmp, sizeof(m_pgd_tmp)}, 3, this_cpu_read(mon_sp));
    if(ret != 0) {
        pr_err("PTS_TEST: PGD protection test failed: monitor PGD MPGD write failed\n");
        return -1;
    }
    ret = 0; //success
out_restore:
    return ret;
    }

    for (pgd_i = 0; pgd_i < PTRS_PER_PGD; pgd_i++) {
        pgd_t *kpgd = &kernel_pgd[pgd_i];
		if (pgd_none(*kpgd) || pgd_bad(*kpgd) || !pgd_present(*kpgd))
			continue;
		unsigned long pud_pa = pgd_val(*kpgd) & PHYS_MASK & PAGE_MASK;
		if (!pud_pa || !pfn_valid(pud_pa >> PAGE_SHIFT))
			continue;
		pud_t *pud = __va(pud_pa);
		for (pud_i = 0; pud_i < PTRS_PER_PUD; pud_i++) {
			if (pud_none(pud[pud_i]) || pud_bad(pud[pud_i]) ||
				!pud_present(pud[pud_i]) || pud_sect(pud[pud_i]))
				continue;
			unsigned long pmd_pa = pud_val(pud[pud_i]) & PHYS_MASK & PAGE_MASK;
			if (!pmd_pa || !pfn_valid(pmd_pa >> PAGE_SHIFT))
				continue;
			pmd_t *pmd = __va(pmd_pa);
			for (pmd_i = 0; pmd_i < PTRS_PER_PMD; pmd_i++) {
				if (pmd_none(pmd[pmd_i]) || pmd_bad(pmd[pmd_i]) ||
					!pmd_present(pmd[pmd_i]) || pmd_sect(pmd[pmd_i]))
					continue;
				unsigned long pte_pa = pmd_val(pmd[pmd_i]) & PHYS_MASK & PAGE_MASK;
				if (!pte_pa || !pfn_valid(pte_pa >> PAGE_SHIFT))
					continue;
				pte_t *pte = __va(pte_pa);
				for (pte_i = 0; pte_i < PTRS_PER_PTE; pte_i++) {
					if (pte_none(pte[pte_i]) || !pte_present(pte[pte_i]))
						continue;
					ret = test_access(&kernel_pgd[pgd_i], &pud[pud_i], &pmd[pmd_i], &pte[pte_i], &m_pgd[pgd_i]);
                    if(ret) return ret;
				}
			}
		}
	}
    return 0; //success
}
#else
int pts_test_pgd_protection(void)
{    
    return 0;
}
#endif

static int pts_interrupt_overhead(unsigned int n)
{
    u32 i;
    u64 start, end, delta;

    pts_enable_pmccntr();

    struct overhead_stats exception_stats = {.min = ULONG_MAX};
    struct overhead_stats exception_base_stats = {.min = ULONG_MAX};
    struct overhead_stats stub_stats = {.min = ULONG_MAX};
    struct overhead_stats base_stats = {.min = ULONG_MAX};
    struct overhead_stats switch_stats = {.min = ULONG_MAX};

    u64 *exception_samples = NULL;
    u64 *exception_base_samples = NULL;
    u64 *stub_samples = NULL;
    u64 *base_samples = NULL;
    u64 *switch_samples = NULL;

    u64 exception_base_median = 0;

    #ifdef CONFIG_PTS
    extern void exception_stub(void);
    #endif
    const unsigned int iterations = n;
    u32 v;

    exception_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    exception_base_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    stub_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    base_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    switch_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    if (!exception_samples || !exception_base_samples ||
        !stub_samples || !base_samples || !switch_samples) {
        kfree(exception_samples);
        kfree(exception_base_samples);
        kfree(stub_samples);
        kfree(base_samples);
        kfree(switch_samples);
        return -ENOMEM;
    }
    
    unsigned long flag;

    preempt_disable();
    migrate_disable();
    local_irq_save(flag);
    for (i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();

        isb();
        end = pts_read_cycles();

        delta = end - start;
        base_samples[base_stats.count] = delta;
        base_stats.total += delta;
        if (delta < base_stats.min)
            base_stats.min = delta;
        if (delta > base_stats.max)
            base_stats.max = delta;
        base_stats.count++;
    }
    local_irq_restore(flag);
    migrate_enable();
    preempt_enable();

    finalize_stats(base_samples, &base_stats);
    base_median = base_stats.median;

    unsigned long test_va;
#ifdef CONFIG_PTS
    test_va = (unsigned long)trp_monitor_pgd;
#else
    test_va = (unsigned long)swapper_pg_dir;
#endif
    preempt_disable();
    migrate_disable();
    local_irq_save(flag);
    for (i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();

        isb();
        __get_kernel_nofault(&v, (void *)test_va, u32, fail);
        isb();
        end = pts_read_cycles();
        goto record_exception_base;
fail:
        panic("PTS_TEST: Cannot access test_va\n");

record_exception_base:
        delta = end - start;
        exception_base_samples[exception_base_stats.count] = delta;
        exception_base_stats.total += delta;
        if (delta < exception_base_stats.min)
            exception_base_stats.min = delta;
        if (delta > exception_base_stats.max)
            exception_base_stats.max = delta;
        exception_base_stats.count++;
    }
    local_irq_restore(flag);
    migrate_enable();
    preempt_enable();
    
    finalize_stats(exception_base_samples, &exception_base_stats);
    exception_base_median = exception_base_stats.median;
    
    unsigned long test_fault_addr = 0x0001000000000000UL;

    preempt_disable();
    migrate_disable();
    local_irq_save(flag);
    for (i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();

        isb();
        __get_kernel_nofault(&v, (void *)test_fault_addr, u32, faulted);
        isb();
        end = pts_read_cycles();
        goto record_exception;
faulted:
        isb();
        end = pts_read_cycles();

record_exception:
        delta = end - start;
        delta = delta > exception_base_median ? delta - exception_base_median : 0;
        exception_samples[exception_stats.count] = delta;
        exception_stats.total += delta;
        if (delta < exception_stats.min)
            exception_stats.min = delta;
        if (delta > exception_stats.max)
            exception_stats.max = delta;
        exception_stats.count++;
    }
    local_irq_restore(flag);
    migrate_enable();
    preempt_enable();

    preempt_disable();
    migrate_disable();
    local_irq_save(flag);
    for (i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();
#ifdef CONFIG_PTS
        exception_stub();
#endif
        isb();
        end = pts_read_cycles();

        delta = end - start;
        delta = delta > base_median ? delta - base_median : 0;
        stub_samples[stub_stats.count] = delta;
        stub_stats.total += delta;
        if (delta < stub_stats.min)
            stub_stats.min = delta;
        if (delta > stub_stats.max)
            stub_stats.max = delta;
        stub_stats.count++;
    }
    local_irq_restore(flag);
    migrate_enable();
    preempt_enable();

    void *test_sp_base, *test_sp;
#ifdef CONFIG_PTS
    alloc_pts_stack(&test_sp_base, &test_sp);
#endif

    preempt_disable();
    migrate_disable();
    local_irq_save(flag);

    for (i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();

        isb();
        end = pts_read_cycles();

        delta = end - start;
        delta = delta > base_median ? delta - base_median : 0;
        switch_samples[switch_stats.count] = delta;
        switch_stats.total += delta;
        if (delta < switch_stats.min)
            switch_stats.min = delta;
        if (delta > switch_stats.max)
            switch_stats.max = delta;
        switch_stats.count++;
    }
    local_irq_restore(flag);
    migrate_enable();
    preempt_enable();

#ifdef CONFIG_PTS
    free_pts_stack(&test_sp_base, &test_sp);
#endif
    finalize_stats(exception_samples, &exception_stats);
    finalize_stats(stub_samples, &stub_stats);
    finalize_stats(switch_samples, &switch_stats);

    pr_info("PTS_TEST: Base overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        base_stats.count ? div64_u64(base_stats.total, base_stats.count) : 0,
        base_stats.min,
        base_stats.max,
        base_stats.median,
        base_stats.p95,
        base_stats.p99);
    pr_info("PTS_TEST: Exception base overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        exception_base_stats.count ? div64_u64(exception_base_stats.total, exception_base_stats.count) : 0,
        exception_base_stats.min,
        exception_base_stats.max,
        exception_base_stats.median,
        exception_base_stats.p95,
        exception_base_stats.p99);
    pr_info("PTS_TEST: Exception handling overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        exception_stats.count ? div64_u64(exception_stats.total, exception_stats.count) : 0,
        exception_stats.min,
        exception_stats.max,
        exception_stats.median,
        exception_stats.p95,
        exception_stats.p99);
    pr_info("PTS_TEST: Exception stub overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        stub_stats.count ? div64_u64(stub_stats.total, stub_stats.count) : 0,
        stub_stats.min,
        stub_stats.max,
        stub_stats.median,
        stub_stats.p95,
        stub_stats.p99);
    pr_info("PTS_TEST: PTS stack switch overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        switch_stats.count ? div64_u64(switch_stats.total, switch_stats.count) : 0,
        switch_stats.min,
        switch_stats.max,
        switch_stats.median,
        switch_stats.p95,
        switch_stats.p99);

    kfree(exception_samples);
    kfree(exception_base_samples);
    kfree(stub_samples);
    kfree(base_samples);
    kfree(switch_samples);
    return 0;
}

static void dummy_fn(void)
{
    // This function intentionally left blank
    asm volatile("" ::: "memory");
}
#ifdef CONFIG_PTS
static int pts_monitor_overhead(unsigned int n)
{
    u64 start, mid, end, delta;

    pts_enable_pmccntr();

    struct overhead_stats monitor_stats = {.min = ULONG_MAX};
    struct overhead_stats kernel_stats = {.min = ULONG_MAX};
    u64 *monitor_samples = NULL;
    u64 *kernel_samples = NULL;
    const unsigned int iterations = n;

    monitor_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    kernel_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    if (!monitor_samples || !kernel_samples) {
        kfree(monitor_samples);
        kfree(kernel_samples);
        return -ENOMEM;
    }

    unsigned long flag;
    preempt_disable();
    migrate_disable();
    local_irq_save(flag);

    for (u32 i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();
        dummy_fn();
        isb();
        mid = pts_read_cycles();
#ifdef CONFIG_PTS
        pts_call_common(monitor_pgd_index, dummy_fn, NULL, 0, this_cpu_read(mon_sp));
#endif
        isb();
        end = pts_read_cycles();

        delta = mid - start;
        delta = delta > base_median ? delta - base_median : 0;
        monitor_samples[monitor_stats.count] = delta;
        monitor_stats.total += delta;
        if (delta < monitor_stats.min)
            monitor_stats.min = delta;
        if (delta > monitor_stats.max)
            monitor_stats.max = delta;
        monitor_stats.count++;

        delta = end - mid;
        delta = delta > base_median ? delta - base_median : 0;
        kernel_samples[kernel_stats.count] = delta;
        kernel_stats.total += delta;
        if (delta < kernel_stats.min)
            kernel_stats.min = delta;
        if (delta > kernel_stats.max)
            kernel_stats.max = delta;
        kernel_stats.count++;
    }

    local_irq_restore(flag);
    migrate_enable();
    preempt_enable();

    finalize_stats(monitor_samples, &monitor_stats);
    finalize_stats(kernel_samples, &kernel_stats);

    pr_info("PTS_TEST: Dummy function overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        monitor_stats.count ? div64_u64(monitor_stats.total, monitor_stats.count) : 0,
        monitor_stats.min,
        monitor_stats.max,
        monitor_stats.median,
        monitor_stats.p95,
        monitor_stats.p99);
    pr_info("PTS_TEST: PTS call overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        kernel_stats.count ? div64_u64(kernel_stats.total, kernel_stats.count) : 0,
        kernel_stats.min,
        kernel_stats.max,
        kernel_stats.median,
        kernel_stats.p95,
        kernel_stats.p99);

    kfree(monitor_samples);
    kfree(kernel_samples);

    return 0;
}
#else
int pts_monitor_overhead(int n)
{
    return 0; //success
}
#endif

static int primitives_test(unsigned int n)
{
    u64 start, end, delta;

    pts_enable_pmccntr();

    extern void mte_load(void);
    extern void mte_store(void);

    struct overhead_stats mte_load_stats = {.min = ULONG_MAX};
    struct overhead_stats mte_store_stats = {.min = ULONG_MAX};
    struct overhead_stats tcr_stats = {.min = ULONG_MAX};

    u64 *mte_load_samples = NULL;
    u64 *mte_store_samples = NULL;
    u64 *tcr_samples = NULL;
    const unsigned int iterations = n;

    mte_load_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    mte_store_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    tcr_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    if (!mte_load_samples || !mte_store_samples || !tcr_samples) {
        kfree(mte_load_samples);
        kfree(mte_store_samples);
        kfree(tcr_samples);
        return -ENOMEM;
    }

    unsigned long flag;
    preempt_disable();
    migrate_disable();
    local_irq_save(flag);

    u64 tcr_val = read_sysreg(tcr_el1);

    for (u32 i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();

        write_sysreg(tcr_val, tcr_el1);
        isb();

        end = pts_read_cycles();

        delta = end - start;
        tcr_samples[tcr_stats.count] = delta;
        tcr_stats.total += delta;
        if (delta < tcr_stats.min)
            tcr_stats.min = delta;
        if (delta > tcr_stats.max)
            tcr_stats.max = delta;
        tcr_stats.count++;
    }

    local_irq_restore(flag);
    migrate_enable();
    preempt_enable();

    preempt_disable();
    migrate_disable();
    local_irq_save(flag);

    u64 tag = 0xF4;

    for (u32 i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();

        u64 off = (u64)i * 64;
        asm volatile(
            "mov x0, %x[t]\n\t"
            "mov x1, %x[a]\n\t"
            "adrp x2, TAG_MEM_BASE\n\t"
            "add x2, x2, :lo12:TAG_MEM_BASE\n\t"
            "add x2, x2, x1, lsr #5\n\t"
            "str x0, [x2]\n\t"
            :
            : [t] "r"(tag),
              [a] "r"(off)
            : "x0", "x1", "x2", "memory"
        );

        isb();
        end = pts_read_cycles();

        delta = end - start;
        mte_load_samples[mte_load_stats.count] = delta;
        mte_load_stats.total += delta;
        if (delta < mte_load_stats.min)
            mte_load_stats.min = delta;
        if (delta > mte_load_stats.max)
            mte_load_stats.max = delta;
        mte_load_stats.count++;
    }

    local_irq_restore(flag);
    migrate_enable();
    preempt_enable();

    preempt_disable();
    migrate_disable();
    local_irq_save(flag);


    u64 *data_ptr = &TAG_MEM_BASE[0];
    u64 base_off;

    for (u32 i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();

        base_off = (u64)i * 64;
        asm volatile(
            "mov    x1, %x[data]\n\t"
            "mov    x2, %x[idx]\n\t"

            "adrp   x15, TAG_MEM_BASE\n\t"
            "add    x15, x15, :lo12:TAG_MEM_BASE\n\t"
            "add    x15, x15, x2, lsr #5\n\t"
            "ldr    xzr, [x15]\n\t"
            "ldr    x6,  [x1]\n\t"
            :
            : [data] "r"((u64)data_ptr),
              [idx]  "r"(base_off)
            : "x1","x2","x6","x15","memory"
        );

        isb();
        end = pts_read_cycles();

        delta = end - start;
        mte_store_samples[mte_store_stats.count] = delta;
        mte_store_stats.total += delta;
        if (delta < mte_store_stats.min)
            mte_store_stats.min = delta;
        if (delta > mte_store_stats.max)
            mte_store_stats.max = delta;
        mte_store_stats.count++;
    }

    local_irq_restore(flag);
    migrate_enable();
    preempt_enable();

    finalize_stats(mte_load_samples, &mte_load_stats);
    finalize_stats(mte_store_samples, &mte_store_stats);
    finalize_stats(tcr_samples, &tcr_stats);

    pr_info("PTS_TEST: MTE load overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        mte_load_stats.count ? div64_u64(mte_load_stats.total, mte_load_stats.count) : 0,
        mte_load_stats.min,
        mte_load_stats.max,
        mte_load_stats.median,
        mte_load_stats.p95,
        mte_load_stats.p99);
    pr_info("PTS_TEST: MTE store overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        mte_store_stats.count ? div64_u64(mte_store_stats.total, mte_store_stats.count) : 0,
        mte_store_stats.min,
        mte_store_stats.max,
        mte_store_stats.median,
        mte_store_stats.p95,
        mte_store_stats.p99);
    pr_info("PTS_TEST: TCR_EL1 write overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        tcr_stats.count ? div64_u64(tcr_stats.total, tcr_stats.count) : 0,
        tcr_stats.min,
        tcr_stats.max,
        tcr_stats.median,
        tcr_stats.p95,
        tcr_stats.p99);

    return 0;
}

#ifdef CONFIG_PTS
static int pts_ptbr_overhead(unsigned int n)
{
    u32 i;
    u64 start, end , delta;

    pts_enable_pmccntr();

    struct overhead_stats add_stats = {.min = ULONG_MAX};
    struct overhead_stats free_stats = {.min = ULONG_MAX};
    struct overhead_stats install_stats = {.min = ULONG_MAX};
    struct overhead_stats msr_stats = {.min = ULONG_MAX};

    u64 *add_samples = NULL;
    u64 *free_samples = NULL;
    u64 *install_samples = NULL;
    u64 *msr_samples = NULL;

    s64 *added_indices = NULL;
    const unsigned int iterations = n;
    void *new_pgdp;

    u64 new_ttbr;
    u64 prep_ttbr;
    u16 asid;
    s64 install_index = -1;
    u32 add_op_count = 0;

    add_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    free_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    install_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    msr_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
    added_indices = kmalloc_array(iterations, sizeof(*added_indices), GFP_KERNEL);
    if (!add_samples || !free_samples || !install_samples || !msr_samples || !added_indices) {
        kfree(add_samples);
        kfree(free_samples);
        kfree(install_samples);
        kfree(msr_samples);
        kfree(added_indices);
        return -ENOMEM;
    }

    new_pgdp = (void *)__get_free_page(GFP_KERNEL);
    if (!new_pgdp) {
        pr_err("PTS_TEST: Failed to alloc page\n");
        kfree(add_samples);
        kfree(free_samples);
        kfree(install_samples);
        kfree(msr_samples);
        kfree(added_indices);
        return -ENOMEM;
    }
    memcpy(new_pgdp, swapper_pg_dir, PAGE_SIZE);
    new_ttbr = phys_to_ttbr(virt_to_phys(new_pgdp));
    asid = read_sysreg(ttbr1_el1) >> 48 & 0xFFFF;

    unsigned long flag;

    preempt_disable();
    migrate_disable();
    local_irq_save(flag);

    for (i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();

        added_indices[add_op_count] = ptbr_add_entry(new_ttbr, false, false);
        add_op_count++;

        isb();
        end = pts_read_cycles();

        delta = end - start;
        delta = delta > base_median ? delta - base_median : 0;
        add_samples[add_stats.count] = delta;
        add_stats.total += delta;
        if (delta < add_stats.min)
            add_stats.min = delta;
        if (delta > add_stats.max)
            add_stats.max = delta;
        add_stats.count++;
    }

    if (add_op_count)
        install_index = added_indices[0];

    for (i = 0; i < iterations && install_index >= 0; i++) {
        isb();
        start = pts_read_cycles();

        ttbr1_install_ptbr_by_index(install_index, asid, 0);

        isb();
        end = pts_read_cycles();

        ttbr1_install_ptbr_by_index(0, asid, 0);

        delta = end - start;
        delta = delta > base_median ? delta - base_median : 0;
        install_samples[install_stats.count] = delta;
        install_stats.total += delta;
        if (delta < install_stats.min)
            install_stats.min = delta;
        if (delta > install_stats.max)
            install_stats.max = delta;
        install_stats.count++;
    }

    prep_ttbr = new_ttbr | (((u64)asid << 48) & TTBR_ASID_MASK);
    for (i = 0; i < iterations; i++) {
        isb();
        start = pts_read_cycles();

        write_sysreg(prep_ttbr, ttbr1_el1);
        isb();

        isb();
        end = pts_read_cycles();
        ttbr1_install_ptbr_by_index(0, asid, 0);

        delta = end - start;
        delta = delta > base_median ? delta - base_median : 0;
        msr_samples[msr_stats.count] = delta;
        msr_stats.total += delta;
        if (delta < msr_stats.min)
            msr_stats.min = delta;
        if (delta > msr_stats.max)
            msr_stats.max = delta;
        msr_stats.count++;
    }

    for (i = 0; i < add_op_count; i++) {
        isb();
        start = pts_read_cycles();

        ptbr_free_entry(added_indices[i], 0);

        isb();
        end = pts_read_cycles();

        delta = end - start;
        delta = delta > base_median ? delta - base_median : 0;
        free_samples[free_stats.count] = delta;
        free_stats.total += delta;
        if (delta < free_stats.min)
            free_stats.min = delta;
        if (delta > free_stats.max)
            free_stats.max = delta;
        free_stats.count++;
    }
    local_irq_restore(flag);
    migrate_enable();
    preempt_enable();

    free_page((unsigned long)new_pgdp);

    finalize_stats(add_samples, &add_stats);
    finalize_stats(free_samples, &free_stats);
    finalize_stats(install_samples, &install_stats);
    finalize_stats(msr_samples, &msr_stats);
    pr_info("PTS_TEST: PTBR add overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        add_stats.count ? div64_u64(add_stats.total, add_stats.count) : 0,
        add_stats.min,
        add_stats.max,
        add_stats.median,
        add_stats.p95,
        add_stats.p99);
    pr_info("PTS_TEST: PTBR free overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        free_stats.count ? div64_u64(free_stats.total, free_stats.count) : 0,
        free_stats.min,
        free_stats.max,
        free_stats.median,
        free_stats.p95,
        free_stats.p99);
    pr_info("PTS_TEST: PTBR install overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        install_stats.count ? div64_u64(install_stats.total, install_stats.count) : 0,
        install_stats.min,
        install_stats.max,
        install_stats.median,
        install_stats.p95,
        install_stats.p99);
    pr_info("PTS_TEST: MSR ttbr1_el1 overhead: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
        msr_stats.count ? div64_u64(msr_stats.total, msr_stats.count) : 0,
        msr_stats.min,
        msr_stats.max,
        msr_stats.median,
        msr_stats.p95,
        msr_stats.p99);

    kfree(add_samples);
    kfree(free_samples);
    kfree(install_samples);
    kfree(msr_samples);
    kfree(added_indices);

    return 0;
}
#else
int pts_ptbr_overhead(int n)
{
    return 0; //success
}
#endif

/* --- sysfs trigger ------------------------------------------------- */
#include <linux/kobject.h>
#include <linux/sysfs.h>

// echo 1 > /sys/kernel/pts_test/pts_run_test
static ssize_t pts_run_test_store(struct kobject *kobj,
              struct kobj_attribute *attr,
              const char *buf, size_t count)
{
    pts_run_test();
    return count;
}
static struct kobj_attribute pts_run_test_attr = __ATTR_WO(pts_run_test);

// echo 1000 > /sys/kernel/pts_test/pts_overhead
// echo N > /sys/kernel/pts_test/pts_overhead
static ssize_t pts_overhead_store(struct kobject *kobj,
              struct kobj_attribute *attr,
              const char *buf, size_t count)
{
    unsigned int n;
    int ret;

    ret = kstrtouint(buf, 0, &n);
    if (ret)
        return ret;
    pts_interrupt_overhead(n);
    pts_monitor_overhead(n);
    primitives_test(n);
    pts_ptbr_overhead(n);
    return count;
}
static struct kobj_attribute pts_overhead_attr = __ATTR_WO(pts_overhead);

// echo N > /sys/kernel/pts_test/pts_interrupt_overhead
static ssize_t pts_interrupt_overhead_store(struct kobject *kobj,
              struct kobj_attribute *attr,
              const char *buf, size_t count)
{
    unsigned int n;
    int ret;

    ret = kstrtouint(buf, 0, &n);
    if (ret)
        return ret;
    pts_interrupt_overhead(n);
    return count;
}
static struct kobj_attribute pts_interrupt_overhead_attr = __ATTR_WO(pts_interrupt_overhead);

// echo N > /sys/kernel/pts_test/pts_monitor_overhead
static ssize_t pts_monitor_overhead_store(struct kobject *kobj,
              struct kobj_attribute *attr,
              const char *buf, size_t count)
{
    unsigned int n;
    int ret;

    ret = kstrtouint(buf, 0, &n);
    if (ret)
        return ret;
    pts_monitor_overhead(n);
    return count;
}
static struct kobj_attribute pts_monitor_overhead_attr = __ATTR_WO(pts_monitor_overhead);

// echo N > /sys/kernel/pts_test/pts_primitives_overhead
static ssize_t pts_primitives_overhead_store(struct kobject *kobj,
              struct kobj_attribute *attr,
              const char *buf, size_t count)
{
    unsigned int n;
    int ret;

    ret = kstrtouint(buf, 0, &n);
    if (ret)
        return ret;
    primitives_test(n);
    return count;
}
static struct kobj_attribute pts_primitives_overhead_attr = __ATTR_WO(pts_primitives_overhead);

// echo N > /sys/kernel/pts_test/pts_ptbr_overhead
static ssize_t pts_ptbr_overhead_store(struct kobject *kobj,
              struct kobj_attribute *attr,
              const char *buf, size_t count)
{
    unsigned int n;
    int ret;

    ret = kstrtouint(buf, 0, &n);
    if (ret)
        return ret;
    pts_ptbr_overhead(n);
    return count;
}
static struct kobj_attribute pts_ptbr_overhead_attr = __ATTR_WO(pts_ptbr_overhead);

static int __init pts_test_sysfs_init(void)
{
    int ret;
    struct kobject *pts_test_kobj;

    pts_test_kobj = kobject_create_and_add("pts_test", kernel_kobj);
    if (!pts_test_kobj)
        return -ENOMEM;

    ret = sysfs_create_file(pts_test_kobj, &pts_run_test_attr.attr);
    if (ret)
        goto err;
    ret = sysfs_create_file(pts_test_kobj, &pts_overhead_attr.attr);
    if (ret)
        goto err;
    ret = sysfs_create_file(pts_test_kobj, &pts_interrupt_overhead_attr.attr);
    if (ret)
        goto err;
    ret = sysfs_create_file(pts_test_kobj, &pts_monitor_overhead_attr.attr);
    if (ret)
        goto err;
    ret = sysfs_create_file(pts_test_kobj, &pts_primitives_overhead_attr.attr);
    if (ret)
        goto err;
    ret = sysfs_create_file(pts_test_kobj, &pts_ptbr_overhead_attr.attr);
    if (ret)
        goto err;

    return 0;
err:
    kobject_put(pts_test_kobj);
    return ret;
}
late_initcall(pts_test_sysfs_init);
