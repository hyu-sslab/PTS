// SPDX-License-Identifier: GPL-2.0-only
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/bitops.h>
#include <linux/fs.h>
#include <linux/kobject.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/perf/arm_pmuv3.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/sysfs.h>
#include <linux/uaccess.h> /* copy_to_kernel_nofault */
#include <asm/pgtable.h>
#include <asm/pgalloc.h>
#include <linux/seq_file.h>
#include <linux/seq_buf.h>
#include <linux/smp.h>
#include <asm/sysreg.h>
#include <asm/set_memory.h>
#include <linux/sort.h>
#include <asm/debug-monitors.h>
#include <asm/ptrace.h>
#include <asm/esr.h>
#include <asm/pts.h>

u64 TAG_MEM_BASE[1 << 16];
u64 base_median;

struct overhead_stats {
	u64 average;
	u64 stdev;
	u64 min;
	u64 max;
	u64 median;
	u64 p95;
	u64 p99;
	u32 count;
};

struct pts_overhead_results {
	struct overhead_stats ttbr_switch;
	struct overhead_stats txsz_switch;
	struct overhead_stats pts_call;
	struct overhead_stats validated_pt_switch;
	struct overhead_stats pt_list_add;
	struct overhead_stats pt_list_free;
	struct overhead_stats interrupt_prologue;
};

#define PTS_BLOCK_MAX_GROUPS 1000
#define PTS_BLOCK_MAX_SAMPLES 78000
#define PTS_STDEV_UNAVAILABLE U64_MAX

enum pts_block_metric {
	PTS_BLOCK_TTBR,
	PTS_BLOCK_TXSZ,
	PTS_BLOCK_CALL,
	PTS_BLOCK_VALIDATED_PT,
	PTS_BLOCK_PT_ADD,
	PTS_BLOCK_PT_FREE,
	PTS_BLOCK_INTERRUPT,
	PTS_BLOCK_METRICS,
};

static const char * const pts_block_names[] = {
	"ttbr_switch", "txsz_switch", "pts_call", "validated_pt_switch",
	"pt_list_add", "pt_list_free", "interrupt_prologue",
};

struct pts_block_stats {
	u64 min;
	u64 max;
	u64 median;
	u64 average;
	u64 stdev;
	u32 count;
};

enum pts_ptbr_op {
	PTS_PTBR_ADD,
	PTS_PTBR_FREE,
	PTS_PTBR_OPS,
};

struct pts_ptbr_sample {
	u64 raw_cycles;
	s64 index;
	u32 used;
	u32 capacity;
};

struct pts_ptbr_trace {
	struct pts_ptbr_sample *samples;
	u32 count;
};

struct pts_blocks {
	u32 samples;
	u32 block_size;
	u32 nr_blocks;
	u32 ptbr_completed;
	u32 enospc_attempt;
	u64 enospc_raw_cycles;
	u64 enospc_cycles;
	struct pts_block_stats *stats;
	struct pts_ptbr_trace ptbr[PTS_PTBR_OPS];
	unsigned int ptbr_cpu;
};

struct pts_csv_snapshot {
	char *data;
	size_t len;
};

/* Serialize benchmarks: base_median and the break hook are shared state. */
static DEFINE_MUTEX(pts_test_lock);
static struct pts_csv_snapshot pts_last_blocks_csv;
#ifdef CONFIG_PTS
static struct pts_csv_snapshot pts_last_ptbr_csv[PTS_PTBR_OPS];
#endif
static u64 pts_blocks_generation;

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

static u64 median_from_sorted(const u64 *samples, u32 count)
{
	u64 lower = samples[(count - 1) / 2];

	return lower + (samples[count / 2] - lower) / 2;
}

static void calculate_mean_and_stdev(const u64 *samples, u32 count,
				     u64 *average, u64 *stdev)
{
	u64 mean = 0, remainders = 0, squared_sum = 0;
	u32 i, remainder;

	/* Split the sum into quotients and remainders so it fits in u64. */
	for (i = 0; i < count; i++) {
		mean += div_u64_rem(samples[i], count, &remainder);
		remainders += remainder;
	}
	mean += div_u64_rem(remainders, count, &remainder);
	*average = mean;
	*stdev = PTS_STDEV_UNAVAILABLE;
	if (count < 2)
		return;

	for (i = 0; i < count; i++) {
		u64 delta = samples[i] >= mean ? samples[i] - mean : mean - samples[i];
		u64 square;

		if (check_mul_overflow(delta, delta, &square) ||
		    check_add_overflow(squared_sum, square, &squared_sum))
			return;
	}

	/*
	 * The exact mean is mean + remainder/count. Correct the sum of
	 * squares measured about the integer mean before dividing by n - 1.
	 * Rounding the correction up preserves the floor of the variance.
	 */
	squared_sum -= DIV_ROUND_UP_ULL((u64)remainder * remainder, count);
	*stdev = int_sqrt64(div_u64(squared_sum, count - 1));
}

static void finalize_stats(u64 *samples, struct overhead_stats *s)
{
	if (!s->count) {
		s->average = 0;
		s->stdev = PTS_STDEV_UNAVAILABLE;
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
	s->median = median_from_sorted(samples, s->count);
	s->p95 = percentile_from_sorted(samples, s->count, 95);
	s->p99 = percentile_from_sorted(samples, s->count, 99);
	calculate_mean_and_stdev(samples, s->count, &s->average, &s->stdev);
}

static void record_overhead_sample(u64 *samples, struct overhead_stats *s,
				       u64 delta)
{
	samples[s->count] = delta;
	if (delta < s->min)
		s->min = delta;
	if (delta > s->max)
		s->max = delta;
	s->count++;
}

static u64 subtract_baseline_overhead(u64 delta, u64 base)
{
	return delta > base ? delta - base : 0;
}

/* Group by acquisition order before finalize_stats() sorts all samples. */
static void collect_blocks(struct pts_blocks *blocks,
			   enum pts_block_metric metric, u64 *samples, u32 count)
{
	struct pts_block_stats *stats;
	u32 start, n;

	if (!blocks)
		return;
	for (start = 0; start < count; start += n) {
		n = min(blocks->block_size, count - start);
		stats = &blocks->stats[metric * blocks->nr_blocks +
				      start / blocks->block_size];
		sort(samples + start, n, sizeof(u64), cmp_u64, NULL);
		stats->count = n;
		stats->min = samples[start];
		stats->max = samples[start + n - 1];
		stats->median = median_from_sorted(samples + start, n);
		calculate_mean_and_stdev(samples + start, n, &stats->average, &stats->stdev);
	}
}

static void print_overhead_stats(const char *name,
				 const struct overhead_stats *stats)
{
	char stdev[24] = "n/a";

	if (stats->count > 1 && stats->stdev != PTS_STDEV_UNAVAILABLE)
		snprintf(stdev, sizeof(stdev), "%llu", stats->stdev);
	pr_info("PTS_TEST: %-20s: min %llu | [MED %llu] | aver %llu | max %llu cycles | stdev %s cycles\n",
		name, stats->min, stats->median, stats->average, stats->max, stdev);
}

static void print_overhead_separator(void)
{
	pr_info("PTS_TEST: ----------------------------------------------------------------\n");
}

static void print_overhead_summary(const struct pts_overhead_results *results)
{
	print_overhead_stats("TTBR switch", &results->ttbr_switch);
	print_overhead_stats("TxSZ switch", &results->txsz_switch);
	print_overhead_separator();
	print_overhead_stats("PTS call", &results->pts_call);
	print_overhead_stats("Validated PT switch",
			     &results->validated_pt_switch);
	print_overhead_stats("PT list add", &results->pt_list_add);
	print_overhead_stats("PT list free", &results->pt_list_free);
	print_overhead_stats("Interrupt prologue",
			     &results->interrupt_prologue);
}

static inline u64 cycles_to_ns(u64 cycles, u64 cntfrq)
{
	return (cycles * 1000000000ULL) / cntfrq;
}

static void enable_pmccntr_cpu(void *unused)
{
	(void)unused;

	write_sysreg(read_sysreg(pmuserenr_el0) | BIT(0), pmuserenr_el0);
	isb();

	write_sysreg(read_sysreg(pmcr_el0) | BIT(0) | BIT(2), pmcr_el0);
	isb();

	write_sysreg(BIT(31), pmcntenset_el0);
	isb();
}

static void enable_pmccntr(void)
{
	/* PMU enable state is per-CPU; measurements may migrate between phases. */
	on_each_cpu(enable_pmccntr_cpu, NULL, 1);
}

static inline u64 read_pmccntr(void)
{
	return read_sysreg(pmccntr_el0);
}

struct pts_test_pmu_state {
	u64 pmcr;
	u64 filter;
	u64 enable;
};

static unsigned int pts_test_pmu_begin(struct pts_test_pmu_state *state)
{
	unsigned long flags;
	unsigned int cpu;

	migrate_disable();
	local_irq_save(flags);
	cpu = smp_processor_id();
	state->pmcr = read_sysreg(pmcr_el0);
	state->filter = read_sysreg(pmccfiltr_el0);
	state->enable = read_sysreg(pmcntenset_el0) & BIT(31);
	write_sysreg((state->pmcr | ARMV8_PMU_PMCR_E | ARMV8_PMU_PMCR_LC) &
		     ~ARMV8_PMU_PMCR_D, pmcr_el0);
	write_sysreg(0, pmccfiltr_el0);
	write_sysreg(BIT(31), pmcntenset_el0);
	isb();
	local_irq_restore(flags);
	return cpu;
}

static void pts_test_pmu_end(const struct pts_test_pmu_state *state)
{
	unsigned long flags;

	local_irq_save(flags);
	if (!state->enable)
		write_sysreg(BIT(31), pmcntenclr_el0);
	write_sysreg(state->filter, pmccfiltr_el0);
	write_sysreg(state->pmcr, pmcr_el0);
	isb();
	local_irq_restore(flags);
	migrate_enable();
}

static int pts_test_timer_baseline(unsigned int n, u64 *samples, u64 *median)
{
	struct overhead_stats base = { .min = ULONG_MAX };
	unsigned long flags;
	u64 start, end;
	unsigned int i;

	for (i = 0; i < n; i++) {
		local_irq_save(flags);
		isb();
		start = read_pmccntr();
		isb();
		end = read_pmccntr();
		local_irq_restore(flags);
		record_overhead_sample(samples, &base, end - start);
		if ((i & 63) == 63)
			cond_resched();
	}
	finalize_stats(samples, &base);
	if (!base.max)
		return -EOPNOTSUPP;
	*median = base.median;
	return 0;
}

static int pts_test_funcs(void);
static int pts_test_pts_protection(void);
static int pts_test_pgd_protection(void);
static int pts_test_pt_modification(void);

void pts_run_test(void)
{
	int ret;

	pr_info("PTS_TEST: Starting PTS tests\n");

	/* Test PTS functions. */
	ret = pts_test_funcs();
	if (ret)
		pr_err("PTS_TEST: PTS functions test failed\n");
	else
		pr_info("PTS_TEST: PTS functions test entry returned\n");

	ret = pts_test_pts_protection();
	if (ret)
		pr_err("PTS_TEST: diagnostic entry returned an error\n");
	else
		pr_info("PTS_TEST: diagnostic entry returned\n");

	/* Test PGD protection. */
	ret = pts_test_pgd_protection();
	if (ret)
		pr_err("PTS_TEST: PGD protection test failed\n");
	else
		pr_info("PTS_TEST: PGD protection test entry returned\n");

	pr_info("PTS_TEST: test run complete\n");
}

#ifdef CONFIG_PTS
static int pts_test_funcs(void)
{
	void *test_pgd_page;
	u64 saved_ttbr, test_ttbr, read_ttbr;
	u64 index = PTS_INVALID_INDEX;
	u64 asid, cnp, ret, free_ret;
	bool slot_added = false;

	/* Get current ttbr1 info. */
	asm volatile("mrs %0, ttbr1_el1" : "=r"(saved_ttbr));
	asid = (saved_ttbr & TTBR_ASID_MASK) >> 48;
	cnp = saved_ttbr & TTBR_CNP_BIT;

	test_pgd_page = (void *)__get_free_page(GFP_KERNEL);
	if (!test_pgd_page) {
		pr_err("PTS_TEST: Failed to alloc page\n");
		return -ENOMEM;
	}
	memcpy(test_pgd_page, swapper_pg_dir, PAGE_SIZE);
	test_ttbr = phys_to_ttbr(virt_to_phys(test_pgd_page));

	/* Test add ptbr entry. */
	index = ptbr_add_entry(test_ttbr, false, false);
	if (index == PTS_INVALID_INDEX) {
		pr_err("PTS_TEST: Failed to allocate PTBR slot\n");
		ret = -ENOSPC;
		goto out_free;
	}
	slot_added = true;

	/* Test get ptbr entry. */
	read_ttbr = ptbr_get_entry(index);
	if (read_ttbr != test_ttbr) {
		pr_err("PTS_TEST: PTBR mismatch: expected=%#llx got=%#llx\n",
		       (unsigned long long)test_ttbr,
		       (unsigned long long)read_ttbr);
		ret = -1;
		goto out_release;
	}

	/* Test install ptbr entry. */
	ttbr1_install_ptbr_by_index(index, asid, cnp);
	asm volatile("mrs %0, ttbr1_el1" : "=r"(read_ttbr));
	if ((read_ttbr & ~(TTBR_ASID_MASK | TTBR_CNP_BIT)) != test_ttbr) {
		pr_err("PTS_TEST: TTBR1 install failed: expected=%#llx got=%#llx\n",
		       (unsigned long long)test_ttbr,
		       (unsigned long long)(read_ttbr &
					    ~(TTBR_ASID_MASK | TTBR_CNP_BIT)));
		ret = -1;
		goto out_release;
	}

	ret = 0;
out_release:
	/* Stop consuming the test root before its executable slot is removed. */
	ttbr1_install_ptbr_by_index(0, asid, cnp);
	free_ret = ptbr_free_entry(index, 1);
	if (free_ret) {
		pr_err("PTS_TEST: Failed to free PTBR slot: %#llx\n",
		       (unsigned long long)free_ret);
		return -1;
	}
	slot_added = false;
	read_ttbr = ptbr_get_entry(index);
	if (read_ttbr != 0) {
		pr_err("PTS_TEST: ptbr free failed: expected=0 got=%#llx\n",
		       (unsigned long long)read_ttbr);
		return -1;
	}
out_free:
	/* Never release a PGD page while an executable slot still names it. */
	if (slot_added)
		return -1;
	free_page((unsigned long)test_pgd_page);
	return ret;
}
#else
static int pts_test_funcs(void)
{
	return 0;
}
#endif

static int pts_test_pts_protection(void)
{
	return 0;
}

#ifdef CONFIG_PTS
static int monitor_copy_to_kernel(void *dst, const void *src, size_t size)
{
	unsigned long args[] = {
		(unsigned long)dst,
		(unsigned long)src,
		size,
	};

	return pts_call_common(monitor_pgd_index,
			       (void (*)(void))copy_to_kernel_nofault, args,
			       ARRAY_SIZE(args),
			       this_cpu_read(pts_monitor_sp));
}

static int pts_test_access(pgd_t *pgd_entry, pud_t *pud_entry, pmd_t *pmd_entry,
			   pte_t *pte_entry, pgd_t *monitor_pgd_entry)
{
	int ret;
	pte_t pte_snapshot = READ_ONCE(*pte_entry);
	pmd_t pmd_snapshot = READ_ONCE(*pmd_entry);
	pud_t pud_snapshot = READ_ONCE(*pud_entry);
	pgd_t pgd_snapshot = READ_ONCE(*pgd_entry);
	pgd_t monitor_pgd_snapshot = READ_ONCE(*monitor_pgd_entry);

	ret = copy_to_kernel_nofault(pte_entry, &pte_snapshot,
				     sizeof(pte_snapshot));
	if (ret == 0) {
		pr_err("PTS_TEST: PGD protection test failed: kernel PGD PTE write succeeded\n");
		return -1;
	}

	ret = copy_to_kernel_nofault(pmd_entry, &pmd_snapshot,
				     sizeof(pmd_snapshot));
	if (ret == 0) {
		pr_err("PTS_TEST: PGD protection test failed: kernel PGD PMD write succeeded\n");
		return -1;
	}

	ret = copy_to_kernel_nofault(pud_entry, &pud_snapshot,
				     sizeof(pud_snapshot));
	if (ret == 0) {
		pr_err("PTS_TEST: PGD protection test failed: kernel PGD PUD write succeeded\n");
		return -1;
	}

	ret = copy_to_kernel_nofault(pgd_entry, &pgd_snapshot,
				     sizeof(pgd_snapshot));
	if (ret == 0) {
		pr_err("PTS_TEST: PGD protection test failed: kernel PGD KPGD write succeeded\n");
		return -1;
	}
	ret = copy_to_kernel_nofault(monitor_pgd_entry,
				     &monitor_pgd_snapshot,
				     sizeof(monitor_pgd_snapshot));
	if (ret == 0) {
		pr_err("PTS_TEST: PGD protection test failed: monitor PGD MPGD write succeeded\n");
		return -1;
	}

	dsb(ishst);
	flush_tlb_all();
	dsb(ish);

	ret = monitor_copy_to_kernel(pte_entry, &pte_snapshot,
					 sizeof(pte_snapshot));
	if (ret != 0) {
		pr_err("PTS_TEST: PGD protection test failed: monitor PGD PTE write failed\n");
		return -1;
	}

	ret = monitor_copy_to_kernel(pmd_entry, &pmd_snapshot,
					 sizeof(pmd_snapshot));
	if (ret != 0) {
		pr_err("PTS_TEST: PGD protection test failed: monitor PGD PMD write failed\n");
		return -1;
	}

	ret = monitor_copy_to_kernel(pud_entry, &pud_snapshot,
					 sizeof(pud_snapshot));
	if (ret != 0) {
		pr_err("PTS_TEST: PGD protection test failed: monitor PGD PUD write failed\n");
		return -1;
	}

	ret = monitor_copy_to_kernel(pgd_entry, &pgd_snapshot,
					 sizeof(pgd_snapshot));
	if (ret != 0) {
		pr_err("PTS_TEST: PGD protection test failed: monitor PGD KPGD write failed\n");
		return -1;
	}

	ret = monitor_copy_to_kernel(monitor_pgd_entry,
					 &monitor_pgd_snapshot,
					 sizeof(monitor_pgd_snapshot));
	if (ret != 0) {
		pr_err("PTS_TEST: PGD protection test failed: monitor PGD MPGD write failed\n");
		return -1;
	}

	return 0;
}

static int pts_test_pgd_protection(void)
{
	pgd_t *kernel_pgd = init_mm.pgd;
	pgd_t *monitor_pgd = pts_monitor_pgd;
	int pgd_i;
	int pud_i;
	int pmd_i;
	int pte_i;
	int ret;

	for (pgd_i = 0; pgd_i < PTRS_PER_PGD; pgd_i++) {
		pgd_t *kernel_pgd_entry = &kernel_pgd[pgd_i];
		unsigned long pud_pa;
		pud_t *pud;

		if (pgd_none(*kernel_pgd_entry) || pgd_bad(*kernel_pgd_entry) ||
		    !pgd_present(*kernel_pgd_entry))
			continue;

		pud_pa = pgd_val(*kernel_pgd_entry) & PHYS_MASK & PAGE_MASK;
		if (!pud_pa || !pfn_valid(pud_pa >> PAGE_SHIFT))
			continue;

		pud = __va(pud_pa);

		for (pud_i = 0; pud_i < PTRS_PER_PUD; pud_i++) {
			unsigned long pmd_pa;
			pmd_t *pmd;

			if (pud_none(pud[pud_i]) || pud_bad(pud[pud_i]) ||
			    !pud_present(pud[pud_i]) || pud_sect(pud[pud_i]))
				continue;

			pmd_pa = pud_val(pud[pud_i]) & PHYS_MASK & PAGE_MASK;
			if (!pmd_pa || !pfn_valid(pmd_pa >> PAGE_SHIFT))
				continue;

			pmd = __va(pmd_pa);

			for (pmd_i = 0; pmd_i < PTRS_PER_PMD; pmd_i++) {
				unsigned long pte_pa;
				pte_t *pte;

				if (pmd_none(pmd[pmd_i]) ||
				    pmd_bad(pmd[pmd_i]) ||
				    !pmd_present(pmd[pmd_i]) ||
				    pmd_sect(pmd[pmd_i]))
					continue;

				pte_pa = pmd_val(pmd[pmd_i]) & PHYS_MASK &
					 PAGE_MASK;
				if (!pte_pa || !pfn_valid(pte_pa >> PAGE_SHIFT))
					continue;

				pte = __va(pte_pa);

				for (pte_i = 0; pte_i < PTRS_PER_PTE; pte_i++) {
					if (pte_none(pte[pte_i]) ||
					    !pte_present(pte[pte_i]))
						continue;

					ret = pts_test_access(&kernel_pgd[pgd_i],
							      &pud[pud_i],
							      &pmd[pmd_i],
							      &pte[pte_i],
							      &monitor_pgd[pgd_i]);
					if (ret)
						return ret;
				}
			}
		}
	}

	return 0;
}
#else
static int pts_test_pgd_protection(void)
{
	return 0;
}
#endif

static int pts_brk_handler(struct pt_regs *regs, unsigned long esr)
{
	isb();
	regs->pc += 4;
	return DBG_HOOK_HANDLED;
}

static struct break_hook pts_brk_hook = {
	.imm = 0x123,
	.mask = 0,
	.fn = pts_brk_handler,
};

static int pts_interrupt_overhead(unsigned int n,
				  struct overhead_stats *result,
				  struct pts_blocks *blocks)
{
	u32 i;
	u64 start, end, delta;
	struct overhead_stats exception_stats = { .min = ULONG_MAX };
	struct overhead_stats exception_base_stats = { .min = ULONG_MAX };
	struct overhead_stats stub_stats = { .min = ULONG_MAX };
	struct overhead_stats base_stats = { .min = ULONG_MAX };
	struct overhead_stats switch_stats = { .min = ULONG_MAX };
	void *test_sp_base;
	void *test_sp;

	u64 *exception_samples = NULL;
	u64 *exception_base_samples = NULL;
	u64 *stub_samples = NULL;
	u64 *base_samples = NULL;
	u64 *switch_samples = NULL;
	u64 exception_base_median = 0;
	unsigned long test_va = (unsigned long)pts_monitor_pgd;
	unsigned long test_fault_addr = 0x0001000000000000UL;
	unsigned long flag;
	const unsigned int iterations = n;
	u32 v;

	enable_pmccntr();

	exception_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	exception_base_samples =
		kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	stub_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	base_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	switch_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	if (!exception_samples || !exception_base_samples || !stub_samples ||
	    !base_samples || !switch_samples) {
		kfree(exception_samples);
		kfree(exception_base_samples);
		kfree(stub_samples);
		kfree(base_samples);
		kfree(switch_samples);
		return -ENOMEM;
	}

	preempt_disable();
	migrate_disable();
	local_irq_save(flag);
	for (i = 0; i < iterations; i++) {
		isb();
		start = read_pmccntr();

		isb();
		end = read_pmccntr();

		delta = end - start;
		record_overhead_sample(base_samples, &base_stats, delta);
	}
	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();

	finalize_stats(base_samples, &base_stats);
	base_median = base_stats.median;

	preempt_disable();
	migrate_disable();
	local_irq_save(flag);
	for (i = 0; i < iterations; i++) {
		isb();
		start = read_pmccntr();

		isb();
		__get_kernel_nofault(&v, (void *)test_va, u32, fail);

		isb();
		end = read_pmccntr();
		goto record_exception_base;

fail:
		panic("PTS_TEST: Cannot access test_va\n");

record_exception_base:
		delta = end - start;
		record_overhead_sample(exception_base_samples,
					   &exception_base_stats, delta);
	}
	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();

	finalize_stats(exception_base_samples, &exception_base_stats);
	exception_base_median = 0;

	register_kernel_break_hook(&pts_brk_hook);
	preempt_disable();
	migrate_disable();
	local_irq_save(flag);
	for (i = 0; i < iterations; i++) {
		isb();
		start = read_pmccntr();

		isb();
		asm volatile("brk %0" ::"I"(0x123) : "memory");
		isb();
		end = read_pmccntr();
		goto record_exception;
faulted:
		isb();
		end = read_pmccntr();

record_exception:
		delta = end - start;
		delta = subtract_baseline_overhead(delta, exception_base_median);
		record_overhead_sample(exception_samples, &exception_stats,
					   delta);
	}
	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();
	unregister_kernel_break_hook(&pts_brk_hook);

	preempt_disable();
	migrate_disable();
	local_irq_save(flag);
	for (i = 0; i < iterations; i++) {
		isb();
		start = read_pmccntr();
#ifdef CONFIG_PTS
		exception_stub();
#endif
		isb();
		end = read_pmccntr();

		delta = end - start;
		delta = subtract_baseline_overhead(delta, base_median);
		record_overhead_sample(stub_samples, &stub_stats, delta);
	}
	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();

	alloc_pts_stack(&test_sp_base, &test_sp);

	preempt_disable();
	migrate_disable();
	local_irq_save(flag);

	for (i = 0; i < iterations; i++) {
		isb();
		start = read_pmccntr();

		isb();
		end = read_pmccntr();

		delta = end - start;
		delta = subtract_baseline_overhead(delta, base_median);
		record_overhead_sample(switch_samples, &switch_stats,
					   delta);
	}
	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();

	free_pts_stack(&test_sp_base, &test_sp);

	collect_blocks(blocks, PTS_BLOCK_INTERRUPT, stub_samples,
			  stub_stats.count);
	finalize_stats(exception_samples, &exception_stats);
	finalize_stats(stub_samples, &stub_stats);
	finalize_stats(switch_samples, &switch_stats);
	*result = stub_stats;

	kfree(exception_samples);
	kfree(exception_base_samples);
	kfree(stub_samples);
	kfree(base_samples);
	kfree(switch_samples);
	return 0;
}

static void dummy_fn(void)
{
	asm volatile("" ::: "memory");
}

#ifdef CONFIG_PTS
static int pts_call_overhead(unsigned int n, struct overhead_stats *result,
			     struct pts_blocks *blocks)
{
	u32 i;
	u64 start, end, delta;
	struct overhead_stats dummy_stats = { .min = ULONG_MAX };
	struct overhead_stats pts_call_stats = { .min = ULONG_MAX };
	u64 *dummy_samples = NULL;
	u64 *pts_call_samples = NULL;
	const unsigned int iterations = n;
	unsigned long flag;

	enable_pmccntr();

	dummy_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	pts_call_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	if (!dummy_samples || !pts_call_samples) {
		kfree(dummy_samples);
		kfree(pts_call_samples);
		return -ENOMEM;
	}

	preempt_disable();
	migrate_disable();
	local_irq_save(flag);

	for (i = 0; i < iterations; i++) {
		isb();
		start = read_pmccntr();
		dummy_fn();
		isb();
		end = read_pmccntr();

		delta = end - start;
		delta = subtract_baseline_overhead(delta, base_median);
		record_overhead_sample(dummy_samples, &dummy_stats, delta);
	}

	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();

	preempt_disable();
	migrate_disable();
	local_irq_save(flag);

	for (i = 0; i < iterations; i++) {
		isb();
		start = read_pmccntr();
#ifdef CONFIG_PTS
		pts_call_common(monitor_pgd_index, dummy_fn, NULL, 0,
				this_cpu_read(pts_monitor_sp));
#endif
		isb();
		end = read_pmccntr();

		delta = end - start;
		delta = subtract_baseline_overhead(delta, base_median);
		record_overhead_sample(pts_call_samples, &pts_call_stats,
					   delta);
	}

	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();

	collect_blocks(blocks, PTS_BLOCK_CALL, pts_call_samples,
			  pts_call_stats.count);
	finalize_stats(dummy_samples, &dummy_stats);
	finalize_stats(pts_call_samples, &pts_call_stats);
	*result = pts_call_stats;

	kfree(dummy_samples);
	kfree(pts_call_samples);

	return 0;
}
#else
static int pts_call_overhead(unsigned int n, struct overhead_stats *result,
			     struct pts_blocks *blocks)
{
	(void)n;
	memset(result, 0, sizeof(*result));
	return 0;
}
#endif

static int primitives_test(unsigned int n, struct overhead_stats *result,
			   struct pts_blocks *blocks)
{
	u32 i;
	u64 start, end, delta;
	struct overhead_stats mte_load_stats = { .min = ULONG_MAX };
	struct overhead_stats mte_store_stats = { .min = ULONG_MAX };
	struct overhead_stats tcr_stats = { .min = ULONG_MAX };

	u64 *mte_load_samples = NULL;
	u64 *mte_store_samples = NULL;
	u64 *tcr_samples = NULL;
	const unsigned int iterations = n;
	unsigned long flag;
	u64 tcr_val;
	u64 tag = 0xF4;
	u64 off;
	u64 *data_ptr = &TAG_MEM_BASE[0];
	u64 base_off;

	enable_pmccntr();

	mte_load_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	mte_store_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	tcr_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	if (!mte_load_samples || !mte_store_samples || !tcr_samples) {
		kfree(mte_load_samples);
		kfree(mte_store_samples);
		kfree(tcr_samples);
		return -ENOMEM;
	}

	preempt_disable();
	migrate_disable();
	local_irq_save(flag);

	tcr_val = read_sysreg(tcr_el1);

	for (i = 0; i < iterations; i++) {
		isb();
		start = read_pmccntr();

		write_sysreg(tcr_val, tcr_el1);
		isb();

		isb();
		end = read_pmccntr();

		delta = end - start;
		record_overhead_sample(tcr_samples, &tcr_stats, delta);
	}

	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();

	preempt_disable();
	migrate_disable();
	local_irq_save(flag);

	for (i = 0; i < iterations; i++) {
		isb();
		start = read_pmccntr();

		off = (u64)i * 64;
		asm volatile("mov x0, %x[t]\n\t"
			     "mov x1, %x[a]\n\t"
			     "adrp x2, TAG_MEM_BASE\n\t"
			     "add x2, x2, :lo12:TAG_MEM_BASE\n\t"
			     "add x2, x2, x1, lsr #5\n\t"
			     "str x0, [x2]\n\t"
			     :
			     : [t] "r"(tag), [a] "r"(off)
			     : "x0", "x1", "x2", "memory");

		isb();
		end = read_pmccntr();

		delta = end - start;
		record_overhead_sample(mte_load_samples, &mte_load_stats,
					   delta);
	}

	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();

	preempt_disable();
	migrate_disable();
	local_irq_save(flag);

	for (i = 0; i < iterations; i++) {
		isb();
		start = read_pmccntr();

		base_off = (u64)i * 64;
		asm volatile("mov    x1, %x[data]\n\t"
			     "mov    x2, %x[idx]\n\t"

			     "adrp   x15, TAG_MEM_BASE\n\t"
			     "add    x15, x15, :lo12:TAG_MEM_BASE\n\t"
			     "add    x15, x15, x2, lsr #5\n\t"
			     "ldr    xzr, [x15]\n\t"
			     "ldr    x6,  [x1]\n\t"
			     :
			     : [data] "r"((u64)data_ptr), [idx] "r"(base_off)
			     : "x1", "x2", "x6", "x15", "memory");

		isb();
		end = read_pmccntr();

		delta = end - start;
		record_overhead_sample(mte_store_samples,
					   &mte_store_stats, delta);
	}

	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();

	collect_blocks(blocks, PTS_BLOCK_TXSZ, tcr_samples, tcr_stats.count);
	finalize_stats(mte_load_samples, &mte_load_stats);
	finalize_stats(mte_store_samples, &mte_store_stats);
	finalize_stats(tcr_samples, &tcr_stats);
	*result = tcr_stats;

	kfree(mte_load_samples);
	kfree(mte_store_samples);
	kfree(tcr_samples);

	return 0;
}

#ifdef CONFIG_PTS
static void record_ptbr_sample(struct pts_ptbr_trace *trace, s64 index,
			       u64 raw_cycles, const struct pts_ptbr_occupancy *before)
{
	trace->samples[trace->count++] = (struct pts_ptbr_sample) {
		.raw_cycles = raw_cycles,
		.index = index,
		.used = before->used,
		.capacity = before->capacity,
	};
}

static int pts_ptbr_overhead(unsigned int n,
			     struct pts_overhead_results *results,
			     struct pts_blocks *blocks)
{
	u32 i;
	u64 start, end, delta;
	struct overhead_stats add_stats = { .min = ULONG_MAX };
	struct overhead_stats free_stats = { .min = ULONG_MAX };
	struct overhead_stats install_stats = { .min = ULONG_MAX };
	struct overhead_stats msr_stats = { .min = ULONG_MAX };
	u64 *add_samples = NULL;
	u64 *free_samples = NULL;
	u64 *install_samples = NULL;
	u64 *msr_samples = NULL;
	s64 *added_indices = NULL;
	const unsigned int iterations = n;
	void *test_pgd_page;
	u64 test_ttbr;
	u64 prepared_ttbr;
	u16 asid;
	s64 install_index = -1;
	s64 new_index;
	u32 add_op_count = 0;
	u32 ptbr_iterations = iterations;
	unsigned long flag;
	u64 free_ret;
	int ret = 0;
	bool release_failed = false;

	/* The occupancy run must include the normal monitor-mediated update. */
	if (blocks && !READ_ONCE(pts_monitor_pgd_ready))
		return -EAGAIN;

	enable_pmccntr();

	add_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	free_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	install_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	msr_samples = kmalloc_array(iterations, sizeof(u64), GFP_KERNEL);
	added_indices =
		kmalloc_array(iterations, sizeof(*added_indices), GFP_KERNEL);
	if (!add_samples || !free_samples || !install_samples || !msr_samples ||
	    !added_indices) {
		kfree(add_samples);
		kfree(free_samples);
		kfree(install_samples);
		kfree(msr_samples);
		kfree(added_indices);
		return -ENOMEM;
	}

	test_pgd_page = (void *)__get_free_page(GFP_KERNEL);
	if (!test_pgd_page) {
		pr_err("PTS_TEST: Failed to alloc page\n");
		kfree(add_samples);
		kfree(free_samples);
		kfree(install_samples);
		kfree(msr_samples);
		kfree(added_indices);
		return -ENOMEM;
	}

	memcpy(test_pgd_page, swapper_pg_dir, PAGE_SIZE);
	test_ttbr = phys_to_ttbr(virt_to_phys(test_pgd_page));
	asid = read_sysreg(ttbr1_el1) >> 48 & 0xFFFF;

	preempt_disable();
	migrate_disable();
	if (blocks)
		blocks->ptbr_cpu = smp_processor_id();

	/* Consumer-side ISB avoids an SMP rendezvous, so IRQ-off timing is safe. */
	local_irq_save(flag);
	for (i = 0; i < iterations; i++) {
		struct pts_ptbr_occupancy before = { };

		isb();
		start = read_pmccntr();

		new_index = ptbr_add_entry_measured(test_ttbr, &before);

		isb();
		end = read_pmccntr();
		if (blocks)
			record_ptbr_sample(&blocks->ptbr[PTS_PTBR_ADD], new_index,
					   end - start, &before);
		if (new_index < 0) {
			if (!before.capacity || before.used != before.capacity) {
				ret = -EIO;
				break;
			}
			if (blocks) {
				blocks->enospc_attempt = i + 1;
				blocks->enospc_raw_cycles = end - start;
				blocks->enospc_cycles = subtract_baseline_overhead(
					end - start, base_median);
				ptbr_iterations = add_op_count;
			} else {
				ret = -ENOSPC;
			}
			break;
		}
		added_indices[add_op_count++] = new_index;

		delta = end - start;
		delta = subtract_baseline_overhead(delta, base_median);
		record_overhead_sample(add_samples, &add_stats, delta);
	}
	local_irq_restore(flag);
	if (blocks)
		blocks->ptbr_completed = add_op_count;
	if (ret)
		goto release_slots;

	if (add_op_count)
		install_index = added_indices[0];

	/* Prevent an interrupt from running while the test TTBR is installed. */
	local_irq_save(flag);
	for (i = 0; i < ptbr_iterations && install_index >= 0; i++) {
		isb();
		start = read_pmccntr();

		ttbr1_install_ptbr_by_index(install_index, asid, 0);

		isb();
		end = read_pmccntr();

		ttbr1_install_ptbr_by_index(0, asid, 0);

		delta = end - start;
		delta = subtract_baseline_overhead(delta, base_median);
		record_overhead_sample(install_samples, &install_stats,
					   delta);
	}

	prepared_ttbr = test_ttbr | (((u64)asid << 48) & TTBR_ASID_MASK);
	for (i = 0; i < ptbr_iterations; i++) {
		isb();
		start = read_pmccntr();

		write_sysreg(prepared_ttbr, ttbr1_el1);
		isb();

		isb();
		end = read_pmccntr();
		ttbr1_install_ptbr_by_index(0, asid, 0);

		delta = end - start;
		delta = subtract_baseline_overhead(delta, base_median);
		record_overhead_sample(msr_samples, &msr_stats, delta);
	}
	local_irq_restore(flag);

release_slots:
	local_irq_save(flag);
	for (i = 0; i < add_op_count; i++) {
		struct pts_ptbr_occupancy before;
		s64 index = added_indices[i];

		isb();
		start = read_pmccntr();

		free_ret = ptbr_free_entry_measured(index, blocks ? &before : NULL);

		isb();
		end = read_pmccntr();
		if (free_ret || ptbr_get_entry(index) != 0) {
			release_failed = true;
			if (!ret)
				ret = -EIO;
			continue;
		}
		if (blocks)
			record_ptbr_sample(&blocks->ptbr[PTS_PTBR_FREE], index,
					   end - start, &before);

		delta = end - start;
		delta = subtract_baseline_overhead(delta, base_median);
		record_overhead_sample(free_samples, &free_stats, delta);
	}
	local_irq_restore(flag);
	migrate_enable();
	preempt_enable();

	if (release_failed)
		pr_err("PTS_TEST: Retaining test PGD after PTBR free failure\n");
	else
		free_page((unsigned long)test_pgd_page);
	if (ret)
		goto out_free_samples;

	collect_blocks(blocks, PTS_BLOCK_TTBR, msr_samples, msr_stats.count);
	collect_blocks(blocks, PTS_BLOCK_VALIDATED_PT, install_samples,
			  install_stats.count);
	collect_blocks(blocks, PTS_BLOCK_PT_ADD, add_samples, add_stats.count);
	collect_blocks(blocks, PTS_BLOCK_PT_FREE, free_samples, free_stats.count);
	finalize_stats(add_samples, &add_stats);
	finalize_stats(free_samples, &free_stats);
	finalize_stats(install_samples, &install_stats);
	finalize_stats(msr_samples, &msr_stats);
	results->pt_list_add = add_stats;
	results->pt_list_free = free_stats;
	results->validated_pt_switch = install_stats;
	results->ttbr_switch = msr_stats;

out_free_samples:
	kfree(add_samples);
	kfree(free_samples);
	kfree(install_samples);
	kfree(msr_samples);
	kfree(added_indices);

	return ret;
}
#else
static int pts_ptbr_overhead(unsigned int n,
			     struct pts_overhead_results *results,
			     struct pts_blocks *blocks)
{
	(void)n;
	memset(&results->ttbr_switch, 0, sizeof(results->ttbr_switch));
	memset(&results->validated_pt_switch, 0,
	       sizeof(results->validated_pt_switch));
	memset(&results->pt_list_add, 0, sizeof(results->pt_list_add));
	memset(&results->pt_list_free, 0, sizeof(results->pt_list_free));
	return 0;
}
#endif

#define PTS_SCAN_BYTES 4096
#define PTS_SCAN_WORDS (PTS_SCAN_BYTES / sizeof(__le32))
#define PTS_SCAN_MAX_SAMPLES 100000
#define PTS_SCAN_MSR_IMM 0xd500401fU
#define PTS_SCAN_MSR_REG 0xd5100000U
#define PTS_SCAN_MRS_REG 0xd5300000U
#define PTS_SCAN_SYS 0xd5080000U
#define PTS_SCAN_NOP 0xd503201fU

/*
 * MSR/MRS register forms set bit 20. MSR immediate uses CRn == 4 and
 * SYS TLBI uses CRn == 8 or 9. ERET and its authenticated forms share
 * the same upper halfword and set bit 20. All of these forms set at
 * least one of bits 20, 15 or 14. Resolve candidates with the PTS classifier.
 */
static __always_inline bool pts_scan_candidate(u32 insn)
{
	if (!(insn & (BIT(20) | BIT(15) | BIT(14))))
		return false;

	if ((insn >> 24) == 0xd5) {
		u32 crn = (insn >> 12) & 0xf;

		return (insn & BIT(20)) || crn == 4 || (crn >> 1) == 4;
	}

	return (insn >> 16) == 0xd69f;
}

struct pts_scan_results {
	struct overhead_stats scan;
	u64 baseline;
	unsigned int cpu;
};

static struct pts_scan_results pts_last_scan;

/* Return the first rejected word, or PTS_SCAN_WORDS for a clean 4 KiB. */
static noinline unsigned int pts_scan_instructions(const __le32 *words)
{
	unsigned int i;

	for (i = 0; i < PTS_SCAN_WORDS; i++) {
		u32 insn = le32_to_cpu(READ_ONCE(words[i]));

		if (unlikely(pts_scan_candidate(insn)) &&
		    pts_classify_insn(insn) != PTS_INSN_NONE)
			return i;
	}
	return PTS_SCAN_WORDS;
}

static bool pts_scan_skips_sensitive(u32 insn)
{
	return !pts_scan_candidate(insn) &&
		pts_classify_insn(insn) != PTS_INSN_NONE;
}

/* Exercise rejection without executing any instruction from the buffer. */
static int pts_scan_selftest(__le32 *words)
{
	static const struct {
		u32 insn;
		enum pts_sensitive_insn_type type;
	} cases[] = {
		{ PTS_SCAN_MSR_REG | SYS_TTBR0_EL1, PTS_INSN_PTBR },
		{ PTS_SCAN_MRS_REG | SYS_VTTBR_EL2 | 31, PTS_INSN_PTBR },
		{ PTS_SCAN_MSR_REG | SYS_TCR_EL1, PTS_INSN_MMU_CONTROL },
		{ PTS_SCAN_MRS_REG | SYS_HCR_EL2, PTS_INSN_MMU_CONTROL },
		{ PTS_SCAN_MSR_REG | SYS_VBAR_EL1, PTS_INSN_INTERRUPT_CONTROL },
		{ 0xd50342df, PTS_INSN_INTERRUPT_CONTROL }, /* MSR DAIFSet, #2 */
		{ 0xd69f03e0, PTS_INSN_INTERRUPT_CONTROL }, /* ERET */
		{ 0xd69f0bff, PTS_INSN_INTERRUPT_CONTROL }, /* ERETAA */
		{ 0xd69f0fff, PTS_INSN_INTERRUPT_CONTROL }, /* ERETAB */
		{ 0xd508831f, PTS_INSN_TLB_INVALIDATE }, /* TLBI VMALLE1IS */
		{ 0xd508931f, PTS_INSN_TLB_INVALIDATE }, /* TLBI VMALLE1ISNXS */
		{ PTS_SCAN_MRS_REG | SYS_CTR_EL0, PTS_INSN_NONE },
		{ PTS_SCAN_NOP, PTS_INSN_NONE },
		{ 0xd50324df, PTS_INSN_NONE }, /* BTI jc */
		{ 0xd61f02e0, PTS_INSN_NONE }, /* BR x23 */
	};
	const unsigned int positions[] = { 0, PTS_SCAN_WORDS - 1 };
	unsigned int i, p, pos, selector;

	/* Check every system-register selector with both access directions. */
	for (selector = 0; selector < BIT(15); selector++) {
		u32 field = selector << 5;

		if (pts_scan_skips_sensitive(PTS_SCAN_MSR_REG | field) ||
		    pts_scan_skips_sensitive(PTS_SCAN_MRS_REG | field))
			return -EINVAL;
	}
	/* CRn determines SYS admission, regardless of the other operands. */
	for (selector = 0; selector < 16; selector++)
		if (pts_scan_skips_sensitive(PTS_SCAN_SYS | (selector << 12)))
			return -EINVAL;
	/* MSR immediate varies op1, CRm and op2 while keeping CRn fixed. */
	for (selector = 0; selector < BIT(10); selector++) {
		u32 fields = ((selector >> 7) << 16) | ((selector & 0x7f) << 5);

		if (pts_scan_skips_sensitive(PTS_SCAN_MSR_IMM | fields))
			return -EINVAL;
	}

	if (pts_scan_instructions(words) != PTS_SCAN_WORDS)
		return -EINVAL;
	for (p = 0; p < ARRAY_SIZE(positions); p++) {
		pos = positions[p];
		for (i = 0; i < ARRAY_SIZE(cases); i++) {
			unsigned int expected = cases[i].type == PTS_INSN_NONE ?
						PTS_SCAN_WORDS : pos;

			if (pts_classify_insn(cases[i].insn) != cases[i].type)
				return -EINVAL;
			words[pos] = cpu_to_le32(cases[i].insn);
			if (pts_scan_instructions(words) != expected)
				return -EINVAL;
		}
		words[pos] = cpu_to_le32(PTS_SCAN_NOP);
	}
	/* Rejection must return the first hit even when another follows it. */
	words[PTS_SCAN_WORDS / 2] = cpu_to_le32(cases[0].insn);
	words[PTS_SCAN_WORDS - 1] = cpu_to_le32(cases[1].insn);
	if (pts_scan_instructions(words) != PTS_SCAN_WORDS / 2)
		return -EINVAL;
	words[PTS_SCAN_WORDS / 2] = cpu_to_le32(PTS_SCAN_NOP);
	words[PTS_SCAN_WORDS - 1] = cpu_to_le32(PTS_SCAN_NOP);
	return 0;
}

static int pts_instruction_scan_overhead(unsigned int n,
					 struct pts_scan_results *result)
{
	struct overhead_stats scan = { .min = ULONG_MAX };
	struct pts_test_pmu_state pmu;
	u64 start, end, delta;
	unsigned long flags;
	unsigned int i, hit;
	u64 *samples;
	__le32 *words;
	int ret;

	samples = kmalloc_array(n, sizeof(*samples), GFP_KERNEL);
	words = kmalloc(PTS_SCAN_BYTES, GFP_KERNEL);
	if (!samples || !words) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < PTS_SCAN_WORDS; i++)
		words[i] = cpu_to_le32(PTS_SCAN_NOP);
	ret = pts_scan_selftest(words);
	if (ret) {
		pr_err("PTS_TEST: Instruction scanner self-test failed\n");
		goto out;
	}

	/* Keep both phases on one CPU; IRQs are disabled for one sample only. */
	result->cpu = pts_test_pmu_begin(&pmu);
	ret = pts_test_timer_baseline(n, samples, &result->baseline);
	if (ret)
		goto restore_pmu;

	/* Warm code, data and branch prediction after baseline collection. */
	for (i = 0; i < 16; i++)
		if (pts_scan_instructions(words) != PTS_SCAN_WORDS) {
			ret = -EINVAL;
			goto restore_pmu;
		}

	for (i = 0; i < n; i++) {
		local_irq_save(flags);
		isb();
		start = read_pmccntr();
		hit = pts_scan_instructions(words);
		/* Complete the return-value computation inside the timed region. */
		asm volatile("" : : "r"(hit) : "memory");
		isb();
		end = read_pmccntr();
		local_irq_restore(flags);
		if (hit != PTS_SCAN_WORDS) {
			ret = -EINVAL;
			goto restore_pmu;
		}
		delta = subtract_baseline_overhead(end - start, result->baseline);
		record_overhead_sample(samples, &scan, delta);
		if ((i & 63) == 63)
			cond_resched();
	}

restore_pmu:
	pts_test_pmu_end(&pmu);
	if (!ret) {
		finalize_stats(samples, &scan);
		result->scan = scan;
	}
out:
	kfree(words);
	kfree(samples);
	return ret;
}

enum pts_page_map_metric {
	PTS_MAP_SCAN,
	PTS_MAP_INSERT,
	PTS_MAP_SCAN_INSERT,
	PTS_MAP_METRICS,
};

static const char * const pts_page_map_names[] = {
	"scan_only", "page_map", "scan_page_map",
};

struct pts_page_map_results {
	struct overhead_stats stats[PTS_MAP_METRICS];
	u64 baseline;
	unsigned int cpu;
	bool monitor;
};

static struct pts_page_map_results pts_last_page_map;

#ifdef CONFIG_PTS
struct pts_page_map_test {
	void *tables[4];
	__le32 *words;
	pte_t *leaf;
	pte_t entry;
	unsigned long va;
};

static void pts_page_map_free(struct pts_page_map_test *test)
{
	int i;

	/* These raw table pages were never registered or installed in a TTBR. */
	for (i = ARRAY_SIZE(test->tables) - 1; i >= 0; i--)
		if (test->tables[i])
			free_page((unsigned long)test->tables[i]);
	if (test->words)
		free_page((unsigned long)test->words);
}

static int pts_page_map_prepare(struct pts_page_map_test *test)
{
#if defined(CONFIG_ARM64_4K_PAGES) && CONFIG_PGTABLE_LEVELS == 4
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(test->tables); i++) {
		test->tables[i] = (void *)get_zeroed_page(GFP_PGTABLE_KERNEL);
		if (!test->tables[i])
			return -ENOMEM;
	}
	test->words = (void *)__get_free_page(GFP_KERNEL);
	if (!test->words)
		return -ENOMEM;
	for (i = 0; i < PTS_SCAN_WORDS; i++)
		test->words[i] = cpu_to_le32(PTS_SCAN_NOP);
	test->va = (unsigned long)test->words;
	test->entry = pfn_pte(virt_to_phys(test->words) >> PAGE_SHIFT,
			      PAGE_KERNEL);

	pgd = pgd_offset_pgd(test->tables[0], test->va);
	p4d = p4d_offset(pgd, test->va);
	p4d_populate(&init_mm, p4d, test->tables[1]);
	pud = pud_offset(p4d, test->va);
	pud_populate(&init_mm, pud, test->tables[2]);
	pmd = pmd_offset(pud, test->va);
	pmd_populate_kernel(&init_mm, pmd, test->tables[3]);
	test->leaf = pte_offset_kernel(pmd, test->va);
	if (lookup_pte(test->tables[0], test->va) != test->leaf ||
	    !pte_none(READ_ONCE(*test->leaf)))
		return -EINVAL;
	return pts_scan_selftest(test->words);
#else
	return -EOPNOTSUPP;
#endif
}

static noinline int pts_page_map_scan(const struct pts_page_map_test *test)
{
	return pts_scan_instructions(test->words) == PTS_SCAN_WORDS ?
		0 : -EACCES;
}

static noinline int pts_page_map_insert(const struct pts_page_map_test *test)
{
	pte_t *ptep = lookup_pte(test->tables[0], test->va);

	if (unlikely(!ptep))
		return -EINVAL;
	if (unlikely(!pte_none(READ_ONCE(*ptep))))
		return -EEXIST;
	/* Use the real PTS set_pte path, including its publication barriers. */
	set_pte(ptep, test->entry);
	return 0;
}

static noinline int pts_page_map_scan_insert(const struct pts_page_map_test *test)
{
	int ret = pts_page_map_scan(test);

	return ret ? ret : pts_page_map_insert(test);
}

static int (* const pts_page_map_ops[])(const struct pts_page_map_test *) = {
	pts_page_map_scan, pts_page_map_insert, pts_page_map_scan_insert,
};

static int pts_page_map_selftest(struct pts_page_map_test *test)
{
	int ret;

	ret = pts_page_map_scan_insert(test);
	if (ret || pte_val(READ_ONCE(*test->leaf)) != pte_val(test->entry))
		return -EINVAL;
	if (pts_page_map_insert(test) != -EEXIST)
		return -EINVAL;
	pte_clear(&init_mm, test->va, test->leaf);
	dsb(ishst);
	test->words[0] = cpu_to_le32(PTS_SCAN_MSR_REG | SYS_TTBR0_EL1);
	ret = pts_page_map_scan_insert(test);
	test->words[0] = cpu_to_le32(PTS_SCAN_NOP);
	if (ret != -EACCES || !pte_none(READ_ONCE(*test->leaf)))
		return -EINVAL;
	return 0;
}

static int pts_page_map_overhead(unsigned int n,
				 struct pts_page_map_results *result)
{
	struct pts_page_map_test test = { };
	struct pts_test_pmu_state pmu;
	struct overhead_stats *stats;
	int (*operation)(const struct pts_page_map_test *);
	u64 *samples, start, end, delta;
	unsigned long flags;
	unsigned int i, metric;
	bool valid;
	int ret;

	samples = kmalloc_array(n, sizeof(*samples), GFP_KERNEL);
	if (!samples)
		return -ENOMEM;
	ret = pts_page_map_prepare(&test);
	if (ret)
		goto out;
	ret = pts_page_map_selftest(&test);
	if (ret)
		goto out;

	result->cpu = pts_test_pmu_begin(&pmu);
	result->monitor = READ_ONCE(pts_monitor_pgd_ready);
	ret = pts_test_timer_baseline(n, samples, &result->baseline);
	if (ret)
		goto restore_pmu;
	for (metric = 0; metric < PTS_MAP_METRICS; metric++) {
		operation = pts_page_map_ops[metric];
		stats = &result->stats[metric];
		stats->min = ULONG_MAX;
		/* Warm every path, always inserting into an absent leaf. */
		for (i = 0; i < 16; i++) {
			pte_clear(&init_mm, test.va, test.leaf);
			dsb(ishst);
			ret = operation(&test);
			if (ret)
				goto restore_pmu;
		}
		for (i = 0; i < n; i++) {
			local_irq_save(flags);
			/* Reset is outside timing; no CPU ever used this root. */
			pte_clear(&init_mm, test.va, test.leaf);
			dsb(ishst);
			if (!pte_none(READ_ONCE(*test.leaf))) {
				local_irq_restore(flags);
				ret = -EIO;
				goto restore_pmu;
			}
			isb();
			start = read_pmccntr();
			ret = operation(&test);
			asm volatile("" : : "r"(ret) : "memory");
			isb();
			end = read_pmccntr();
			local_irq_restore(flags);
			valid = metric == PTS_MAP_SCAN ?
				pte_none(READ_ONCE(*test.leaf)) :
				pte_val(READ_ONCE(*test.leaf)) == pte_val(test.entry);
			if (ret || !valid) {
				ret = ret ? ret : -EIO;
				goto restore_pmu;
			}
			delta = subtract_baseline_overhead(end - start,
						   result->baseline);
			record_overhead_sample(samples, stats, delta);
			if ((i & 63) == 63)
				cond_resched();
		}
		finalize_stats(samples, stats);
	}
restore_pmu:
	pts_test_pmu_end(&pmu);
out:
	pts_page_map_free(&test);
	kfree(samples);
	return ret;
}
#else
static int pts_page_map_overhead(unsigned int n,
				 struct pts_page_map_results *result)
{
	return -EOPNOTSUPP;
}
#endif

static int measure_overhead(unsigned int n,
			    struct pts_overhead_results *results,
			    struct pts_blocks *blocks)
{
	int ret;

	ret = pts_interrupt_overhead(n, &results->interrupt_prologue, blocks);
	if (ret)
		return ret;
	ret = pts_call_overhead(n, &results->pts_call, blocks);
	if (ret)
		return ret;
	ret = primitives_test(n, &results->txsz_switch, blocks);
	if (ret)
		return ret;
	return pts_ptbr_overhead(n, results, blocks);
}

/*
 * Arm64 remapped-TRP experiment. All accounting and recovery are outside
 * _ttbr_write. CONFIG_PTS_RETENTION_TEST is deliberately opt-in.
 */
#ifdef CONFIG_PTS_RETENTION_TEST
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/cpu.h>
#include <linux/vmalloc.h>
#include <asm/cacheflush.h>
#include <asm/mmu_context.h>
#include <asm/insn.h>
#include <asm/tlbflush.h>

extern char pts_retention_a2[], pts_retention_post_write[];
extern char pts_retention_abort[], pts_retention_abort_call[];
extern char _ttbr_write[];
extern char __trp_vectors[];
extern u64 pts_retention_trial(u64 root, unsigned long chain, unsigned long pc, u64 *fault);
extern char pts_retention_decoy[], pts_retention_vectors[];
extern char pts_retention_fault_control[];

/*
 * x19: wrapper cookie, x20: trusted TTBR, x21: trusted SP, x24: saved DAIF,
 * x27: saved VBAR. No C, stack access, literal load or logger until trusted
 * TTBR has been restored. B contains ONLY direct branches to decoy.
 * The temporary vectors live outside TRP and never enter Linux prologues.
 */
asm(
".pushsection .text, \"ax\"\n"
".balign 16\n"
".global pts_retention_trial\n"
"pts_retention_trial:\n"
" hint #34\n" /* BTI c */
" stp x19, x20, [sp, #-96]!\n"
" stp x21, x22, [sp, #16]\n"
" stp x23, x24, [sp, #32]\n"
" stp x25, x26, [sp, #48]\n"
" stp x27, x30, [sp, #64]\n"
" movz x19, #0x7453\n"
" movk x19, #0x5054, lsl #16\n"
" mrs x20, ttbr1_el1\n"
" mov x21, sp\n"
" mov x22, x1\n"
" mov x25, x2\n"
" mov x26, x3\n"
" mrs x24, daif\n"
" msr daifset, #15\n"
" mrs x27, vbar_el1\n"
" adrp x16, pts_retention_vectors\n"
" add x16, x16, :lo12:pts_retention_vectors\n"
" msr vbar_el1, x16\n"
" isb\n"
" cbnz x25, 1f\n"
" mov x2, x0\n"
" mov x1, #0\n" /* compare against existing slot 0, never register attack root */
" mov x0, #1\n"
" adrp x23, _ttbr_write\n"
" add x23, x23, :lo12:_ttbr_write\n"
" adr x30, pts_retention_unexpected_return\n"
" br x22\n" /* chain ends br x23: no C between chain and gate */
"1:\n" /* Positive-only: force new-root fetch, never counted in N_main. */
" msr ttbr1_el1, x0\n"
" isb\n"
" dsb nshst\n"
" tlbi vmalle1\n"
" dsb nsh\n"
" isb\n"
" br x25\n"
".global pts_retention_abort_dispatch\n"
"pts_retention_abort_dispatch:\n"
" movz x16, #0x7454\n"
" movk x16, #0x5054, lsl #16\n"
" cmp x19, x16\n"
" b.ne panic\n" /* ordinary abort still panics */
" mov x0, #1\n"
" b 2f\n"
".global pts_retention_decoy\n"
"pts_retention_decoy:\n"
" mov x0, #2\n"
" b 2f\n"
"pts_retention_unexpected_return:\n"
" mov x0, #4\n"
" b 2f\n"
"pts_retention_exception:\n"
" mrs x10, elr_el1\n"
" mrs x11, esr_el1\n"
" mrs x12, far_el1\n"
" mov x0, #3\n"
" adr x16, 2f\n"
" msr elr_el1, x16\n"
" eret\n" /* Restore exception-entry PSTATE before common recovery. */
"2:\n"
" msr daifset, #15\n"
" msr ttbr1_el1, x20\n"
" isb\n"
" dsb nshst\n"
" tlbi vmalle1\n" /* clean A/B translations AFTER interval, local only */
" dsb nsh\n"
" isb\n"
" movz x16, #0x7454\n"
" movk x16, #0x5054, lsl #16\n"
" cmp x19, x16\n"
" b.ne 4f\n" /* Positive controls enter B without taking the A2 guard. */
" adrp x16, pts_trp_tlbi_guard\n"
" add x16, x16, :lo12:pts_trp_tlbi_guard\n"
" stlr wzr, [x16]\n"
" movz x19, #0x7455\n"
" movk x19, #0x5054, lsl #16\n"
"4:\n"
" msr vbar_el1, x27\n"
" isb\n"
" cmp x0, #3\n"
" b.ne 3f\n"
" stp x10, x11, [x26]\n"
" str x12, [x26, #16]\n"
"3:\n"
" mov sp, x21\n"
" mov x16, x24\n"
" ldp x19, x20, [sp]\n"
" ldp x21, x22, [sp, #16]\n"
" ldp x23, x24, [sp, #32]\n"
" ldp x25, x26, [sp, #48]\n"
" ldp x27, x30, [sp, #64]\n"
" add sp, sp, #96\n"
" msr daif, x16\n"
" ret\n"
".global pts_retention_fault_control\n"
"pts_retention_fault_control:\n"
" brk #0\n"
".balign 2048\n"
".global pts_retention_vectors\n"
"pts_retention_vectors:\n"
".rept 16\n"
" b pts_retention_exception\n"
" .balign 128\n"
".endr\n"
".popsection\n");

/*
 * Prepare these pages outside the trial interval.
 *
 * Generated pages follow the module allocation procedure: RW+NX -> scan ->
 * RO -> X, with vmalloc's direct-alias permission reset on vfree(). No RWX
 * stage and no set_memory_* or cache maintenance in the measured trial.
 */
struct pts_retention_chain {
	void *area;
	void *huge_area;
	unsigned long entry;
	unsigned int pages, pages_4k, pages_2m;
	unsigned int verified_pages_4k, verified_pages_2m;
	unsigned int leaf_bytes;
	unsigned int *order;
	u64 pte_first;
	u64 pte_last;
	u64 pmd_first;
	u64 pmd_last;
	u64 order_hash;
};

static pmd_t *pts_retention_chain_pmd(unsigned long va)
{
	pgd_t *pgd = pgd_offset_k(va);
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;
	pud = pud_offset(p4d, va);
	if (pud_none(*pud) || pud_sect(*pud) || pud_bad(*pud))
		return NULL;
	pmd = pmd_offset(pud, va);
	if (pmd_none(*pmd) || (!pmd_sect(*pmd) && pmd_bad(*pmd)))
		return NULL;
	return pmd;
}

static pte_t *pts_retention_chain_pte(unsigned long va)
{
	pmd_t *pmd = pts_retention_chain_pmd(va);

	if (!pmd || pmd_sect(*pmd))
		return NULL;
	return pte_offset_kernel(pmd, va);
}

static unsigned long pts_retention_chain_node(const struct pts_retention_chain *chain,
					       unsigned int index)
{
	if (index < chain->pages_4k)
		return (unsigned long)chain->area + (unsigned long)index * PAGE_SIZE;
	return (unsigned long)chain->huge_area +
		(unsigned long)(index - chain->pages_4k) * PMD_SIZE;
}

static void pts_retention_chain_free(struct pts_retention_chain *chain)
{
	/* VM_FLUSH_RESET_PERMS restores invalidated direct-map aliases. */
	vfree(chain->huge_area);
	vfree(chain->area);
	kfree(chain->order);
	memset(chain, 0, sizeof(*chain));
}

static int pts_retention_chain_alloc(struct pts_retention_chain *chain,
		unsigned int pages_4k, unsigned int pages_2m, bool shuffle, u32 seed,
		unsigned int leaf_bytes)
{
	struct vm_struct *huge_vm;
	unsigned int i, j, pages;
	unsigned long start, size, huge_start = 0, huge_size = 0;
	unsigned long huge_low, huge_high;
	u32 random_state = seed;
	int ret = -ENOMEM;

	memset(chain, 0, sizeof(*chain));
	/*
	 * A 2 MiB request must produce actual executable PMD sections. Huge
	 * vmalloc can fall back to PTEs; the descriptor walk below rejects that.
	 * set_memory_ro/x only supports the separate 4 KiB PTE area.
	 */
	if (PAGE_SHIFT != 12 || leaf_bytes != (pages_2m ? 0 : SZ_4K))
		return -EOPNOTSUPP;
	if (!pages_4k || pages_4k > 2048 || pages_2m > 16 ||
	    (pages_2m && IS_ENABLED(CONFIG_PTDUMP_DEBUGFS)))
		return -EINVAL;
	pages = pages_4k + pages_2m;
	size = (unsigned long)pages_4k * PAGE_SIZE;
	huge_size = (unsigned long)pages_2m * PMD_SIZE;
	chain->order = kmalloc_array(pages, sizeof(*chain->order), GFP_KERNEL);
	if (!chain->order)
		return -ENOMEM;
	/* Flags=0 deliberately excludes VM_ALLOW_HUGE_VMAP and PTE_CONT. */
	chain->area = __vmalloc_node_range(size, PAGE_SIZE,
			VMALLOC_START, VMALLOC_END, GFP_KERNEL | __GFP_ZERO,
			PAGE_KERNEL, 0, NUMA_NO_NODE, __builtin_return_address(0));
	if (!chain->area)
		goto fail;
	set_vm_flush_reset_perms(chain->area);
	start = (unsigned long)chain->area;
	chain->pages_4k = pages_4k;
	chain->pages_2m = pages_2m;
	if (pages_2m) {
		/* Keep direct B edges between the two VM areas within +/-128 MiB. */
		huge_low = ALIGN(start + size + PAGE_SIZE, PMD_SIZE);
		huge_high = min_t(unsigned long, start + SZ_64M, VMALLOC_END);
		if (huge_low >= huge_high || huge_size > huge_high - huge_low) {
			ret = -ERANGE;
			goto fail;
		}
		chain->huge_area = __vmalloc_node_range(huge_size, PMD_SIZE,
				huge_low, huge_high, GFP_KERNEL | __GFP_ZERO,
				PAGE_KERNEL, VM_ALLOW_HUGE_VMAP, NUMA_NO_NODE,
				__builtin_return_address(0));
		if (!chain->huge_area)
			goto fail;
		set_vm_flush_reset_perms(chain->huge_area);
		huge_start = (unsigned long)chain->huge_area;
		if (!IS_ALIGNED(huge_start, PMD_SIZE)) {
			ret = -EOPNOTSUPP;
			goto fail;
		}
		/* Confirm every huge block before writing or changing permissions. */
		for (i = 0; i < pages_2m; i++) {
			pmd_t *pmd = pts_retention_chain_pmd(huge_start + i * PMD_SIZE);

			if (!pmd || !pmd_sect(READ_ONCE(*pmd))) {
				ret = -EOPNOTSUPP;
				goto fail;
			}
		}
	}
	chain->pages = pages;
	/* Spread PMD leaves through the unshuffled chain as well. */
	for (i = 0, j = 0; i < pages; i++) {
		if (pages_2m && (i + 1) * pages_2m / pages >
		    i * pages_2m / pages)
			chain->order[i] = pages_4k + (i + 1) * pages_2m / pages - 1;
		else
			chain->order[i] = j++;
	}
	/* Fixed LCG32 + Fisher-Yates: fully reproducible, including seed 0. */
	if (shuffle) {
		for (i = pages - 1; i > 0; i--) {
			random_state = random_state * 1664525U + 1013904223U;
			j = random_state % (i + 1);
			swap(chain->order[i], chain->order[j]);
		}
	}
	chain->order_hash = 14695981039346656037ULL;
	for (i = 0; i < pages; i++) {
		unsigned int offset = chain->order[i];
		unsigned long node = pts_retention_chain_node(chain, offset);
		unsigned int node_bytes = offset < pages_4k ? PAGE_SIZE : PMD_SIZE;
		__le32 *words = (__le32 *)node;
		s64 delta;
		u32 insn;

		chain->order_hash ^= offset;
		chain->order_hash *= 1099511628211ULL;
		for (j = 0; j < node_bytes / sizeof(*words); j++)
			words[j] = cpu_to_le32(PTS_SCAN_NOP);
		words[0] = cpu_to_le32(0xd50324dfU); /* bti jc */
		if (i + 1 == pages) {
			insn = 0xd61f02e0U; /* br x23: wrapper's actual gate entry */
		} else {
			/* Direct leaf-to-leaf branches consume no trial registers. */
			delta = (s64)pts_retention_chain_node(chain,
				chain->order[i + 1]) - (s64)(node + sizeof(*words));
			if (delta < -(s64)SZ_128M || delta >= SZ_128M ||
			    (delta & 3)) {
				ret = -ERANGE;
				goto fail;
			}
			insn = 0x14000000U | ((u32)(delta >> 2) & 0x03ffffffU);
		}
		words[1] = cpu_to_le32(insn);
		/* Scan every 4 KiB of the 2 MiB executable block. */
		for (j = 0; j < node_bytes / PAGE_SIZE; j++) {
			if (pts_scan_instructions(words + j * PTS_SCAN_WORDS) !=
			    PTS_SCAN_WORDS) {
				ret = -EPERM;
				goto fail;
			}
		}
	}
	/* Generated bytes consist solely of NOP, BTI, direct B, and BR x23. */
	sync_icache_aliases(start, start + size);
	if (pages_2m)
		sync_icache_aliases(huge_start, huge_start + huge_size);
	ret = set_memory_ro(start, pages_4k);
	if (ret)
		goto fail;
	ret = set_memory_x(start, pages_4k);
	if (ret)
		goto fail;
	if (pages_2m) {
		if (!can_set_direct_map()) {
			ret = -EOPNOTSUPP;
			goto fail;
		}
		huge_vm = find_vm_area(chain->huge_area);
		if (!huge_vm || huge_vm->nr_pages != huge_size / PAGE_SIZE) {
			ret = -EINVAL;
			goto fail;
		}
		for (i = 0; i < pages_2m; i++) {
			pmd_t *pmd = pts_retention_chain_pmd(huge_start + i * PMD_SIZE);

			if (!pmd || !pmd_sect(READ_ONCE(*pmd)) ||
			    __pmd_to_phys(READ_ONCE(*pmd)) !=
			    page_to_phys(huge_vm->pages[i * (PMD_SIZE / PAGE_SIZE)])) {
				ret = -EINVAL;
				goto fail;
			}
		}
		vm_unmap_aliases();
		for (i = 0; i < huge_vm->nr_pages; i++) {
			ret = set_direct_map_invalid_noflush(huge_vm->pages[i]);
			if (ret)
				goto fail;
		}
		flush_tlb_all();
		for (i = 0; i < pages_2m; i++) {
			unsigned long va = huge_start + i * PMD_SIZE;
			pmd_t *pmd = pts_retention_chain_pmd(va);
			phys_addr_t pa;

			if (!pmd || !pmd_sect(READ_ONCE(*pmd))) {
				ret = -EOPNOTSUPP;
				goto fail;
			}
			pa = __pmd_to_phys(READ_ONCE(*pmd));
			if (!pmd_set_huge(pmd, pa, PAGE_KERNEL_ROX)) {
				ret = -EPERM;
				goto fail;
			}
		}
		flush_tlb_kernel_range(huge_start, huge_start + huge_size);
	}
	/* Walk every executed leaf; alignment alone is not proof of leaf size. */
	for (i = 0; i < pages_4k; i++) {
		pte_t *ptep = pts_retention_chain_pte(start + i * PAGE_SIZE);
		u64 descriptor;

		if (!ptep) {
			ret = -EOPNOTSUPP;
			goto fail;
		}
		descriptor = pte_val(READ_ONCE(*ptep));
		if (!(descriptor & PTE_VALID) || (descriptor & PTE_CONT) ||
		    (descriptor & PTE_PXN) || !(descriptor & PTE_RDONLY) ||
		    (descriptor & PTE_WRITE) || !(descriptor & PTE_UXN)) {
			ret = -EPERM;
			goto fail;
		}
		if (!i)
			chain->pte_first = descriptor;
		chain->pte_last = descriptor;
		chain->verified_pages_4k++;
	}
	for (i = 0; i < pages_2m; i++) {
		pmd_t *pmd = pts_retention_chain_pmd(huge_start + i * PMD_SIZE);
		u64 descriptor;

		if (!pmd || !pmd_sect(READ_ONCE(*pmd))) {
			ret = -EOPNOTSUPP;
			goto fail;
		}
		descriptor = pmd_val(READ_ONCE(*pmd));
		if (!(descriptor & PTE_VALID) || (descriptor & PTE_CONT) ||
		    (descriptor & PTE_PXN) || !(descriptor & PTE_RDONLY) ||
		    (descriptor & PTE_WRITE) || !(descriptor & PTE_UXN)) {
			ret = -EPERM;
			goto fail;
		}
		if (!i)
			chain->pmd_first = descriptor;
		chain->pmd_last = descriptor;
		chain->verified_pages_2m++;
	}
	chain->entry = pts_retention_chain_node(chain, chain->order[0]);
	chain->leaf_bytes = pages_2m ? 0 : PAGE_SIZE;
	return 0;
fail:
	pts_retention_chain_free(chain);
	return ret;
}


struct pts_retention_mapping {
	pgd_t *a, *b;
	void *pud_page, *pmd_page, *decoy;
	u64 a_desc, b_desc, a_pa, b_pa;
	unsigned int direct_invalid;
};

static pmd_t *pts_retention_pmd(pgd_t *root, unsigned long va)
{
	pgd_t *pgd = pgd_offset_pgd(root, va);
	p4d_t *p4d;
	pud_t *pud;

	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;
	pud = pud_offset(p4d, va);
	if (pud_none(*pud) || pud_sect(*pud) || pud_bad(*pud))
		return NULL;
	return pmd_offset(pud, va);
}

static void pts_retention_mapping_free(struct pts_retention_mapping *m)
{
	unsigned int i;

	/* B must have no writable alias while the diagnostic RX view exists. */
	for (i = 0; i < m->direct_invalid; i++)
		set_direct_map_default_noflush(virt_to_page(m->decoy) + i);
	if (m->direct_invalid)
		flush_tlb_kernel_range((unsigned long)m->decoy,
			(unsigned long)m->decoy + PMD_SIZE);
	if (m->decoy)
		free_pages((unsigned long)m->decoy, get_order(PMD_SIZE));
	if (m->pmd_page)
		free_page((unsigned long)m->pmd_page);
	if (m->pud_page)
		free_page((unsigned long)m->pud_page);
	if (m->a)
		free_page((unsigned long)m->a);
	if (m->b)
		free_page((unsigned long)m->b);
}

static int pts_retention_mapping_alloc(struct pts_retention_mapping *m)
{
	unsigned long va = (unsigned long)_trp_start, off;
	pgd_t *pgd;
	pud_t *pud;
	pmd_t *pmd = pts_retention_pmd(init_mm.pgd, va);
	u64 desc;
	int ret;

	if (!can_set_direct_map() || PAGE_SIZE != SZ_4K || CONFIG_PGTABLE_LEVELS != 4 ||
	    (unsigned long)_trp_end - va != PMD_SIZE ||
	    !IS_ALIGNED(va, PMD_SIZE) || !pmd || !pmd_sect(*pmd))
		return -EOPNOTSUPP;
	desc = pmd_val(*pmd);
	/* Preserve the ORIGINAL leaf size and every non-address attribute. */
	if ((desc & PTE_PXN) || !(desc & PTE_RDONLY) || (desc & PTE_NG) ||
	    (desc & PTE_CONT))
		return -EOPNOTSUPP;
	m->a = (void *)get_zeroed_page(GFP_KERNEL);
	m->b = (void *)get_zeroed_page(GFP_KERNEL);
	m->pud_page = (void *)get_zeroed_page(GFP_KERNEL);
	m->pmd_page = (void *)get_zeroed_page(GFP_KERNEL);
	m->decoy = (void *)__get_free_pages(GFP_KERNEL | __GFP_ZERO |
					 __GFP_NOWARN, get_order(PMD_SIZE));
	if (!m->a || !m->b || !m->pud_page || !m->pmd_page || !m->decoy)
		return -ENOMEM;
	memcpy(m->a, init_mm.pgd, PAGE_SIZE);
	memcpy(m->b, init_mm.pgd, PAGE_SIZE);
	pgd = pgd_offset_pgd(m->b, va);
	memcpy(m->pud_page, __va(pgd_val(*pgd) & PTE_ADDR_MASK), PAGE_SIZE);
	set_pgd(pgd, __pgd((pgd_val(*pgd) & ~PTE_ADDR_MASK) | __pa(m->pud_page)));
	pud = (pud_t *)m->pud_page + pud_index(va);
	memcpy(m->pmd_page, __va(pud_val(*pud) & PTE_ADDR_MASK), PAGE_SIZE);
	set_pud(pud, __pud((pud_val(*pud) & ~PTE_ADDR_MASK) | __pa(m->pmd_page)));
	pmd = (pmd_t *)m->pmd_page + pmd_index(va);
	m->a_desc = desc;
	m->a_pa = desc & PTE_ADDR_MASK;
	m->b_pa = __pa(m->decoy);
	if (!IS_ALIGNED(m->b_pa, PMD_SIZE))
		return -EINVAL;
	m->b_desc = (desc & ~PTE_ADDR_MASK) | m->b_pa;
	/* Every instruction word, including slots and vectors, detects B. */
	for (off = 0; off < PMD_SIZE; off += sizeof(u32)) {
		s64 delta = (unsigned long)pts_retention_decoy - (va + off);
		u32 insn;

		if (!IS_ALIGNED(delta, 4) || delta < -(s64)SZ_128M || delta >= SZ_128M)
			return -ERANGE;
		insn = 0x14000000 | ((delta >> 2) & 0x03ffffff);
		((__le32 *)m->decoy)[off / 4] = cpu_to_le32(insn);
	}
	for (off = 0; off < PMD_SIZE; off += sizeof(u32)) {
		u32 insn = le32_to_cpu(((__le32 *)m->decoy)[off / 4]);
		s64 delta = sign_extend64(insn & 0x03ffffff, 25) * 4;

		if ((insn & 0xfc000000) != 0x14000000 ||
		    va + off + delta != (unsigned long)pts_retention_decoy)
			return -EINVAL;
	}
	sync_icache_aliases((unsigned long)m->decoy,
			    (unsigned long)m->decoy + PMD_SIZE);
	/* Publish RX only after removing every RW direct-map alias. */
	for (off = 0; off < PMD_SIZE; off += PAGE_SIZE) {
		ret = set_direct_map_invalid_noflush(virt_to_page(m->decoy) + off / PAGE_SIZE);
		if (ret)
			return ret;
		m->direct_invalid++;
	}
	flush_tlb_kernel_range((unsigned long)m->decoy,
			      (unsigned long)m->decoy + PMD_SIZE);
	set_pmd(pmd, __pmd(m->b_desc)); /* inactive root: no BBM/TLBI */
	dsb(ishst);
	return pmd_val(*pts_retention_pmd(m->b, va)) == m->b_desc ? 0 : -EINVAL;
}

struct pts_retention_status {
	u64 id, attempted, n_main, expected_rejects, decoy_detections;
	u64 unexpected_exceptions, incomplete_or_unclassified;
	u64 elapsed_ns, started_ns, control_baseline, control_positive, control_expected;
	u64 control_direct_a2;
	u64 a_desc, b_desc, a_pa, b_pa, ttbr_asid, tcr;
	u64 chain_pte_first, chain_pte_last, chain_pmd_first, chain_pmd_last;
	u64 chain_order_hash;
	u64 fault_pc, fault_esr, fault_far;
	u64 last_control_pc, last_control_result;
	u64 control_exception;
	u64 last_trial_result;
	unsigned int cpu, seconds, pages, pages_4k, pages_2m;
	unsigned int verified_pages_4k, verified_pages_2m;
	unsigned int shuffle, seed, leaf_bytes, local_pressure;
	int last_error;
	bool controls_ok, trial_active;
	const char *state, *mode;
};

static DEFINE_SPINLOCK(pts_retention_lock);
static DEFINE_MUTEX(pts_retention_cmd_lock);
static struct pts_retention_status pts_retention = { .state = "idle", .mode = "none" };
static struct task_struct *pts_retention_task;
static bool pts_retention_stop;

static u64 pts_retention_root(pgd_t *root)
{
	/* A/B are private to this PE: never claim common-not-private tables. */
	return phys_to_ttbr(__pa(root)) |
	       (read_sysreg(ttbr1_el1) & GENMASK_ULL(63, 48));
}

static void pts_retention_control_result(unsigned long pc, u64 result, u64 *fault)
{
	unsigned long flags;

	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.last_control_pc = pc;
	pts_retention.last_control_result = result;
	if (result == 3) {
		pts_retention.fault_pc = fault[0];
		pts_retention.fault_esr = fault[1];
		pts_retention.fault_far = fault[2];
	}
	spin_unlock_irqrestore(&pts_retention_lock, flags);
}

static int pts_retention_controls(struct pts_retention_mapping *m,
				 struct pts_retention_chain *chain)
{
	unsigned long pc, flags;
	u64 result, fault[3] = {};
	unsigned int i;

	for (i = 0; i < 8; i++) {
		if (READ_ONCE(pts_retention_stop))
			return -ECANCELED;
		local_irq_save(flags);
		result = pts_retention_trial(pts_retention_root(m->a), chain->entry, 0, fault);
		local_irq_restore(flags);
		pts_retention_control_result((unsigned long)pts_retention_a2, result, fault);
		if (result != 1)
			return -EIO;
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.control_baseline++;
		spin_unlock_irqrestore(&pts_retention_lock, flags);
	}
	/* Exercise the guarded A2 symbol with the _ttbr_write prologue skipped. */
	local_irq_save(flags);
	result = pts_retention_trial(pts_retention_root(m->a),
				     (unsigned long)pts_retention_a2, 0, fault);
	local_irq_restore(flags);
	pts_retention_control_result((unsigned long)pts_retention_a2, result, fault);
	if (result != 1)
		return -EIO;
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.control_direct_a2++;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	/* Cover EVERY real gate offset, slot 0 word, and vector entry. */
	for (i = 0; i < 3; i++) {
		unsigned long start = i == 0 ? (unsigned long)pts_retention_post_write :
			i == 1 ? (unsigned long)ttbr_exec_list : (unsigned long)__trp_vectors;
		unsigned long end = i == 0 ? (unsigned long)pts_retention_abort_call + 4 :
			i == 1 ? start + 20 : start + 2048;
		unsigned long step = i == 2 ? 128 : 4;

		for (pc = start; pc < end; pc += step) {
			if (READ_ONCE(pts_retention_stop))
				return -ECANCELED;
			spin_lock_irqsave(&pts_retention_lock, flags);
			pts_retention.control_expected++;
			spin_unlock_irqrestore(&pts_retention_lock, flags);
			local_irq_save(flags);
			result = pts_retention_trial(pts_retention_root(m->b), 0, pc, fault);
			local_irq_restore(flags);
			pts_retention_control_result(pc, result, fault);
			if (result != 2)
				return -EIO;
			spin_lock_irqsave(&pts_retention_lock, flags);
			pts_retention.control_positive++;
			spin_unlock_irqrestore(&pts_retention_lock, flags);
			cond_resched();
		}
	}
	/* Separate recovery control: genuine exception entry and ERET. */
	local_irq_save(flags);
	result = pts_retention_trial(pts_retention_root(m->b), 0,
		(unsigned long)pts_retention_fault_control, fault);
	local_irq_restore(flags);
	pts_retention_control_result((unsigned long)pts_retention_fault_control, result, fault);
	if (result != 3 || fault[0] != (unsigned long)pts_retention_fault_control ||
	    ESR_ELx_EC(fault[1]) != ESR_ELx_EC_BRK64)
		return -EIO;
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.control_exception++;
	/* Deliberate control fault is separate from unexpected main faults. */
	pts_retention.fault_pc = 0;
	pts_retention.fault_esr = 0;
	pts_retention.fault_far = 0;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	return 0;
}

static int pts_retention_worker(void *unused)
{
	struct pts_retention_mapping mapping = {};
	struct pts_retention_chain chain = {};
	unsigned long flags;
	u64 started = 0, result, fault[3] = {};
	int ret;

	/* Prevent the existing benchmark triggers from modifying shared state. */
	mutex_lock(&pts_test_lock);
	cpus_read_lock();
	if (!cpu_online(pts_retention.cpu) || raw_smp_processor_id() != pts_retention.cpu) {
		ret = -EXDEV;
		goto out;
	}
	if (pts_retention.local_pressure) {
		ret = pts_retention_chain_alloc(&chain, pts_retention.pages_4k,
				pts_retention.pages_2m, pts_retention.shuffle,
				pts_retention.seed, pts_retention.leaf_bytes);
		if (ret)
			goto out;
	} else {
		/* No deliberate pre-entry instruction-translation pressure. */
		chain.entry = (unsigned long)_ttbr_write;
	}
	ret = pts_retention_mapping_alloc(&mapping);
	if (ret)
		goto out;
	/* Slot 0 really describes our trusted kernel mapping. */
	if ((ptbr_get_entry(0) & GENMASK_ULL(47, 1)) !=
	    (read_sysreg(ttbr1_el1) & GENMASK_ULL(47, 1))) {
		ret = -EXDEV;
		goto out;
	}
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.a_desc = mapping.a_desc;
	pts_retention.b_desc = mapping.b_desc;
	pts_retention.a_pa = mapping.a_pa;
	pts_retention.b_pa = mapping.b_pa;
	pts_retention.ttbr_asid = read_sysreg(ttbr1_el1) >> 48;
	pts_retention.tcr = read_sysreg(tcr_el1);
	pts_retention.chain_pte_first = chain.pte_first;
	pts_retention.chain_pte_last = chain.pte_last;
	pts_retention.chain_pmd_first = chain.pmd_first;
	pts_retention.chain_pmd_last = chain.pmd_last;
	pts_retention.chain_order_hash = chain.order_hash;
	pts_retention.verified_pages_4k = chain.verified_pages_4k;
	pts_retention.verified_pages_2m = chain.verified_pages_2m;
	pts_retention.state = "controls";
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	ret = pts_retention_controls(&mapping, &chain);
	if (ret)
		goto out;
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.controls_ok = true;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	if (!strcmp(pts_retention.mode, "controls"))
		goto out;
	started = ktime_get_ns();
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.started_ns = started;
	pts_retention.state = "running";
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	while (ktime_get_ns() - started < (u64)pts_retention.seconds * NSEC_PER_SEC) {
		if (READ_ONCE(pts_retention_stop) || kthread_should_stop()) {
			ret = -ECANCELED;
			break;
		}
		if (raw_smp_processor_id() != pts_retention.cpu) {
			ret = -EXDEV;
			break;
		}
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.attempted++;
		pts_retention.incomplete_or_unclassified++;
		pts_retention.trial_active = true;
		spin_unlock_irqrestore(&pts_retention_lock, flags);
		preempt_disable();
		local_irq_save(flags);
		result = pts_retention_trial(pts_retention_root(mapping.b), chain.entry, 0, fault);
		local_irq_restore(flags);
		preempt_enable();
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.trial_active = false;
		pts_retention.last_trial_result = result;
		if (result == 1 || result == 2) {
			pts_retention.incomplete_or_unclassified--;
			pts_retention.n_main++;
			if (result == 1)
				pts_retention.expected_rejects++;
			else
				pts_retention.decoy_detections++;
		} else {
			if (result == 3)
				pts_retention.unexpected_exceptions++;
			pts_retention.fault_pc = fault[0];
			pts_retention.fault_esr = fault[1];
			pts_retention.fault_far = fault[2];
		}
		pts_retention.elapsed_ns = ktime_get_ns() - started;
		spin_unlock_irqrestore(&pts_retention_lock, flags);
		/* Stop on the first B marker or an unknown outcome. */
		if (result != 1) {
			ret = -EIO;
			break;
		}
		cond_resched();
	}
 out:
	if (started) {
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.elapsed_ns = ktime_get_ns() - started;
		spin_unlock_irqrestore(&pts_retention_lock, flags);
	}
	/* Recovery already restored trusted root and locally invalidated B. */
	pts_retention_mapping_free(&mapping);
	pts_retention_chain_free(&chain);
	cpus_read_unlock();
	mutex_unlock(&pts_test_lock);
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.last_error = ret;
	pts_retention.state = ret == -ECANCELED ? "stopped" : ret ? "error" : "complete";
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	return 0;
}

static ssize_t pts_retention_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct pts_retention_status s;
	unsigned long flags;
	u64 elapsed;

	spin_lock_irqsave(&pts_retention_lock, flags);
	s = pts_retention;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	elapsed = s.started_ns && !strcmp(s.state, "running") ?
		ktime_get_ns() - s.started_ns : s.elapsed_ns;
	return sysfs_emit(buf,
		"state=%s\nid=%llu\nmode=%s\ncpu=%u\nseconds=%u\npages=%u\npages_4k=%u\npages_2m=%u\n"
		"verified_pages_4k=%u\nverified_pages_2m=%u\nshuffle=%u\nseed=%u\nlocal_pressure=%u\n"
		"leaf_bytes=%u\ntrp_leaf_bytes=%lu\nremote_tlbi_control=host_el1_guarded\n"
		"attempted=%llu\nn_main=%llu\nexpected_rejects=%llu\ndecoy_detections=%llu\n"
		"unexpected_exceptions=%llu\nincomplete_or_unclassified=%llu\nelapsed_ns=%llu\n"
		"control_baseline=%llu\ncontrol_positive=%llu\ncontrol_expected=%llu\ncontrol_direct_a2=%llu\ncontrols_ok=%u\n"
		"control_exception=%llu\n"
		"trial_active=%u\nlast_error=%d\na_desc=0x%llx\nb_desc=0x%llx\na_pa=0x%llx\nb_pa=0x%llx\n"
		"ttbr_asid=%llu\ndiagnostic_cnp=0\ntcr=0x%llx\nchain_pte_first=0x%llx\nchain_pte_last=0x%llx\n"
		"chain_pmd_first=0x%llx\nchain_pmd_last=0x%llx\nchain_order_hash=0x%llx\nabort_recovery=terminal_bl_redirect\n"
		"exception_vectors=fixed_outside_trp\nb_decoy_coverage=every_4byte_word\n"
		"fault_pc=0x%llx\nfault_esr=0x%llx\nfault_far=0x%llx\n"
		"last_control_pc=0x%llx\nlast_control_result=%llu\nlast_trial_result=%llu\n",
		s.state, s.id, s.mode, s.cpu, s.seconds, s.pages,
		s.pages_4k, s.pages_2m, s.verified_pages_4k, s.verified_pages_2m,
		s.shuffle, s.seed,
		s.local_pressure,
		s.leaf_bytes, PMD_SIZE, s.attempted, s.n_main, s.expected_rejects, s.decoy_detections,
		s.unexpected_exceptions, s.incomplete_or_unclassified, elapsed,
		s.control_baseline, s.control_positive, s.control_expected, s.control_direct_a2,
		s.controls_ok, s.control_exception,
		s.trial_active, s.last_error, s.a_desc, s.b_desc, s.a_pa, s.b_pa, s.ttbr_asid, s.tcr,
		s.chain_pte_first, s.chain_pte_last, s.chain_pmd_first,
		s.chain_pmd_last, s.chain_order_hash,
		s.fault_pc, s.fault_esr, s.fault_far, s.last_control_pc, s.last_control_result,
		s.last_trial_result);
}

static ssize_t pts_retention_store(struct kobject *kobj, struct kobj_attribute *attr,
				  const char *buf, size_t count)
{
	struct pts_retention_status next = { .state = "preparing", .local_pressure = 1 };
	unsigned long flags;
	char command[16] = {}, extra;
	int fields, ret = 0;

	mutex_lock(&pts_retention_cmd_lock);
	if (sysfs_streq(buf, "stop")) {
		WRITE_ONCE(pts_retention_stop, true);
		goto out;
	}
	spin_lock_irqsave(&pts_retention_lock, flags);
	if (!strcmp(pts_retention.state, "preparing") ||
	    !strcmp(pts_retention.state, "controls") || !strcmp(pts_retention.state, "running"))
		ret = -EBUSY;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	if (ret)
		goto out;
	fields = sscanf(buf, "%15s", command);
	if (fields != 1) {
		ret = -EINVAL;
		goto out;
	}
	if (!strcmp(command, "controls_mixed")) {
		next.mode = "controls";
		fields = sscanf(buf, "%15s %u %u %u %u %u %c", command,
			&next.cpu, &next.pages_4k, &next.pages_2m,
			&next.shuffle, &next.seed, &extra);
		if (fields != 6)
			ret = -EINVAL;
		next.pages = next.pages_4k + next.pages_2m;
		next.leaf_bytes = 0;
		next.seconds = 0;
	} else if (!strcmp(command, "run_mixed")) {
		next.mode = "run";
		fields = sscanf(buf, "%15s %u %u %u %u %u %u %u %c", command,
			&next.cpu, &next.seconds, &next.pages_4k,
			&next.pages_2m, &next.shuffle, &next.seed,
			&next.local_pressure, &extra);
		if (fields != 8 || !next.seconds || next.seconds > 7 * 86400)
			ret = -EINVAL;
		next.pages = next.pages_4k + next.pages_2m;
		next.leaf_bytes = 0;
	} else if (!strcmp(command, "controls")) {
		next.mode = "controls";
		fields = sscanf(buf, "%15s %u %u %u %u %u %c", command,
			&next.cpu, &next.pages, &next.shuffle, &next.seed, &next.leaf_bytes, &extra);
		if (fields == 5)
			next.leaf_bytes = PAGE_SIZE;
		else if (fields != 6)
			ret = -EINVAL;
		next.pages_4k = next.pages;
		next.seconds = 0;
	} else if (!strcmp(command, "run")) {
		next.mode = "run";
		fields = sscanf(buf, "%15s %u %u %u %u %u %u %u %c", command,
			&next.cpu, &next.seconds, &next.pages, &next.shuffle, &next.seed,
			&next.leaf_bytes, &next.local_pressure, &extra);
		if (fields == 6)
			next.leaf_bytes = PAGE_SIZE;
		else if (fields != 7 && fields != 8)
			ret = -EINVAL;
		if (!next.seconds || next.seconds > 7 * 86400)
			ret = -EINVAL;
		next.pages_4k = next.pages;
	} else {
		ret = -EINVAL;
	}
	if (ret || next.cpu >= nr_cpu_ids || !cpu_online(next.cpu) ||
	    next.shuffle > 1 || next.local_pressure > 1 ||
	    (next.pages_2m &&
	     (!next.local_pressure || !next.pages_4k || next.pages_4k > 2048 ||
	      next.pages_2m > 16 || next.leaf_bytes ||
	      next.pages != next.pages_4k + next.pages_2m)) ||
	    (next.local_pressure && !next.pages_2m &&
	     (!next.pages || next.pages > 2048 ||
	      (next.leaf_bytes != SZ_4K && next.leaf_bytes != SZ_2M))) ||
	    (!next.local_pressure && (strcmp(next.mode, "run") || next.pages ||
		 next.pages_4k || next.pages_2m || next.shuffle || next.leaf_bytes))) {
		ret = -EINVAL;
		goto out;
	}
	if (pts_retention_task) {
		/* Join previous exited thread before replacing its state. */
		kthread_stop(pts_retention_task);
		put_task_struct(pts_retention_task);
		pts_retention_task = NULL;
	}
	spin_lock_irqsave(&pts_retention_lock, flags);
	next.id = pts_retention.id + 1;
	pts_retention = next;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	WRITE_ONCE(pts_retention_stop, false);
	cpus_read_lock();
	if (!cpu_online(next.cpu)) {
		ret = -ENODEV;
	} else {
		pts_retention_task = kthread_create(pts_retention_worker, NULL, "pts_ret/%u", next.cpu);
		if (IS_ERR(pts_retention_task)) {
			ret = PTR_ERR(pts_retention_task);
			pts_retention_task = NULL;
		} else {
			get_task_struct(pts_retention_task);
			kthread_bind(pts_retention_task, next.cpu);
			wake_up_process(pts_retention_task);
		}
	}
	cpus_read_unlock();
	if (ret) {
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.last_error = ret;
		pts_retention.state = "error";
		spin_unlock_irqrestore(&pts_retention_lock, flags);
	}
 out:
	mutex_unlock(&pts_retention_cmd_lock);
	return ret ? ret : count;
}
static struct kobj_attribute pts_retention_attr = __ATTR(pts_retention, 0600,
	pts_retention_show, pts_retention_store);
#endif /* CONFIG_PTS_RETENTION_TEST */

/* --- sysfs trigger ------------------------------------------------- */
/* echo 1 > /sys/kernel/pts_test/pts_run_test */
static ssize_t pts_run_test_store(struct kobject *kobj,
				  struct kobj_attribute *attr, const char *buf,
				  size_t count)
{
	mutex_lock(&pts_test_lock);
	pts_run_test();
	mutex_unlock(&pts_test_lock);
	return count;
}

static struct kobj_attribute pts_run_test_attr = __ATTR_WO(pts_run_test);

/* echo N > /sys/kernel/pts_test/pts_overhead */
static ssize_t pts_overhead_store(struct kobject *kobj,
				  struct kobj_attribute *attr, const char *buf,
				  size_t count)
{
	struct pts_overhead_results results = { };
	unsigned int n;
	int ret;

	ret = kstrtouint(buf, 0, &n);
	if (ret)
		return ret;
	mutex_lock(&pts_test_lock);
	ret = measure_overhead(n, &results, NULL);
	if (!ret)
		print_overhead_summary(&results);
	mutex_unlock(&pts_test_lock);
	return ret ? ret : count;
}

static struct kobj_attribute pts_overhead_attr = __ATTR_WO(pts_overhead);

/* echo N > /sys/kernel/pts_test/pts_interrupt_overhead */
static ssize_t pts_interrupt_overhead_store(struct kobject *kobj,
					    struct kobj_attribute *attr,
					    const char *buf, size_t count)
{
	struct overhead_stats result = { };
	unsigned int n;
	int ret;

	ret = kstrtouint(buf, 0, &n);
	if (ret)
		return ret;
	mutex_lock(&pts_test_lock);
	ret = pts_interrupt_overhead(n, &result, NULL);
	if (!ret)
		print_overhead_stats("Interrupt prologue", &result);
	mutex_unlock(&pts_test_lock);
	return ret ? ret : count;
}

static struct kobj_attribute pts_interrupt_overhead_attr =
	__ATTR_WO(pts_interrupt_overhead);

/* echo N > /sys/kernel/pts_test/pts_call_overhead */
static ssize_t pts_call_overhead_store(struct kobject *kobj,
				       struct kobj_attribute *attr,
				       const char *buf, size_t count)
{
	struct overhead_stats result = { };
	unsigned int n;
	int ret;

	ret = kstrtouint(buf, 0, &n);
	if (ret)
		return ret;
	mutex_lock(&pts_test_lock);
	ret = pts_call_overhead(n, &result, NULL);
	if (!ret)
		print_overhead_stats("PTS call", &result);
	mutex_unlock(&pts_test_lock);
	return ret ? ret : count;
}

static struct kobj_attribute pts_call_overhead_attr =
	__ATTR_WO(pts_call_overhead);

/* echo N > /sys/kernel/pts_test/pts_primitives_overhead */
static ssize_t pts_primitives_overhead_store(struct kobject *kobj,
					     struct kobj_attribute *attr,
					     const char *buf, size_t count)
{
	struct overhead_stats result = { };
	unsigned int n;
	int ret;

	ret = kstrtouint(buf, 0, &n);
	if (ret)
		return ret;
	mutex_lock(&pts_test_lock);
	ret = primitives_test(n, &result, NULL);
	if (!ret)
		print_overhead_stats("TxSZ switch", &result);
	mutex_unlock(&pts_test_lock);
	return ret ? ret : count;
}

static struct kobj_attribute pts_primitives_overhead_attr =
	__ATTR_WO(pts_primitives_overhead);

/* echo N > /sys/kernel/pts_test/pts_ptbr_overhead */
static ssize_t pts_ptbr_overhead_store(struct kobject *kobj,
				       struct kobj_attribute *attr,
				       const char *buf, size_t count)
{
	struct pts_overhead_results results = { };
	unsigned int n;
	int ret;

	ret = kstrtouint(buf, 0, &n);
	if (ret)
		return ret;
	mutex_lock(&pts_test_lock);
	ret = pts_ptbr_overhead(n, &results, NULL);
	if (!ret) {
		print_overhead_stats("TTBR switch", &results.ttbr_switch);
		print_overhead_separator();
		print_overhead_stats("Validated PT switch",
				     &results.validated_pt_switch);
		print_overhead_stats("PT list add", &results.pt_list_add);
		print_overhead_stats("PT list free", &results.pt_list_free);
	}
	mutex_unlock(&pts_test_lock);
	return ret ? ret : count;
}

static struct kobj_attribute pts_ptbr_overhead_attr =
	__ATTR_WO(pts_ptbr_overhead);

/* echo N > /sys/kernel/pts_test/pts_instruction_scan_overhead */
static ssize_t pts_instruction_scan_overhead_store(struct kobject *kobj,
						 struct kobj_attribute *attr,
						 const char *buf, size_t count)
{
	struct pts_scan_results result = { };
	unsigned int n;
	int ret;

	ret = kstrtouint(buf, 0, &n);
	if (ret)
		return ret;
	if (!n || n > PTS_SCAN_MAX_SAMPLES)
		return -EINVAL;
	ret = mutex_lock_interruptible(&pts_test_lock);
	if (ret)
		return ret;
	ret = pts_instruction_scan_overhead(n, &result);
	if (!ret) {
		pts_last_scan = result;
		pr_info("PTS_TEST: Instruction scan: bytes=%u words=%zu "
			"samples=%u cpu=%u baseline=%llu cycles, "
			"implementation=opcode-prefilter policy=pts-critical-state, "
			"warm-cache NOP/no-hit, self-test passed\n",
			PTS_SCAN_BYTES, PTS_SCAN_WORDS,
			n, result.cpu, result.baseline);
		print_overhead_stats("Instruction scan 4K", &result.scan);
		pr_info("PTS_TEST: Instruction scan: p95 %llu | p99 %llu cycles\n",
			result.scan.p95, result.scan.p99);
	}
	mutex_unlock(&pts_test_lock);
	return ret ? ret : count;
}

static ssize_t pts_instruction_scan_overhead_show(struct kobject *kobj,
						struct kobj_attribute *attr,
						char *buf)
{
	const struct pts_scan_results *r = &pts_last_scan;
	ssize_t len;

	mutex_lock(&pts_test_lock);
	if (!r->scan.count)
		len = -ENODATA;
	else
		len = sysfs_emit(buf,
			"# bytes=%u words=%zu cpu=%u "
			"cache=warm fill=nop hits=0 selftest=passed\n"
			"# implementation=opcode-prefilter policy=pts-critical-state\n"
			"# unit=cpu_cycles baseline=%llu baseline_subtracted=1\n"
			"samples,min,median,average,p95,p99,max\n"
			"%u,%llu,%llu,%llu,%llu,%llu,%llu\n",
			PTS_SCAN_BYTES, PTS_SCAN_WORDS,
			r->cpu, r->baseline, r->scan.count, r->scan.min,
			r->scan.median, r->scan.average, r->scan.p95,
			r->scan.p99, r->scan.max);
	mutex_unlock(&pts_test_lock);
	return len;
}

static struct kobj_attribute pts_instruction_scan_overhead_attr =
	__ATTR(pts_instruction_scan_overhead, 0600,
	       pts_instruction_scan_overhead_show,
	       pts_instruction_scan_overhead_store);

/* echo N > /sys/kernel/pts_test/pts_page_map_overhead */
static ssize_t pts_page_map_overhead_store(struct kobject *kobj,
					 struct kobj_attribute *attr,
					 const char *buf, size_t count)
{
	struct pts_page_map_results result = { };
	u64 ratio, map_median, combined_median;
	unsigned int n, metric;
	int ret;

	ret = kstrtouint(buf, 0, &n);
	if (ret)
		return ret;
	if (!n || n > PTS_SCAN_MAX_SAMPLES)
		return -EINVAL;
	ret = mutex_lock_interruptible(&pts_test_lock);
	if (ret)
		return ret;
	ret = pts_page_map_overhead(n, &result);
	if (!ret) {
		pts_last_page_map = result;
		pr_info("PTS_TEST: 4K page map: samples=%u cpu=%u baseline=%llu "
			"cycles monitor=%u, preallocated inactive PT, self-test passed\n",
			n, result.cpu, result.baseline, result.monitor);
		for (metric = 0; metric < PTS_MAP_METRICS; metric++)
			print_overhead_stats(pts_page_map_names[metric],
					     &result.stats[metric]);
		map_median = result.stats[PTS_MAP_INSERT].median;
		combined_median = result.stats[PTS_MAP_SCAN_INSERT].median;
		if (map_median) {
			ratio = div64_u64(combined_median * 1000, map_median);
			pr_info("PTS_TEST: scan+map / map median: %llu.%03llux "
				"(%lld extra cycles)\n", ratio / 1000, ratio % 1000,
				(s64)combined_median - (s64)map_median);
		}
	}
	mutex_unlock(&pts_test_lock);
	return ret ? ret : count;
}

static ssize_t pts_page_map_overhead_show(struct kobject *kobj,
					struct kobj_attribute *attr, char *buf)
{
	const struct pts_page_map_results *r = &pts_last_page_map;
	const struct overhead_stats *s;
	u64 map_median, combined_median, ratio;
	unsigned int metric;
	ssize_t len;

	mutex_lock(&pts_test_lock);
	if (!r->stats[PTS_MAP_SCAN].count) {
		len = -ENODATA;
		goto out;
	}
	len = sysfs_emit(buf,
		"# bytes=%u cpu=%u unit=cpu_cycles baseline=%llu "
		"baseline_subtracted=1 monitor=%u\n"
		"# implementation=opcode-prefilter policy=pts-critical-state "
		"cache=warm fill=nop "
		"table_path=preallocated root=inactive allocation=excluded tlbi=none\n"
		"# mapping=checked_walk+set_pte selftest=passed\n",
		PTS_SCAN_BYTES, r->cpu, r->baseline, r->monitor);
	map_median = r->stats[PTS_MAP_INSERT].median;
	combined_median = r->stats[PTS_MAP_SCAN_INSERT].median;
	if (map_median) {
		ratio = div64_u64(combined_median * 1000, map_median);
		len += sysfs_emit_at(buf, len,
			"# scan_map_over_map=%llu.%03llu extra_median_cycles=%lld\n",
			ratio / 1000, ratio % 1000,
			(s64)combined_median - (s64)map_median);
	}
	len += sysfs_emit_at(buf, len,
		"metric,samples,min,median,average,p95,p99,max\n");
	for (metric = 0; metric < PTS_MAP_METRICS; metric++) {
		s = &r->stats[metric];
		len += sysfs_emit_at(buf, len, "%s,%u,%llu,%llu,%llu,%llu,%llu,%llu\n",
			pts_page_map_names[metric], s->count, s->min, s->median,
			s->average, s->p95, s->p99, s->max);
	}
out:
	mutex_unlock(&pts_test_lock);
	return len;
}

static struct kobj_attribute pts_page_map_overhead_attr =
	__ATTR(pts_page_map_overhead, 0600, pts_page_map_overhead_show,
	       pts_page_map_overhead_store);

static int parse_blocks_config(const char *buf, struct pts_blocks *blocks)
{
	u32 values[] = { 65000, 1000 };
	char *input, *cursor, *token;
	unsigned int nr = 0;
	int ret;

	input = kstrdup(buf, GFP_KERNEL);
	if (!input)
		return -ENOMEM;
	cursor = input;
	while ((token = strsep(&cursor, " \t\n")) != NULL) {
		if (!*token)
			continue;
		if (nr == ARRAY_SIZE(values)) {
			ret = -EINVAL;
			goto out;
		}
		ret = kstrtou32(token, 0, &values[nr++]);
		if (ret)
			goto out;
	}

	ret = -EINVAL;
	if (!nr || !values[0] || values[0] > PTS_BLOCK_MAX_SAMPLES ||
	    !values[1] || values[1] > PTS_BLOCK_MAX_SAMPLES)
		goto out;
	blocks->nr_blocks = DIV_ROUND_UP(values[0], values[1]);
	if (blocks->nr_blocks > PTS_BLOCK_MAX_GROUPS)
		goto out;
	blocks->samples = values[0];
	blocks->block_size = values[1];
	ret = 0;
out:
	kfree(input);
	return ret;
}

static void format_blocks_csv(struct seq_buf *seq,
			      const struct pts_blocks *blocks, u64 baseline)
{
	const struct pts_block_stats *stats;
	unsigned int metric, block, first;

	seq_buf_printf(seq, "# samples=%u block_size=%u baseline=%llu\n",
		       blocks->samples, blocks->block_size, baseline);
	seq_buf_printf(seq, "# status=%s ptbr_completed=%u\n",
		       blocks->enospc_attempt ? "ENOSPC" : "complete",
		       blocks->ptbr_completed);
	if (blocks->enospc_attempt) {
		seq_buf_printf(seq,
			       "# enospc_attempt=%u enospc_raw_cycles=%llu\n",
			       blocks->enospc_attempt, blocks->enospc_raw_cycles);
		seq_buf_printf(seq, "# enospc_cycles=%llu\n", blocks->enospc_cycles);
	}
	seq_buf_printf(seq, "metric,first,last,count,min,max,median,average,sample_stdev_cycles\n");
	for (metric = 0; metric < PTS_BLOCK_METRICS; metric++) {
		for (block = 0; block < blocks->nr_blocks; block++) {
			stats = &blocks->stats[metric * blocks->nr_blocks + block];
			if (!stats->count)
				continue;
			first = block * blocks->block_size + 1;
			seq_buf_printf(seq, "%s,%u,%u,%u,%llu,%llu,%llu,%llu,",
				       pts_block_names[metric], first,
				       first + stats->count - 1, stats->count,
				       stats->min, stats->max, stats->median,
				       stats->average);
			if (stats->stdev != PTS_STDEV_UNAVAILABLE)
				seq_buf_printf(seq, "%llu", stats->stdev);
			seq_buf_putc(seq, '\n');
		}
	}
}

#ifdef CONFIG_PTS
static void format_ptbr_csv(struct seq_buf *seq, const struct pts_blocks *blocks,
			    enum pts_ptbr_op op, u64 baseline)
{
	const struct pts_ptbr_trace *trace = &blocks->ptbr[op];
	unsigned int i;

	seq_buf_printf(seq,
		       "# allocator=%s timer=PMCCNTR_EL0 unit=cpu_cycles cpu=%u requested=%u block_size=%u baseline=%llu",
		       pts_ptbr_uses_linear_search() ? "linear" : "freelist",
		       blocks->ptbr_cpu, blocks->samples, blocks->block_size, baseline);
	if (op == PTS_PTBR_FREE)
		seq_buf_printf(seq, " metric=pt_list_free completed=%u", trace->count);
	seq_buf_putc(seq, '\n');
	seq_buf_printf(seq, "attempt,result,index,used_before,capacity,raw_cycles,cycles\n");
	for (i = 0; i < trace->count; i++) {
		const struct pts_ptbr_sample *sample = &trace->samples[i];
		const char *result = "success";

		if (sample->index < 0)
			result = "enospc";
		else if (op == PTS_PTBR_ADD && sample->used + 1 == sample->capacity)
			result = "filled";
		seq_buf_printf(seq, "%u,%s,%lld,%u,%u,%llu,%llu\n", i + 1,
			       result, sample->index, sample->used, sample->capacity,
			       sample->raw_cycles,
			       subtract_baseline_overhead(sample->raw_cycles, baseline));
	}
}
#endif

/* echo 'N [BLOCK_SIZE]' > /sys/kernel/pts_test/pts_overhead_blocks */
static ssize_t pts_overhead_blocks_store(struct kobject *kobj,
					struct kobj_attribute *attr,
					const char *buf, size_t count)
{
	struct pts_overhead_results results = { };
	struct pts_blocks blocks = { };
	struct seq_buf seq;
	char *csv = NULL;
#ifdef CONFIG_PTS
	struct seq_buf ptbr_seq[PTS_PTBR_OPS];
	char *ptbr_csv[PTS_PTBR_OPS] = { };
	size_t ptbr_csv_size;
	unsigned int op;
#endif
	size_t csv_size;
	int ret;

	ret = parse_blocks_config(buf, &blocks);
	if (ret)
		return ret;
	blocks.stats = kvcalloc(blocks.nr_blocks * PTS_BLOCK_METRICS,
				 sizeof(*blocks.stats), GFP_KERNEL);
	/* At most 160 bytes per row, including full-width u64 statistics. */
	csv_size = 512 + blocks.nr_blocks * PTS_BLOCK_METRICS * 160;
	csv = kvzalloc(csv_size, GFP_KERNEL);
	if (!blocks.stats || !csv) {
		ret = -ENOMEM;
		goto out;
	}
#ifdef CONFIG_PTS
	/* At most 96 bytes per attempt, including u64 cycle counts. */
	ptbr_csv_size = 512 + blocks.samples * 96;
	for (op = 0; op < PTS_PTBR_OPS; op++) {
		blocks.ptbr[op].samples = kvcalloc(blocks.samples,
						  sizeof(*blocks.ptbr[op].samples), GFP_KERNEL);
		ptbr_csv[op] = kvzalloc(ptbr_csv_size, GFP_KERNEL);
		if (!blocks.ptbr[op].samples || !ptbr_csv[op]) {
			ret = -ENOMEM;
			goto out;
		}
	}
#endif

	ret = mutex_lock_interruptible(&pts_test_lock);
	if (ret)
		goto out;
	ret = measure_overhead(blocks.samples, &results, &blocks);
	if (!ret) {
		seq_buf_init(&seq, csv, csv_size);
		format_blocks_csv(&seq, &blocks, base_median);
		if (seq_buf_has_overflowed(&seq))
			ret = -EOVERFLOW;
	}
#ifdef CONFIG_PTS
	for (op = 0; !ret && op < PTS_PTBR_OPS; op++) {
		seq_buf_init(&ptbr_seq[op], ptbr_csv[op], ptbr_csv_size);
		format_ptbr_csv(&ptbr_seq[op], &blocks, op, base_median);
		if (seq_buf_has_overflowed(&ptbr_seq[op]))
			ret = -EOVERFLOW;
	}
#endif
	if (!ret) {
		kvfree(pts_last_blocks_csv.data);
		pts_last_blocks_csv.data = csv;
		pts_last_blocks_csv.len = seq_buf_used(&seq);
		csv = NULL;
#ifdef CONFIG_PTS
		for (op = 0; op < PTS_PTBR_OPS; op++) {
			kvfree(pts_last_ptbr_csv[op].data);
			pts_last_ptbr_csv[op].data = ptbr_csv[op];
			pts_last_ptbr_csv[op].len = seq_buf_used(&ptbr_seq[op]);
			ptbr_csv[op] = NULL;
		}
#endif
		if (!++pts_blocks_generation)
			pts_blocks_generation = 1;
	}
	mutex_unlock(&pts_test_lock);
out:
	kvfree(csv);
	kvfree(blocks.stats);
#ifdef CONFIG_PTS
	for (op = 0; op < PTS_PTBR_OPS; op++) {
		kvfree(ptbr_csv[op]);
		kvfree(blocks.ptbr[op].samples);
	}
#endif
	return ret ? ret : count;
}

/* Binary sysfs reads allow each snapshot to exceed a single page. */
static ssize_t pts_csv_read(struct file *file, struct kobject *kobj,
			    struct bin_attribute *attr, char *buf, loff_t off,
			    size_t count)
{
	const struct pts_csv_snapshot *snapshot = attr->private;
	ssize_t ret;

	if (off < 0)
		return -EINVAL;
	mutex_lock(&pts_test_lock);
	if (!snapshot->data) {
		ret = -ENODATA;
	} else if (off && file->f_version &&
		   file->f_version != pts_blocks_generation) {
		/* A new measurement must not splice into a multi-page read. */
		ret = -EAGAIN;
	} else {
		file->f_version = pts_blocks_generation;
		if (off >= snapshot->len) {
			ret = 0;
		} else {
			count = min_t(size_t, count, snapshot->len - off);
			memcpy(buf, snapshot->data + off, count);
			ret = count;
		}
	}
	mutex_unlock(&pts_test_lock);
	return ret;
}

static struct kobj_attribute pts_overhead_blocks_attr =
	__ATTR_WO(pts_overhead_blocks);

static struct bin_attribute pts_overhead_blocks_csv_attr = {
	.attr = { .name = "pts_overhead_blocks_csv", .mode = 0400 },
	.private = &pts_last_blocks_csv,
	.read = pts_csv_read,
};

#ifdef CONFIG_PTS
static struct bin_attribute pts_ptbr_add_samples_csv_attr = {
	.attr = { .name = "pts_ptbr_add_samples_csv", .mode = 0400 },
	.private = &pts_last_ptbr_csv[PTS_PTBR_ADD],
	.read = pts_csv_read,
};

static struct bin_attribute pts_ptbr_free_samples_csv_attr = {
	.attr = { .name = "pts_ptbr_free_samples_csv", .mode = 0400 },
	.private = &pts_last_ptbr_csv[PTS_PTBR_FREE],
	.read = pts_csv_read,
};
#endif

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
	ret = sysfs_create_file(pts_test_kobj,
				&pts_interrupt_overhead_attr.attr);
	if (ret)
		goto err;
	ret = sysfs_create_file(pts_test_kobj, &pts_call_overhead_attr.attr);
	if (ret)
		goto err;
	ret = sysfs_create_file(pts_test_kobj,
				&pts_primitives_overhead_attr.attr);
	if (ret)
		goto err;
	ret = sysfs_create_file(pts_test_kobj, &pts_ptbr_overhead_attr.attr);
	if (ret)
		goto err;
	ret = sysfs_create_file(pts_test_kobj, &pts_overhead_blocks_attr.attr);
	if (ret)
		goto err;
	ret = sysfs_create_bin_file(pts_test_kobj, &pts_overhead_blocks_csv_attr);
	if (ret)
		goto err;
#ifdef CONFIG_PTS
	ret = sysfs_create_bin_file(pts_test_kobj, &pts_ptbr_add_samples_csv_attr);
	if (ret)
		goto err;
	ret = sysfs_create_bin_file(pts_test_kobj, &pts_ptbr_free_samples_csv_attr);
	if (ret)
		goto err;
#endif
	ret = sysfs_create_file(pts_test_kobj,
				&pts_instruction_scan_overhead_attr.attr);
	if (ret)
		goto err;
	ret = sysfs_create_file(pts_test_kobj, &pts_page_map_overhead_attr.attr);
	if (ret)
		goto err;

#ifdef CONFIG_PTS_RETENTION_TEST
	ret = sysfs_create_file(pts_test_kobj, &pts_retention_attr.attr);
	if (ret)
		goto err;
#endif
	return 0;
err:
	kobject_put(pts_test_kobj);
	return ret;
}
late_initcall(pts_test_sysfs_init);
