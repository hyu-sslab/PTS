// SPDX-License-Identifier: GPL-2.0-only
#define pr_fmt(fmt) "PTS_PTBR_SELFTEST: " fmt

#include <linux/bitmap.h>
#include <linux/completion.h>
#include <linux/cpu.h>
#include <linux/init.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/slab.h>

#include <asm/pgtable.h>
#include <asm/pts.h>
#include <asm/sysreg.h>

#define PTBR_TEST_WORKERS	4
#define PTBR_TEST_WORKER_ADDS	64

static bool ptbr_selftest_enabled __ro_after_init;

static int __init ptbr_selftest_setup(char *value)
{
	return value ? kstrtobool(value, &ptbr_selftest_enabled) : -EINVAL;
}
early_param("pts.ptbr_selftest", ptbr_selftest_setup);

static bool ptbr_test_can_access(unsigned long addr, bool write)
{
	unsigned long flags;
	u64 saved_par, par;

	local_irq_save(flags);
	saved_par = read_sysreg_par();
	if (write)
		asm volatile("at s1e1w, %0" : : "r" (addr));
	else
		asm volatile("at s1e1r, %0" : : "r" (addr));
	isb();
	par = read_sysreg_par();
	write_sysreg(saved_par, par_el1);
	local_irq_restore(flags);
	return !(par & SYS_PAR_EL1_F);
}

static long ptbr_test_monitor_access(unsigned long first, unsigned long end)
{
	unsigned long addr;

	for (addr = first; addr < end; addr += PAGE_SIZE) {
		pte_t *ptep = lookup_pte(pts_monitor_pgd, addr);
		pte_t pte;

		if (!ptep)
			return -EFAULT;
		pte = READ_ONCE(*ptep);
		if (!pte_valid(pte) || !pte_write(pte) ||
		    (pte_val(pte) & (PTE_PXN | PTE_UXN)) != (PTE_PXN | PTE_UXN) ||
		    !ptbr_test_can_access(addr, true))
			return -EACCES;
	}
	return 0;
}

static bool ptbr_test_protection(void)
{
	unsigned long head = (unsigned long)pts_ttbr_free_head;
	unsigned long next = (unsigned long)pts_ttbr_next_free;
	unsigned long first = min(head, next) & PAGE_MASK;
	unsigned long end = PAGE_ALIGN(max(head + sizeof(pts_ttbr_free_head),
					   next + sizeof(pts_ttbr_next_free)));
	unsigned long addr, alias;
	long ret;

	if (first < (unsigned long)_tlb_resident_data ||
	    end > (unsigned long)_tlb_resident_data_end) {
		pr_err("free-list metadata lies outside the monitor data mapping\n");
		return false;
	}
	for (addr = first; addr < end; addr += PAGE_SIZE) {
		alias = (unsigned long)lm_alias(addr);
		if (!ptbr_test_can_access(addr, false) || ptbr_test_can_access(addr, true) ||
		    !ptbr_test_can_access(alias, false) || ptbr_test_can_access(alias, true)) {
			pr_err("kernel image or linear mapping has wrong permissions at metadata page %lu\n",
			       (addr - first) >> PAGE_SHIFT);
			return false;
		}
	}
	ret = pts_call_common(monitor_pgd_index, (void (*)(void))ptbr_test_monitor_access,
			      (unsigned long []) { first, end }, 2, NULL);
	if (ret) {
		pr_err("monitor data mapping is not writable and NX: %ld\n", ret);
		return false;
	}
	pr_info("metadata mapping pass (%lu pages host+linear read-only, monitor writable NX)\n",
		(end - first) >> PAGE_SHIFT);
	return true;
}

static bool ptbr_test_matches(u64 index, u64 ttbr, bool private)
{
	if (private)
		ttbr = (ttbr & ~TTBR_ASID_MASK) | ((u64)pts_asid_for_index(index) << 48);
	return ptbr_get_entry(index) == ttbr;
}

static bool ptbr_test_release(unsigned long *owned)
{
	unsigned long index;
	bool ok = true;

	for_each_set_bit(index, owned, PTS_TTBR_NR_ENTRIES) {
		if (ptbr_free_entry(index, false) || ptbr_get_entry(index)) {
			pr_err("slot %lu was not released\n", index);
			ok = false;
		}
		cond_resched();
	}
	return ok;
}

static bool ptbr_test_pool(const u64 *ttbr, bool private, bool *retain_pages)
{
	const char *name = private ? "private" : "ordinary";
	unsigned int first = private ? PTS_TTBR_FIRST_DYNAMIC : ALIGN(pts_asid_slots, 64);
	unsigned int end = private ? pts_asid_slots : PTS_TTBR_NR_ENTRIES;
	unsigned int occupied = 0, available, i;
	const char *step = "initial occupancy";
	unsigned long *owned;
	u64 holes[4], index = PTS_INVALID_INDEX;
	bool passed = false;

	owned = bitmap_zalloc(PTS_TTBR_NR_ENTRIES, GFP_KERNEL);
	if (!owned) {
		pr_err("pool=%s cannot allocate verification bitmap\n", name);
		return false;
	}
	for (i = first; i < end; i++)
		if (ptbr_get_entry(i))
			occupied++;
	available = end - first - occupied;
	if (available < 8)
		goto out;

	step = "fill and read getters";
	for (i = 0; i < available; i++) {
		index = ptbr_add_entry(ttbr[0], false, private);
		if (index == PTS_INVALID_INDEX)
			goto out;
		if (index < first || index >= end) {
			*retain_pages = true;
			goto out;
		}
		if (test_and_set_bit(index, owned) || !ptbr_test_matches(index, ttbr[0], private))
			goto out;
		cond_resched();
	}

	step = "full pool failure";
	for (i = 0; i < 2; i++) {
		index = ptbr_add_entry(ttbr[0], false, private);
		if (index != PTS_INVALID_INDEX) {
			*retain_pages = true;
			goto out;
		}
	}

	/* Release disjoint slots in an order that crosses occupied stretches. */
	holes[0] = find_nth_bit(owned, PTS_TTBR_NR_ENTRIES, available / 2);
	holes[1] = find_nth_bit(owned, PTS_TTBR_NR_ENTRIES, available / 4);
	holes[2] = find_nth_bit(owned, PTS_TTBR_NR_ENTRIES, 3 * available / 4);
	holes[3] = find_nth_bit(owned, PTS_TTBR_NR_ENTRIES, available / 8);
	step = "scrambled returns";
	for (i = 0; i < ARRAY_SIZE(holes); i++) {
		index = holes[i];
		if (ptbr_free_entry(index, false))
			goto out;
		clear_bit(index, owned);
		if (ptbr_get_entry(index)) {
			*retain_pages = true;
			goto out;
		}
	}

	step = "duplicate return";
	index = holes[1];
	if (!ptbr_free_entry(index, false))
		goto out;

	step = "reuse after exhaustion and read replacement getters";
	for (i = 0; i < ARRAY_SIZE(holes); i++) {
		unsigned int j;

		index = ptbr_add_entry(ttbr[1], false, private);
		if (index == PTS_INVALID_INDEX)
			goto out;
		if (index < first || index >= end) {
			*retain_pages = true;
			goto out;
		}
		for (j = 0; j < ARRAY_SIZE(holes); j++)
			if (index == holes[j])
				break;
		if (test_and_set_bit(index, owned) || j == ARRAY_SIZE(holes) ||
		    !ptbr_test_matches(index, ttbr[1], private))
			goto out;
	}

	step = "full pool after reuse";
	index = ptbr_add_entry(ttbr[1], false, private);
	if (index != PTS_INVALID_INDEX) {
		*retain_pages = true;
		goto out;
	}
	passed = true;
out:
	if (!passed)
		pr_err("pool=%s step=%s index=%llu failed\n", name, step, index);
	if (!ptbr_test_release(owned)) {
		*retain_pages = true;
		passed = false;
	}
	bitmap_free(owned);
	if (passed)
		pr_info("pool=%s capacity=%u occupied=%u filled=%u exhaustion/failure-recovery/reuse/getters/double-free pass\n",
			name, end - first, occupied, available);
	return passed;
}

struct ptbr_test_worker {
	struct completion *start;
	struct completion ready;
	struct completion done;
	u64 ttbr;
	u64 indices[PTBR_TEST_WORKER_ADDS];
	unsigned int count;
};

static int ptbr_test_worker(void *data)
{
	struct ptbr_test_worker *worker = data;
	unsigned int i;
	u64 index;

	complete(&worker->ready);
	wait_for_completion(worker->start);
	for (i = 0; i < ARRAY_SIZE(worker->indices); i++) {
		index = ptbr_add_entry(worker->ttbr, false, false);
		if (index == PTS_INVALID_INDEX)
			break;
		worker->indices[worker->count++] = index;
	}
	complete(&worker->done);
	return 0;
}

static bool ptbr_test_parallel(const u64 *ttbr, bool *retain_pages)
{
	DECLARE_COMPLETION_ONSTACK(start);
	struct ptbr_test_worker *workers, *worker;
	unsigned int count = 0, i, j;
	unsigned long *owned;
	struct task_struct *task;
	bool passed = false;
	int cpu;

	workers = kcalloc(PTBR_TEST_WORKERS, sizeof(*workers), GFP_KERNEL);
	owned = bitmap_zalloc(PTS_TTBR_NR_ENTRIES, GFP_KERNEL);
	if (!workers || !owned)
		goto out;

	cpus_read_lock();
	for_each_online_cpu(cpu) {
		worker = &workers[count];
		worker->start = &start;
		worker->ttbr = ttbr[count % 2];
		init_completion(&worker->ready);
		init_completion(&worker->done);
		task = kthread_run_on_cpu(ptbr_test_worker, worker, cpu, "pts-ptbr/%u");
		if (IS_ERR(task))
			break;
		if (++count == PTBR_TEST_WORKERS)
			break;
	}
	for (i = 0; i < count; i++)
		wait_for_completion(&workers[i].ready);
	complete_all(&start);

	passed = count == min_t(unsigned int, num_online_cpus(), PTBR_TEST_WORKERS);
	for (i = 0; i < count; i++) {
		worker = &workers[i];
		wait_for_completion(&worker->done);
		if (worker->count != PTBR_TEST_WORKER_ADDS)
			passed = false;
		for (j = 0; j < worker->count; j++) {
			u64 index = worker->indices[j];

			if (index < ALIGN(pts_asid_slots, 64) || index >= PTS_TTBR_NR_ENTRIES) {
				*retain_pages = true;
				passed = false;
				continue;
			}
			if (test_and_set_bit(index, owned) ||
			    !ptbr_test_matches(index, worker->ttbr, false))
				passed = false;
		}
	}
	cpus_read_unlock();
	if (!ptbr_test_release(owned)) {
		*retain_pages = true;
		passed = false;
	}
out:
	bitmap_free(owned);
	kfree(workers);
	if (!passed)
		pr_err("parallel allocation failed with %u workers\n", count);
	else if (count < 2)
		pr_info("parallel allocation skipped (one online CPU)\n");
	else
		pr_info("parallel allocation pass (workers=%u, unique=%u)\n",
			count, count * PTBR_TEST_WORKER_ADDS);
	return passed;
}

static bool ptbr_test_reserved(void)
{
	unsigned int i;

	for (i = 0; i < PTS_TTBR_FIRST_DYNAMIC; i++)
		if (!ptbr_free_entry(i, false)) {
			pr_err("fixed index %u was released\n", i);
			return false;
		}
	if (!ptbr_free_entry(monitor_pgd_index, false)) {
		pr_err("monitor slot was released\n");
		return false;
	}
	pr_info("fixed and monitor slots reject free\n");
	return true;
}

static bool ptbr_test_synchronized(u64 ttbr, bool *retain_pages)
{
	u64 index = ptbr_add_entry(ttbr, true, true);
	bool matches;

	if (index == PTS_INVALID_INDEX) {
		pr_err("synchronized registration failed\n");
		return false;
	}
	if (!pts_is_private_index(index) || index == monitor_pgd_index) {
		*retain_pages = true;
		pr_err("synchronized registration returned an invalid private index\n");
		return false;
	}
	matches = ptbr_test_matches(index, ttbr, true);
	if (ptbr_free_entry(index, true) || ptbr_get_entry(index)) {
		*retain_pages = true;
		pr_err("synchronized slot release failed\n");
		return false;
	}
	if (!matches) {
		pr_err("synchronized registration getter mismatch\n");
		return false;
	}
	pr_info("synchronized private add/free pass\n");
	return true;
}

void pts_ptbr_selftest_run(void)
{
	unsigned long pgd[2];
	bool passed = false, retain_pages = false;
	u64 ttbr[2];
	unsigned int i;

	if (!IS_ENABLED(CONFIG_PTS) || !ptbr_selftest_enabled)
		return;
	if (!READ_ONCE(pts_monitor_pgd_ready)) {
		pr_err("FAIL: monitor is not ready\n");
		return;
	}

	pgd[0] = get_zeroed_page(GFP_KERNEL);
	pgd[1] = get_zeroed_page(GFP_KERNEL);
	if (!pgd[0] || !pgd[1]) {
		pr_err("cannot allocate verification page tables\n");
		goto out;
	}
	for (i = 0; i < ARRAY_SIZE(pgd); i++)
		ttbr[i] = phys_to_ttbr(virt_to_phys((void *)pgd[i]));

	passed = ptbr_test_protection() &&
		 ptbr_test_pool(ttbr, false, &retain_pages) &&
		 ptbr_test_pool(ttbr, true, &retain_pages) &&
		 ptbr_test_synchronized(ttbr[0], &retain_pages) &&
		 ptbr_test_parallel(ttbr, &retain_pages) &&
		 ptbr_test_reserved();
out:
	if (!retain_pages) {
		for (i = 0; i < ARRAY_SIZE(pgd); i++)
			if (pgd[i])
				free_page(pgd[i]);
	} else {
		pr_err("retaining PGDs because live slots may still refer to them\n");
	}
	if (passed)
		pr_info("PASS\n");
	else
		pr_err("FAIL\n");
}
