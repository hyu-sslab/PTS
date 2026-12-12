// SPDX-License-Identifier: GPL-2.0-only
#include <linux/init.h>
#include <linux/kobject.h>
#include <linux/mm.h>
#include <linux/perf_event.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/sysfs.h>
#include <asm/mem_encrypt.h>
#include <asm/msr.h>
#include <asm/processor-flags.h>
#include <asm/pts.h>
#include <asm/special_insns.h>

#include "pts_measurement.h"
#include "pts_stats.h"

#define PTS_MAX_OVERHEAD_SAMPLES 78000
#define PTS_MSR_IA32_PKRS 0x6e1

extern void empty_stub(void);

struct pts_overhead_stats {
	u64 min, max, median, average, p95, p99, stdev;
};

static int cmp_cycles(const void *left, const void *right)
{
	u64 a = *(const u64 *)left;
	u64 b = *(const u64 *)right;

	return (a > b) - (a < b);
}

static void pts_summarize(u64 *samples, u32 n, struct pts_overhead_stats *stats)
{
	sort(samples, n, sizeof(*samples), cmp_cycles, NULL);
	stats->min = samples[0];
	stats->max = samples[n - 1];
	stats->median = samples[(n - 1) / 2];
	stats->median += (samples[n / 2] - stats->median) / 2;
	stats->p95 = samples[95ULL * (n - 1) / 100];
	stats->p99 = samples[99ULL * (n - 1) / 100];
	pts_mean_and_stdev(samples, n, &stats->average, &stats->stdev);
}

static void pts_report_deviation(const char *name, const struct pts_overhead_stats *stats,
				 u32 n)
{
	if (stats->stdev != PTS_STDEV_UNAVAILABLE)
		pr_info("PTS_TEST: %s sample stdev: %llu cycles (n=%u)\n",
			name, stats->stdev, n);
}

static void pts_report_overhead(const char *name, u64 *samples, u32 n)
{
	struct pts_overhead_stats stats;

	pts_summarize(samples, n, &stats);
	pr_info("PTS_TEST: %s: aver %llu, min %llu, max %llu, med %llu, p95 %llu, p99 %llu cycles\n",
		name, stats.average, stats.min, stats.max, stats.median,
		stats.p95, stats.p99);
	pts_report_deviation(name, &stats, n);
}

static __always_inline u64 pts_end_delta(const struct pts_cycle_counter *counter, u64 start)
{
	return (pts_cycles_end(counter) - start) & counter->mask;
}

static int pts_interrupt_overhead(u32 n, struct pts_cycle_counter *counter)
{
	struct pts_overhead_stats base, stub;
	u64 *samples, start;
	unsigned long flags, sink = 0;
	unsigned long ip = (unsigned long)cr3_critical_start;
	u32 i;
	int ret;

	samples = kvmalloc_array(n, sizeof(*samples), GFP_KERNEL);
	if (!samples)
		return -ENOMEM;

	local_irq_save(flags);
	ret = pts_cycle_counter_refresh(counter);
	if (!ret)
		for (i = 0; i < n; i++) {
			start = pts_cycles_start(counter);
			empty_stub();
			samples[i] = pts_end_delta(counter, start);
		}
	local_irq_restore(flags);
	if (ret)
		goto out;
	pts_summarize(samples, n, &base);

	local_irq_save(flags);
	ret = pts_cycle_counter_refresh(counter);
	if (!ret)
		for (i = 0; i < n; i++) {
			start = pts_cycles_start(counter);
			sink ^= exception_stub(ip);
			samples[i] = pts_end_delta(counter, start);
		}
	local_irq_restore(flags);
	if (ret)
		goto out;
	pts_summarize(samples, n, &stub);

	pr_info("PTS TEST: stub sink %lx\n", sink);
	pr_info("PTS_TEST: Base (empty_stub)        : avg %llu, med %llu, p95 %llu, p99 %llu cycles (min %llu max %llu)\n",
		base.average, base.median, base.p95, base.p99, base.min, base.max);
	pr_info("PTS_TEST: Stub (exception_stub)    : avg %llu, med %llu, p95 %llu, p99 %llu cycles (min %llu max %llu)\n",
		stub.average, stub.median, stub.p95, stub.p99, stub.min, stub.max);
	pr_info("PTS_TEST: Extra stub overhead (med): %lld cycles\n",
		(s64)stub.median - (s64)base.median);
	pts_report_deviation("Base (empty_stub)", &base, n);
	pts_report_deviation("Stub (exception_stub)", &stub, n);
out:
	kvfree(samples);
	return ret;
}

static noinline void dummy_fn(void)
{
	asm volatile("" ::: "memory");
}

static int pts_call_overhead(u32 n, struct pts_cycle_counter *counter)
{
	u64 *samples, start;
	unsigned long flags;
	void *monitor_sp;
	u32 i;
	int ret;

	if (!READ_ONCE(pts_monitor_pgd_ready))
		return -ENODEV;

	samples = kvmalloc_array(n, sizeof(*samples), GFP_KERNEL);
	if (!samples)
		return -ENOMEM;

	local_irq_save(flags);
	monitor_sp = this_cpu_read(pts_monitor_sp);
	if (!monitor_sp || current->thread.kpgd_index == monitor_pgd_index) {
		local_irq_restore(flags);
		ret = -EBUSY;
		goto out;
	}
	ret = pts_cycle_counter_refresh(counter);
	if (!ret)
		for (i = 0; i < n; i++) {
			start = pts_cycles_start(counter);
			dummy_fn();
			samples[i] = pts_end_delta(counter, start);
		}
	local_irq_restore(flags);
	if (ret)
		goto out;
	pts_report_overhead("Dummy function overhead", samples, n);

	local_irq_save(flags);
	ret = pts_cycle_counter_refresh(counter);
	if (!ret)
		for (i = 0; i < n; i++) {
			start = pts_cycles_start(counter);
			pts_call_common(monitor_pgd_index, dummy_fn, NULL, 0, monitor_sp);
			samples[i] = pts_end_delta(counter, start);
		}
	local_irq_restore(flags);
	if (!ret)
		pts_report_overhead("PTS call overhead", samples, n);
out:
	kvfree(samples);
	return ret;
}

static int primitives_test(u32 n, struct pts_cycle_counter *counter)
{
	u64 *samples, start, pkrs;
	unsigned long flags, cr3;
	u32 i;
	int ret;

	samples = kvmalloc_array(n, sizeof(*samples), GFP_KERNEL);
	if (!samples)
		return -ENOMEM;

	local_irq_save(flags);
	cr3 = __read_cr3();
	ret = pts_cycle_counter_refresh(counter);
	if (!ret)
		for (i = 0; i < n; i++) {
			start = pts_cycles_start(counter);
			native_write_cr3(cr3);
			samples[i] = pts_end_delta(counter, start);
		}
	local_irq_restore(flags);
	if (ret)
		goto out;
	pts_report_overhead("CR3 write overhead", samples, n);

	/* Measure writing back the existing value on CPUs that support PKRS. */
	local_irq_save(flags);
	if (rdmsrl_safe(PTS_MSR_IA32_PKRS, &pkrs) ||
	    wrmsrl_safe(PTS_MSR_IA32_PKRS, pkrs)) {
		local_irq_restore(flags);
		pr_info("PTS_TEST: WRPKS overhead unavailable\n");
		goto out;
	}
	ret = pts_cycle_counter_refresh(counter);
	if (!ret)
		for (i = 0; i < n; i++) {
			start = pts_cycles_start(counter);
			wrmsrl(PTS_MSR_IA32_PKRS, pkrs);
			samples[i] = pts_end_delta(counter, start);
		}
	local_irq_restore(flags);
	if (!ret)
		pts_report_overhead("WRPKS overhead", samples, n);
out:
	kvfree(samples);
	return ret;
}

static int pts_ptbr_overhead(u32 n, struct pts_cycle_counter *counter)
{
	u64 *samples, start, original_cr3, test_cr3, low_bits;
	s64 *indices, index;
	unsigned long flags;
	u32 allocated = 0, i;
	void *pgd_page;
	int ret = 0, free_ret;
	bool retain_pgd = false;

	if (!READ_ONCE(pts_monitor_pgd_ready) || !READ_ONCE(monitor_pgd_index))
		return -ENODEV;
	if (!this_cpu_read(pts_monitor_sp) ||
	    current->thread.kpgd_index == monitor_pgd_index)
		return -EBUSY;

	samples = kvmalloc_array(n, sizeof(*samples), GFP_KERNEL);
	indices = kvmalloc_array(n, sizeof(*indices), GFP_KERNEL);
	pgd_page = (void *)__get_free_page(GFP_KERNEL);
	if (!samples || !indices || !pgd_page) {
		ret = -ENOMEM;
		goto out;
	}

	/* Clone the active top level so the timed switch preserves mappings. */
	local_irq_save(flags);
	original_cr3 = __read_cr3();
	memcpy(pgd_page, __va(original_cr3 & CR3_ADDR_MASK), PAGE_SIZE);
	test_cr3 = __sme_pa(pgd_page);
	ret = pts_cycle_counter_refresh(counter);
	for (i = 0; i < n && !ret; i++) {
		start = pts_cycles_start(counter);
		index = pts_test_ptbr_add_entry(test_cr3, false);
		samples[i] = pts_end_delta(counter, start);
		if (index < 0) {
			ret = index;
			break;
		}
		indices[allocated++] = index;
	}
	local_irq_restore(flags);
	if (allocated)
		pts_report_overhead("PTBR add overhead", samples, allocated);
	if (ret)
		goto release_slots;

	local_irq_save(flags);
	original_cr3 = __read_cr3();
	low_bits = original_cr3 & X86_CR3_PCID_MASK;
	ret = pts_cycle_counter_refresh(counter);
	for (i = 0; i < n && !ret; i++) {
		start = pts_cycles_start(counter);
		_cr3_write_by_index(indices[0], low_bits, 0);
		samples[i] = pts_end_delta(counter, start);
		native_write_cr3(original_cr3);
	}
	local_irq_restore(flags);
	if (ret)
		goto release_slots;
	pts_report_overhead("PTBR install overhead", samples, n);

	local_irq_save(flags);
	original_cr3 = __read_cr3();
	ret = pts_cycle_counter_refresh(counter);
	for (i = 0; i < n && !ret; i++) {
		start = pts_cycles_start(counter);
		native_write_cr3(test_cr3 | (original_cr3 & ~CR3_ADDR_MASK));
		samples[i] = pts_end_delta(counter, start);
		native_write_cr3(original_cr3);
	}
	local_irq_restore(flags);
	if (!ret)
		pts_report_overhead("raw write_cr3 overhead", samples, n);

release_slots:
	local_irq_save(flags);
	free_ret = pts_cycle_counter_refresh(counter);
	if (!ret)
		ret = free_ret;
	for (i = 0; i < allocated; i++) {
		if (!free_ret)
			start = pts_cycles_start(counter);
		if (ptbr_free_entry(indices[i])) {
			ret = -EIO;
			retain_pgd = true;
		}
		if (!free_ret)
			samples[i] = pts_end_delta(counter, start);
	}
	for (i = 0; i < allocated; i++) {
		if (!pts_test_ptbr_released(indices[i], test_cr3)) {
			ret = -EIO;
			retain_pgd = true;
		}
	}
	local_irq_restore(flags);
	if (!ret && allocated)
		pts_report_overhead("PTBR free overhead", samples, allocated);
out:
	if (retain_pgd)
		pr_err("PTS_TEST: retaining test PGD after PT-list release failure\n");
	else if (pgd_page)
		free_page((unsigned long)pgd_page);
	kvfree(indices);
	kvfree(samples);
	return ret;
}

static int pts_overhead(u32 n, struct pts_cycle_counter *counter)
{
	int ret;

	ret = pts_interrupt_overhead(n, counter);
	if (!ret)
		ret = pts_call_overhead(n, counter);
	if (!ret)
		ret = primitives_test(n, counter);
	if (!ret)
		ret = pts_ptbr_overhead(n, counter);
	return ret;
}

static ssize_t pts_run_overhead(const char *buf, size_t count,
			int (*measure)(u32 n, struct pts_cycle_counter *counter))
{
	struct pts_cycle_counter counter = { };
	u32 n;
	int ret;

	ret = kstrtou32(buf, 0, &n);
	if (ret)
		return ret;
	if (!n || n > PTS_MAX_OVERHEAD_SAMPLES)
		return -EINVAL;
	ret = mutex_lock_interruptible(&pts_test_lock);
	if (ret)
		return ret;

	migrate_disable();
	ret = pts_cycle_counter_open(&counter);
	if (!ret) {
		ret = measure(n, &counter);
		perf_event_release_kernel(counter.event);
	}
	migrate_enable();
	mutex_unlock(&pts_test_lock);
	return ret ? ret : count;
}

static ssize_t pts_run_test_store(struct kobject *kobj, struct kobj_attribute *attr,
				  const char *buf, size_t count)
{
	return count;
}
static struct kobj_attribute pts_run_test_attr = __ATTR_WO(pts_run_test);

static ssize_t pts_overhead_store(struct kobject *kobj, struct kobj_attribute *attr,
				  const char *buf, size_t count)
{
	return pts_run_overhead(buf, count, pts_overhead);
}
static struct kobj_attribute pts_overhead_attr = __ATTR_WO(pts_overhead);

static ssize_t pts_interrupt_overhead_store(struct kobject *kobj,
			struct kobj_attribute *attr, const char *buf, size_t count)
{
	return pts_run_overhead(buf, count, pts_interrupt_overhead);
}
static struct kobj_attribute pts_interrupt_overhead_attr = __ATTR_WO(pts_interrupt_overhead);

static ssize_t pts_call_overhead_store(struct kobject *kobj,
			struct kobj_attribute *attr, const char *buf, size_t count)
{
	return pts_run_overhead(buf, count, pts_call_overhead);
}
static struct kobj_attribute pts_call_overhead_attr = __ATTR_WO(pts_call_overhead);

static ssize_t pts_primitives_overhead_store(struct kobject *kobj,
			struct kobj_attribute *attr, const char *buf, size_t count)
{
	return pts_run_overhead(buf, count, primitives_test);
}
static struct kobj_attribute pts_primitives_overhead_attr = __ATTR_WO(pts_primitives_overhead);

static ssize_t pts_ptbr_overhead_store(struct kobject *kobj,
			struct kobj_attribute *attr, const char *buf, size_t count)
{
	return pts_run_overhead(buf, count, pts_ptbr_overhead);
}
static struct kobj_attribute pts_ptbr_overhead_attr = __ATTR_WO(pts_ptbr_overhead);

static struct attribute *pts_test_attrs[] = {
	&pts_run_test_attr.attr,
	&pts_overhead_attr.attr,
	&pts_interrupt_overhead_attr.attr,
	&pts_call_overhead_attr.attr,
	&pts_primitives_overhead_attr.attr,
	&pts_ptbr_overhead_attr.attr,
	NULL,
};

static const struct attribute_group pts_test_group = {
	.attrs = pts_test_attrs,
};

static int __init pts_test_sysfs_init(void)
{
	struct kobject *kobj;
	int ret;

	kobj = kobject_create_and_add("pts_test", kernel_kobj);
	if (!kobj)
		return -ENOMEM;
	ret = sysfs_create_group(kobj, &pts_test_group);
	if (ret)
		goto err;
	ret = pts_overhead_blocks_init(kobj);
	if (ret)
		goto err;
	ret = pts_retention_init(kobj);
	if (ret)
		goto err;
	return 0;

err:
	kobject_put(kobj);
	return ret;
}
late_initcall(pts_test_sysfs_init);
