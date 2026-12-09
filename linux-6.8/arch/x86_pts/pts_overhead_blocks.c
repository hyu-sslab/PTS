// SPDX-License-Identifier: GPL-2.0-only
/* Ordered operation statistics; shares the ARM64 tools/pts CSV contract. */
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kobject.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/pts_ownership.h>
#include <linux/seq_buf.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/sysfs.h>
#include <asm/pgtable.h>
#include <asm/perf_event.h>
#include <asm/pts.h>
#include <asm/special_insns.h>
#include <asm/tlbflush.h>
#include "pts_measurement.h"
#include "pts_stats.h"

#define PTS_BLOCK_MAX_GROUPS 1000
#define PTS_BLOCK_MAX_SAMPLES 78000

enum pts_block_metric {
	PTS_BLOCK_CR3,
	PTS_BLOCK_CALL,
	PTS_BLOCK_VALIDATED_PT,
	PTS_BLOCK_PT_ADD,
	PTS_BLOCK_PT_FREE,
	PTS_BLOCK_INTERRUPT,
	PTS_BLOCK_METRICS,
};

static const char * const pts_block_names[] = {
	"cr3_switch", "pts_call", "validated_pt_switch",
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

struct pts_ptbr_sample {
	s64 index;
	u32 used_before;
	u64 raw_cycles;
	u64 cycles;
};

struct pts_blocks {
	u32 samples;
	u32 block_size;
	u32 nr_blocks;
	u32 ptbr_completed;
	u32 enospc_attempt;
	u64 enospc_raw_cycles;
	u64 enospc_cycles;
	u32 cpu;
	u32 pmc;
	u32 width;
	struct pts_block_stats *stats;
	bool trace_occupancy;
	u32 add_count;
	struct pts_ptbr_sample *adds;
	struct pts_ptbr_sample *frees;
};

/* Serialize block and scan measurements and publication of their results. */
DEFINE_MUTEX(pts_test_lock);
struct pts_csv {
	char *data;
	size_t len;
};

static struct pts_csv pts_last_blocks_csv;
static struct pts_csv pts_last_ptbr_csv;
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

/* Preserve acquisition-order groups, sorting only within each block. */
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
		stats->median = samples[start + (n - 1) / 2];
		if (!(n & 1))
			stats->median += (samples[start + n / 2] -
					  stats->median) / 2;
		pts_mean_and_stdev(samples + start, n, &stats->average, &stats->stdev);
	}
}


/* Reserve a real cycle event, then use the same ordered RDPMC as pts_test.c.
 * Intel may use fixed counter 1 or a generic PMC; AMD uses event 0x76 on a
 * generic PMC. The perf-provided selector must be refreshed with IRQs off.
 */
int pts_cycle_counter_open(struct pts_cycle_counter *counter)
{
	struct perf_event_attr attr = {
		.type = PERF_TYPE_HARDWARE,
		.size = sizeof(attr),
		.config = PERF_COUNT_HW_CPU_CYCLES,
		.pinned = 1,
		.exclude_user = 1,
	};
	u32 eax, ebx, ecx, edx;

	if (!IS_ENABLED(CONFIG_PERF_EVENTS))
		return -EOPNOTSUPP;

	/* Caller pins the task before this potentially sleeping allocation. */
	switch (boot_cpu_data.x86_vendor) {
	case X86_VENDOR_INTEL:
		if (boot_cpu_data.cpuid_level < 0xa)
			return -EOPNOTSUPP;
		cpuid(0xa, &eax, &ebx, &ecx, &edx);
		if (!(eax & 0xff))
			return -EOPNOTSUPP;
		counter->general_width = (eax >> 16) & 0xff;
		counter->fixed_width = (edx >> 5) & 0xff;
		break;
	case X86_VENDOR_AMD:
	case X86_VENDOR_HYGON:
		counter->general_width = 48; /* Linux AMD PMU cntval_bits */
		counter->fixed_width = 0;
		break;
	default:
		return -EOPNOTSUPP;
	}
	counter->event = perf_event_create_kernel_counter(&attr,
				smp_processor_id(), NULL, NULL, NULL);
	return IS_ERR(counter->event) ? PTR_ERR(counter->event) : 0;
}

int pts_cycle_counter_refresh(struct pts_cycle_counter *counter)
{
	u64 ignored;
	u32 width;
	int selector, ret;

	if (!IS_ENABLED(CONFIG_PERF_EVENTS))
		return -EOPNOTSUPP;

	ret = perf_event_read_local(counter->event, &ignored, NULL, NULL);
	if (ret)
		return ret;
	selector = x86_perf_rdpmc_index(counter->event);
	if (selector < 0)
		return -EOPNOTSUPP;
	counter->selector = selector;
	width = counter->selector & BIT(30) ? counter->fixed_width :
		counter->general_width;
	if (!width || width > 64)
		return -EOPNOTSUPP;
	counter->mask = width == 64 ? U64_MAX : BIT_ULL(width) - 1;
	return 0;
}

static __always_inline int cycles_start(struct pts_cycle_counter *counter,
					u64 *value)
{
	int ret = pts_cycle_counter_refresh(counter);

	if (!ret)
		*value = pts_cycles_start(counter);
	return ret;
}

static __always_inline int cycles_end(struct pts_cycle_counter *counter,
				      u64 *value)
{
	*value = pts_cycles_end(counter);
	return 0;
}

static noinline void blocks_dummy(void)
{
	asm volatile("" ::: "memory");
}

static u64 corrected_cycles(struct pts_cycle_counter *counter,
			    u64 start, u64 end, u64 baseline)
{
	u64 delta = (end - start) & counter->mask;

	return delta > baseline ? delta - baseline : 0;
}

/* A single pinned, non-multiplexed CPU-cycle event covers every phase. */
static int measure_overhead(unsigned int n, struct pts_blocks *blocks,
			    u64 *baseline)
{
	struct pts_cycle_counter counter = { };
	u64 *samples, start, end, raw, original_cr3, target_cr3, low_bits;
	s64 *indices, index;
	void *pgd_page;
	unsigned long flags;
	u32 i, allocated = 0, used_before = 0;
	int ret = 0, read_ret;
	bool retain_pgd = false;

	if (!IS_ENABLED(CONFIG_PTS))
		return -EOPNOTSUPP;
	if (!READ_ONCE(pts_monitor_pgd_ready) || !READ_ONCE(monitor_pgd_index))
		return -ENODEV;
	samples = kvmalloc_array(n, sizeof(*samples), GFP_KERNEL);
	indices = kvmalloc_array(n, sizeof(*indices), GFP_KERNEL);
	pgd_page = (void *)__get_free_page(GFP_KERNEL);
	if (!samples || !indices || !pgd_page) {
		ret = -ENOMEM;
		goto free_buffers;
	}

	migrate_disable();
	blocks->cpu = smp_processor_id();
	if (!this_cpu_read(pts_monitor_sp) ||
	    current->thread.kpgd_index == monitor_pgd_index) {
		ret = -EBUSY;
		goto unpin;
	}
	ret = pts_cycle_counter_open(&counter);
	if (ret)
		goto unpin;

	/* Calibration excludes allocation, sorting and CSV formatting. */
	local_irq_save(flags);
	for (i = 0; i < n; i++) {
		ret = cycles_start(&counter, &start);
		if (ret)
			break;
		ret = cycles_end(&counter, &end);
		if (ret)
			break;
		samples[i] = (end - start) & counter.mask;
	}
	local_irq_restore(flags);
	if (ret)
		goto release_event;
	sort(samples, n, sizeof(*samples), cmp_u64, NULL);
	*baseline = samples[(n - 1) / 2];
	if (!(n & 1))
		*baseline += (samples[n / 2] - *baseline) / 2;
	if (!samples[n - 1]) {
		ret = -EOPNOTSUPP;
		goto release_event;
	}

	local_irq_save(flags);
	for (i = 0; i < n; i++) {
		ret = cycles_start(&counter, &start);
		if (ret)
			break;
		pts_call_common(monitor_pgd_index, blocks_dummy, NULL, 0,
				this_cpu_read(pts_monitor_sp));
		ret = cycles_end(&counter, &end);
		if (ret)
			break;
		samples[i] = corrected_cycles(&counter, start, end, *baseline);
	}
	local_irq_restore(flags);
	if (ret)
		goto release_event;
	collect_blocks(blocks, PTS_BLOCK_CALL, samples, n);

	local_irq_save(flags);
	for (i = 0; i < n; i++) {
		ret = cycles_start(&counter, &start);
		if (ret)
			break;
		exception_stub((unsigned long)cr3_critical_start);
		ret = cycles_end(&counter, &end);
		if (ret)
			break;
		samples[i] = corrected_cycles(&counter, start, end, *baseline);
	}
	local_irq_restore(flags);
	if (ret)
		goto release_event;
	collect_blocks(blocks, PTS_BLOCK_INTERRUPT, samples, n);

	/* Clone the currently active top level, preserving this task's mappings. */
	local_irq_save(flags);
	original_cr3 = __read_cr3();
	memcpy(pgd_page, __va(original_cr3 & CR3_ADDR_MASK), PAGE_SIZE);
	target_cr3 = __sme_pa(pgd_page);
	local_irq_restore(flags);

	/* No slot release at block boundaries: occupancy rises continuously. */
	local_irq_save(flags);
	for (i = 0; i < n; i++) {
		if (blocks->trace_occupancy)
			WRITE_ONCE(used_before, 0);
		ret = cycles_start(&counter, &start);
		if (ret)
			break;
		if (blocks->trace_occupancy)
			index = pts_test_ptbr_add_measured(target_cr3, &used_before);
		else
			index = pts_test_ptbr_add_entry(target_cr3, false);
		read_ret = cycles_end(&counter, &end);
		if (index >= 0)
			indices[allocated++] = index;
		if (read_ret) {
			ret = read_ret;
			break;
		}
		if (blocks->trace_occupancy) {
			struct pts_ptbr_sample *sample = &blocks->adds[blocks->add_count++];

			sample->index = index;
			sample->used_before = used_before;
			sample->raw_cycles = (end - start) & counter.mask;
			sample->cycles = corrected_cycles(&counter, start, end, *baseline);
		}
		if (index < 0) {
			if (index != -ENOSPC) {
				ret = index;
				break;
			}
			blocks->enospc_attempt = i + 1;
			blocks->enospc_raw_cycles = (end - start) & counter.mask;
			blocks->enospc_cycles = corrected_cycles(&counter, start, end, *baseline);
			break;
		}
		samples[i] = corrected_cycles(&counter, start, end, *baseline);
	}
	local_irq_restore(flags);
	blocks->ptbr_completed = allocated;
	if (ret)
		goto release_slots;
	collect_blocks(blocks, PTS_BLOCK_PT_ADD, samples, allocated);

	/* Restore the exact original CR3 before IRQs can run, even on read error. */
	local_irq_save(flags);
	original_cr3 = __read_cr3();
	low_bits = original_cr3 & 0xfff;
	for (i = 0; i < allocated; i++) {
		ret = cycles_start(&counter, &start);
		if (ret)
			break;
		_cr3_write_by_index(indices[0], low_bits, 0);
		ret = cycles_end(&counter, &end);
		native_write_cr3(original_cr3);
		if (ret)
			break;
		samples[i] = corrected_cycles(&counter, start, end, *baseline);
	}
	local_irq_restore(flags);
	if (ret)
		goto release_slots;
	collect_blocks(blocks, PTS_BLOCK_VALIDATED_PT, samples, allocated);

	local_irq_save(flags);
	original_cr3 = __read_cr3();
	for (i = 0; i < allocated; i++) {
		ret = cycles_start(&counter, &start);
		if (ret)
			break;
		native_write_cr3(target_cr3 | (original_cr3 & ~CR3_ADDR_MASK));
		ret = cycles_end(&counter, &end);
		native_write_cr3(original_cr3);
		if (ret)
			break;
		samples[i] = corrected_cycles(&counter, start, end, *baseline);
	}
	local_irq_restore(flags);
	if (!ret)
		collect_blocks(blocks, PTS_BLOCK_CR3, samples, allocated);

release_slots:
	local_irq_save(flags);
	for (i = 0; i < allocated; i++) {
		/* Always release all slots, including after an earlier timing error. */
		if (blocks->trace_occupancy)
			WRITE_ONCE(used_before, 0);
		read_ret = cycles_start(&counter, &start);
		if (blocks->trace_occupancy)
			raw = pts_test_ptbr_free_measured(indices[i], &used_before);
		else
			raw = ptbr_free_entry(indices[i]);
		if (read_ret) {
			if (!ret)
				ret = read_ret;
		} else {
			cycles_end(&counter, &end);
		}
		if (raw) {
			retain_pgd = true;
			ret = -EIO;
		}
		if (!ret) {
			samples[i] = corrected_cycles(&counter, start, end, *baseline);
			if (blocks->trace_occupancy) {
				struct pts_ptbr_sample *sample = &blocks->frees[i];

				sample->index = indices[i];
				sample->used_before = used_before;
				sample->raw_cycles = (end - start) & counter.mask;
				sample->cycles = samples[i];
			}
		}
	}
	/* A different allocation may reuse a released slot on another CPU. */
	for (i = 0; i < allocated; i++)
		if (!pts_test_ptbr_released(indices[i], target_cr3)) {
			retain_pgd = true;
			ret = -EIO;
		}
	local_irq_restore(flags);
	if (!ret)
		collect_blocks(blocks, PTS_BLOCK_PT_FREE, samples, allocated);
release_event:
	blocks->pmc = counter.selector;
	blocks->width = hweight64(counter.mask);
	perf_event_release_kernel(counter.event);
unpin:
	migrate_enable();
free_buffers:
	if (retain_pgd)
		pr_err("PTS_TEST: retaining test PGD after PT-list release failure\n");
	else if (pgd_page)
		free_page((unsigned long)pgd_page);
	kvfree(indices);
	kvfree(samples);
	return ret;
}

static int parse_blocks_config(const char *buf, struct pts_blocks *blocks)
{
	u32 values[] = { 65000, 1000, 0 };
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
	    !values[1] || values[1] > PTS_BLOCK_MAX_SAMPLES || values[2] > 1)
		goto out;
	blocks->nr_blocks = DIV_ROUND_UP(values[0], values[1]);
	if (blocks->nr_blocks > PTS_BLOCK_MAX_GROUPS)
		goto out;
	blocks->samples = values[0];
	blocks->block_size = values[1];
	blocks->trace_occupancy = values[2];
	ret = 0;
out:
	kfree(input);
	return ret;
}

static void format_blocks_csv(struct seq_buf *seq,
			      const struct pts_blocks *blocks, u64 baseline,
			      u64 generation)
{
	const struct pts_block_stats *stats;
	unsigned int metric, block, first;

	seq_buf_printf(seq,
		       "# arch=x86_64 counter=rdpmc_cpu_cycles cpu=%u pmc=0x%x width=%u\n",
		       blocks->cpu, blocks->pmc, blocks->width);
	seq_buf_printf(seq, "# allocator=%s capacity=%u result_generation=%llu\n",
		       pts_ptbr_allocator_name(), PTS_X86_PTBR_CAPACITY, generation);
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
			seq_buf_puts(seq, "\n");
		}
	}
}

static void format_ptbr_csv(struct seq_buf *seq, const struct pts_blocks *blocks,
			    u64 baseline, u64 generation)
{
	u32 phase, i;

	seq_buf_printf(seq,
		       "# allocator=%s capacity=%u baseline=%llu cpu=%u result_generation=%llu\n",
		       pts_ptbr_allocator_name(), PTS_X86_PTBR_CAPACITY,
		       baseline, blocks->cpu, generation);
	seq_buf_puts(seq, "operation,sequence,used_before,index,status,raw_cycles,cycles\n");
	for (phase = 0; phase < 2; phase++) {
		const struct pts_ptbr_sample *samples = phase ? blocks->frees :
			blocks->adds;
		u32 count = phase ? blocks->ptbr_completed : blocks->add_count;

		for (i = 0; i < count; i++)
			seq_buf_printf(seq, "%s,%u,%u,%lld,%s,%llu,%llu\n",
				       phase ? "delete" : "add", i + 1,
				       samples[i].used_before, samples[i].index,
				       samples[i].index < 0 ? "ENOSPC" : "ok",
				       samples[i].raw_cycles, samples[i].cycles);
	}
}

/* Write N [BLOCK_SIZE [TRACE_OCCUPANCY]] to generate a snapshot. */
static ssize_t pts_overhead_blocks_store(struct kobject *kobj,
					struct kobj_attribute *attr,
					const char *buf, size_t count)
{
	u64 baseline = 0, generation;
	struct pts_blocks blocks = { };
	struct seq_buf seq, ptbr_seq;
	char *csv = NULL, *trace_csv = NULL;
	size_t csv_size, trace_size = 0, trace_len = 0;
	int ret;

	ret = parse_blocks_config(buf, &blocks);
	if (ret)
		return ret;
	blocks.stats = kvcalloc(blocks.nr_blocks * PTS_BLOCK_METRICS,
				 sizeof(*blocks.stats), GFP_KERNEL);
	csv_size = 512 + blocks.nr_blocks * PTS_BLOCK_METRICS * 160;
	csv = kvzalloc(csv_size, GFP_KERNEL);
	if (!blocks.stats || !csv) {
		ret = -ENOMEM;
		goto out;
	}
	if (blocks.trace_occupancy) {
		blocks.adds = kvcalloc(blocks.samples, sizeof(*blocks.adds), GFP_KERNEL);
		blocks.frees = kvcalloc(blocks.samples, sizeof(*blocks.frees), GFP_KERNEL);
		trace_size = 512 + 2 * blocks.samples * 96;
		trace_csv = kvzalloc(trace_size, GFP_KERNEL);
		if (!blocks.adds || !blocks.frees || !trace_csv) {
			ret = -ENOMEM;
			goto out;
		}
	}

	ret = mutex_lock_interruptible(&pts_test_lock);
	if (ret)
		goto out;
	ret = measure_overhead(blocks.samples, &blocks, &baseline);
	if (ret)
		goto unlock;

	generation = pts_blocks_generation + 1 ?: 1;
	seq_buf_init(&seq, csv, csv_size);
	format_blocks_csv(&seq, &blocks, baseline, generation);
	if (seq_buf_has_overflowed(&seq)) {
		ret = -EOVERFLOW;
		goto unlock;
	}
	if (trace_csv) {
		seq_buf_init(&ptbr_seq, trace_csv, trace_size);
		format_ptbr_csv(&ptbr_seq, &blocks, baseline, generation);
		if (seq_buf_has_overflowed(&ptbr_seq)) {
			ret = -EOVERFLOW;
			goto unlock;
		}
		trace_len = seq_buf_used(&ptbr_seq);
	}
	kvfree(pts_last_blocks_csv.data);
	kvfree(pts_last_ptbr_csv.data);
	pts_last_blocks_csv = (struct pts_csv) { csv, seq_buf_used(&seq) };
	pts_last_ptbr_csv = (struct pts_csv) { trace_csv, trace_len };
	pts_blocks_generation = generation;
	csv = trace_csv = NULL;

unlock:
	mutex_unlock(&pts_test_lock);
out:
	kvfree(csv);
	kvfree(trace_csv);
	kvfree(blocks.adds);
	kvfree(blocks.frees);
	kvfree(blocks.stats);
	return ret ? ret : count;
}

/* Binary sysfs reads allow the complete snapshot to exceed a page. */
static ssize_t pts_overhead_csv_read(struct file *file, struct kobject *kobj,
				     struct bin_attribute *attr, char *buf,
				     loff_t off, size_t count)
{
	const struct pts_csv *csv = attr->private;
	ssize_t ret;

	if (off < 0)
		return -EINVAL;
	mutex_lock(&pts_test_lock);
	if (!csv->data) {
		ret = -ENODATA;
	} else if (off && file->f_version &&
		   file->f_version != pts_blocks_generation) {
		ret = -EAGAIN;
	} else {
		file->f_version = pts_blocks_generation;
		if (off >= csv->len) {
			ret = 0;
		} else {
			count = min_t(size_t, count, csv->len - off);
			memcpy(buf, csv->data + off, count);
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
	.read = pts_overhead_csv_read,
	.private = &pts_last_blocks_csv,
};

static struct bin_attribute pts_ptbr_samples_attr = {
	.attr = { .name = "pts_ptbr_samples", .mode = 0400 },
	.read = pts_overhead_csv_read,
	.private = &pts_last_ptbr_csv,
};

#define PTS_SCAN_BYTES 4096
#define PTS_SCAN_MAX_SAMPLES 100000

/* Covers every scanner instruction kind, plus REX, SIB and displacement. */
static const struct {
	u8 bytes[8];
	u8 len;
} scan_cases[] = {
	{ { 0x0f, 0x20, 0xd8 }, 3 }, /* mov from CR3 */
	{ { 0x0f, 0x22, 0xd8 }, 3 }, /* mov to CR3 */
	{ { 0x66, 0x0f, 0x22, 0x18 }, 4 }, /* mov to CR3, ignored prefix/mod */
	{ { 0x0f, 0x01, 0xf0 }, 3 }, /* lmsw */
	{ { 0x0f, 0x06 }, 2 },       /* clts */
	{ { 0x0f, 0x01, 0x18 }, 3 }, /* lidt */
	{ { 0x0f, 0x30 }, 2 },       /* wrmsr */
	{ { 0x0f, 0x01, 0x38 }, 3 }, /* invlpg */
	{ { 0x0f, 0x01, 0xdf }, 3 }, /* invlpga */
	{ { 0x0f, 0x01, 0xfe }, 3 }, /* invlpgb */
	{ { 0x0f, 0x01, 0xff }, 3 }, /* tlbsync */
	{ { 0x66, 0x0f, 0x38, 0x82, 0x00 }, 5 }, /* invpcid */
	{ { 0xfa }, 1 }, { { 0xfb }, 1 }, /* cli, sti */
	{ { 0x0f, 0x01, 0xdd }, 3 }, /* clgi */
	{ { 0x0f, 0x01, 0xdc }, 3 }, /* stgi */
	{ { 0x9d }, 1 }, { { 0xcf }, 1 }, /* popfq, iretq */
	{ { 0x0f, 0x07 }, 2 }, { { 0x0f, 0x35 }, 2 }, /* sysret, sysexit */
	{ { 0x44, 0x0f, 0x22, 0xc0 }, 4 }, /* mov to CR8 */
	{ { 0x0f, 0x01, 0x5c, 0x24, 0x08 }, 5 }, /* lidt 8(rsp) */
};

struct pts_scan_results {
	struct pts_block_stats scan;
	u64 baseline;
	u64 p95;
	u64 p99;
	u32 cpu;
	u32 pmc;
	u32 width;
};

static struct pts_scan_results pts_last_scan;

static int scan_selftest(u8 *bytes)
{
	struct pts_x86_scan_result hit;
	u32 i, j, pos;
	int ret;

	if (pts_x86_scan_instructions(bytes, PTS_SCAN_BYTES, &hit))
		return -EINVAL;
	for (i = 0; i < ARRAY_SIZE(scan_cases); i++) {
		/* Also test an unaligned entry, not just page boundaries. */
		const u32 positions[] = { 0, 1, PTS_SCAN_BYTES - scan_cases[i].len };

		for (j = 0; j < ARRAY_SIZE(positions); j++) {
			pos = positions[j];
			memcpy(bytes + pos, scan_cases[i].bytes, scan_cases[i].len);
			ret = pts_x86_scan_instructions(bytes, PTS_SCAN_BYTES, &hit);
			memset(bytes + pos, 0x90, scan_cases[i].len);
			if (ret != -EPERM || hit.offset != pos)
				return -EINVAL;
		}
	}
	/* RDMSR is not WRMSR; a truncated two-byte escape must not overread. */
	bytes[0] = 0x0f;
	bytes[1] = 0x32;
	bytes[PTS_SCAN_BYTES - 1] = 0x0f;
	ret = pts_x86_scan_instructions(bytes, PTS_SCAN_BYTES, &hit);
	memset(bytes, 0x90, PTS_SCAN_BYTES);
	return ret;
}

static int measure_instruction_scan(u32 n, struct pts_scan_results *result)
{
	struct pts_cycle_counter counter = { };
	struct pts_x86_scan_result hit;
	struct pts_block_stats stats[PTS_BLOCK_METRICS] = { };
	struct pts_blocks blocks = { .block_size = n, .nr_blocks = 1, .stats = stats };
	u64 *samples, start, end;
	u8 *bytes;
	unsigned long flags;
	u32 i;
	int ret, scan_ret;

	samples = kvmalloc_array(n, sizeof(*samples), GFP_KERNEL);
	bytes = kmalloc(PTS_SCAN_BYTES, GFP_KERNEL);
	if (!samples || !bytes) {
		ret = -ENOMEM;
		goto free_buffers;
	}
	memset(bytes, 0x90, PTS_SCAN_BYTES);
	ret = scan_selftest(bytes);
	if (ret)
		goto free_buffers;
	migrate_disable();
	result->cpu = smp_processor_id();
	ret = pts_cycle_counter_open(&counter);
	if (ret)
		goto unpin;

	for (i = 0; i < n; i++) {
		local_irq_save(flags);
		ret = cycles_start(&counter, &start);
		if (!ret)
			cycles_end(&counter, &end);
		local_irq_restore(flags);
		if (ret)
			goto release_event;
		samples[i] = (end - start) & counter.mask;
		if ((i & 63) == 63)
			cond_resched();
	}
	collect_blocks(&blocks, PTS_BLOCK_CR3, samples, n);
	if (!stats[PTS_BLOCK_CR3].max) {
		ret = -EOPNOTSUPP;
		goto release_event;
	}
	result->baseline = stats[PTS_BLOCK_CR3].median;
	for (i = 0; i < 16; i++) {
		ret = pts_x86_scan_instructions(bytes, PTS_SCAN_BYTES, &hit);
		if (ret)
			goto release_event;
	}
	for (i = 0; i < n; i++) {
		local_irq_save(flags);
		ret = cycles_start(&counter, &start);
		if (ret) {
			local_irq_restore(flags);
			goto release_event;
		}
		scan_ret = pts_x86_scan_instructions(bytes, PTS_SCAN_BYTES, &hit);
		asm volatile("" : : "r" (scan_ret) : "memory");
		cycles_end(&counter, &end);
		local_irq_restore(flags);
		if (scan_ret) {
			ret = scan_ret;
			goto release_event;
		}
		samples[i] = corrected_cycles(&counter, start, end, result->baseline);
		if ((i & 63) == 63)
			cond_resched();
	}
	collect_blocks(&blocks, PTS_BLOCK_CR3, samples, n);
	result->scan = stats[PTS_BLOCK_CR3];
	result->p95 = samples[95ULL * (n - 1) / 100];
	result->p99 = samples[99ULL * (n - 1) / 100];
	result->pmc = counter.selector;
	result->width = hweight64(counter.mask);
release_event:
	perf_event_release_kernel(counter.event);
unpin:
	migrate_enable();
free_buffers:
	kvfree(samples);
	kfree(bytes);
	return ret;
}

static ssize_t pts_instruction_scan_overhead_store(struct kobject *kobj,
		struct kobj_attribute *attr, const char *buf, size_t count)
{
	struct pts_scan_results result = { };
	u32 n;
	int ret;

	ret = kstrtou32(buf, 0, &n);
	if (ret)
		return ret;
	if (!n || n > PTS_SCAN_MAX_SAMPLES)
		return -EINVAL;
	ret = mutex_lock_interruptible(&pts_test_lock);
	if (ret)
		return ret;
	ret = measure_instruction_scan(n, &result);
	if (!ret)
		pts_last_scan = result;
	mutex_unlock(&pts_test_lock);
	return ret ? ret : count;
}

static ssize_t pts_instruction_scan_overhead_show(struct kobject *kobj,
		struct kobj_attribute *attr, char *buf)
{
	const struct pts_scan_results *r = &pts_last_scan;
	ssize_t len;

	mutex_lock(&pts_test_lock);
	if (!r->scan.count) {
		len = -ENODATA;
	} else {
		len = sysfs_emit(buf,
			"# bytes=%u stride=1 cpu=%u cache=warm fill=nop hits=0 selftest=passed\n"
			"# arch=x86_64 implementation=lead-table counter=rdpmc pmc=0x%x width=%u\n"
			"# unit=cpu_cycles baseline=%llu baseline_subtracted=1\n"
			"samples,min,median,average,p95,p99,max,sample_stdev_cycles\n"
			"%u,%llu,%llu,%llu,%llu,%llu,%llu,",
			PTS_SCAN_BYTES, r->cpu, r->pmc, r->width, r->baseline,
			r->scan.count, r->scan.min, r->scan.median, r->scan.average,
			r->p95, r->p99, r->scan.max);
		if (r->scan.stdev != PTS_STDEV_UNAVAILABLE)
			len += sysfs_emit_at(buf, len, "%llu", r->scan.stdev);
		len += sysfs_emit_at(buf, len, "\n");
	}
	mutex_unlock(&pts_test_lock);
	return len;
}

static struct kobj_attribute pts_instruction_scan_overhead_attr =
	__ATTR(pts_instruction_scan_overhead, 0600,
	       pts_instruction_scan_overhead_show, pts_instruction_scan_overhead_store);

enum pts_page_map_metric {
	PTS_MAP_SCAN,
	PTS_MAP_INSERT,
	PTS_MAP_SCAN_INSERT,
	PTS_MAP_METRICS,
};

static const char * const pts_page_map_names[] = {
	"scan_only", "page_map", "scan_page_map",
};

struct pts_page_map_test {
	void *tables[5];
	u8 *bytes;
	pte_t *leaf;
	pte_t entry;
	unsigned long va;
};

struct pts_page_map_results {
	struct pts_scan_results metrics[PTS_MAP_METRICS];
	u64 baseline;
	u32 cpu;
	u32 pmc;
	u32 width;
	u32 levels;
	bool monitor;
};

static struct pts_page_map_results pts_last_page_map;

static void page_map_free(struct pts_page_map_test *test)
{
	int i;

	/* Scratch root was never registered or loaded into CR3. */
	for (i = ARRAY_SIZE(test->tables) - 1; i >= 0; i--)
		if (test->tables[i])
			free_page((unsigned long)test->tables[i]);
	if (test->bytes)
		free_page((unsigned long)test->bytes);
}

static int page_map_prepare(struct pts_page_map_test *test)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(test->tables); i++) {
		if (i == 1 && !pgtable_l5_enabled())
			continue;
		test->tables[i] = (void *)get_zeroed_page(GFP_KERNEL);
		if (!test->tables[i])
			return -ENOMEM;
	}
	test->bytes = (void *)__get_free_page(GFP_KERNEL);
	if (!test->bytes)
		return -ENOMEM;
	memset(test->bytes, 0x90, PTS_SCAN_BYTES);
	test->va = (unsigned long)test->bytes;
	test->entry = pfn_pte(__pa(test->bytes) >> PAGE_SHIFT, PAGE_KERNEL);

	/*
	 * Prepare detached upper levels directly: native pgd/p4d setters may
	 * update a PTI companion root, which these private pages do not have.
	 * _KERNPG_TABLE/PAGE_KERNEL include the architecture's encryption bit.
	 * Only the measured leaf insertion uses the real PTS set_pte path.
	 */
	pgd = (pgd_t *)test->tables[0] + pgd_index(test->va);
	if (pgtable_l5_enabled())
		WRITE_ONCE(*pgd, __pgd(__pa(test->tables[1]) | _KERNPG_TABLE));
	p4d = p4d_offset(pgd, test->va);
	WRITE_ONCE(*p4d, __p4d(__pa(test->tables[2]) | _KERNPG_TABLE));
	pud = pud_offset(p4d, test->va);
	WRITE_ONCE(*pud, __pud(__pa(test->tables[3]) | _KERNPG_TABLE));
	pmd = pmd_offset(pud, test->va);
	WRITE_ONCE(*pmd, __pmd(__pa(test->tables[4]) | _KERNPG_TABLE));
	test->leaf = pte_offset_kernel(pmd, test->va);
	if (pts_lookup_pte_kernel(test->tables[0], test->va) != test->leaf ||
	    !pte_none(READ_ONCE(*test->leaf)))
		return -EINVAL;
	return scan_selftest(test->bytes);
}

static noinline int page_map_scan(const struct pts_page_map_test *test)
{
	struct pts_x86_scan_result hit;

	return pts_x86_scan_instructions(test->bytes, PTS_SCAN_BYTES, &hit);
}

static noinline int page_map_insert(const struct pts_page_map_test *test)
{
	pte_t *ptep = pts_lookup_pte_kernel(test->tables[0], test->va);

	if (unlikely(!ptep))
		return -EINVAL;
	if (unlikely(!pte_none(READ_ONCE(*ptep))))
		return -EEXIST;
	set_pte(ptep, test->entry);
	return 0;
}

static noinline int page_map_scan_insert(const struct pts_page_map_test *test)
{
	int ret = page_map_scan(test);

	return ret ? ret : page_map_insert(test);
}

static int (* const page_map_ops[])(const struct pts_page_map_test *) = {
	page_map_scan, page_map_insert, page_map_scan_insert,
};

static void page_map_reset(struct pts_page_map_test *test)
{
	pte_clear(&init_mm, test->va, test->leaf);
	/* Drain the reset store before starting the next interval. No TLB flush. */
	mb();
}

/* Caller has pinned its CPU and disabled IRQs. */
static int page_map_selftest(struct pts_page_map_test *test)
{
	int ret;

	ret = page_map_scan_insert(test);
	if (ret || pte_val(READ_ONCE(*test->leaf)) != pte_val(test->entry))
		return -EINVAL;
	if (page_map_insert(test) != -EEXIST)
		return -EINVAL;
	page_map_reset(test);
	/* WRMSR at an unaligned entry must prevent publication. */
	test->bytes[1] = 0x0f;
	test->bytes[2] = 0x30;
	ret = page_map_scan_insert(test);
	test->bytes[1] = test->bytes[2] = 0x90;
	if (ret != -EPERM || !pte_none(READ_ONCE(*test->leaf)))
		return -EINVAL;
	return 0;
}

static void page_map_stats(u64 *samples, u32 n, struct pts_scan_results *result)
{
	struct pts_block_stats stats[PTS_BLOCK_METRICS] = { };
	struct pts_blocks blocks = { .block_size = n, .nr_blocks = 1, .stats = stats };

	collect_blocks(&blocks, PTS_BLOCK_CR3, samples, n);
	result->scan = stats[PTS_BLOCK_CR3];
	result->p95 = samples[95ULL * (n - 1) / 100];
	result->p99 = samples[99ULL * (n - 1) / 100];
}

static int measure_page_map(u32 n, struct pts_page_map_results *result)
{
	struct pts_page_map_test test = { };
	struct pts_cycle_counter counter = { };
	u64 *samples, start, end;
	unsigned long flags;
	u32 i, metric;
	int ret, op_ret;
	bool valid;

	if (!IS_ENABLED(CONFIG_PTS) || PAGE_SIZE != PTS_SCAN_BYTES)
		return -EOPNOTSUPP;
	samples = kvmalloc_array(n, sizeof(*samples), GFP_KERNEL);
	if (!samples)
		return -ENOMEM;
	ret = page_map_prepare(&test);
	if (ret)
		goto free_buffers;
	migrate_disable();
	result->cpu = smp_processor_id();
	result->levels = pgtable_l5_enabled() ? 5 : 4;
	result->monitor = READ_ONCE(pts_monitor_pgd_ready);
	if (result->monitor && (!this_cpu_read(pts_monitor_sp) ||
	    current->thread.kpgd_index == monitor_pgd_index)) {
		ret = -EBUSY;
		goto unpin;
	}
	local_irq_save(flags);
	ret = page_map_selftest(&test);
	local_irq_restore(flags);
	if (ret)
		goto unpin;
	ret = pts_cycle_counter_open(&counter);
	if (ret)
		goto unpin;

	for (i = 0; i < n; i++) {
		local_irq_save(flags);
		ret = cycles_start(&counter, &start);
		if (!ret)
			cycles_end(&counter, &end);
		local_irq_restore(flags);
		if (ret)
			goto release_event;
		samples[i] = (end - start) & counter.mask;
		if ((i & 63) == 63)
			cond_resched();
	}
	page_map_stats(samples, n, &result->metrics[0]);
	result->baseline = result->metrics[0].scan.median;
	if (!result->metrics[0].scan.max) {
		ret = -EOPNOTSUPP;
		goto release_event;
	}
	for (metric = 0; metric < PTS_MAP_METRICS; metric++) {
		for (i = 0; i < 16; i++) {
			local_irq_save(flags);
			page_map_reset(&test);
			ret = page_map_ops[metric](&test);
			local_irq_restore(flags);
			if (ret)
				goto release_event;
		}
		for (i = 0; i < n; i++) {
			local_irq_save(flags);
			page_map_reset(&test);
			if (!pte_none(READ_ONCE(*test.leaf))) {
				local_irq_restore(flags);
				ret = -EIO;
				goto release_event;
			}
			ret = cycles_start(&counter, &start);
			if (ret) {
				local_irq_restore(flags);
				goto release_event;
			}
			op_ret = page_map_ops[metric](&test);
			asm volatile("" : : "r" (op_ret) : "memory");
			cycles_end(&counter, &end);
			local_irq_restore(flags);
			valid = metric == PTS_MAP_SCAN ?
				pte_none(READ_ONCE(*test.leaf)) :
				pte_val(READ_ONCE(*test.leaf)) == pte_val(test.entry);
			if (op_ret || !valid) {
				ret = op_ret ? op_ret : -EIO;
				goto release_event;
			}
			samples[i] = corrected_cycles(&counter, start, end, result->baseline);
			if ((i & 63) == 63)
				cond_resched();
		}
		page_map_stats(samples, n, &result->metrics[metric]);
	}
	result->pmc = counter.selector;
	result->width = hweight64(counter.mask);
release_event:
	perf_event_release_kernel(counter.event);
unpin:
	migrate_enable();
free_buffers:
	page_map_free(&test);
	kvfree(samples);
	return ret;
}

static ssize_t pts_page_map_overhead_store(struct kobject *kobj,
		struct kobj_attribute *attr, const char *buf, size_t count)
{
	struct pts_page_map_results result = { };
	u32 n;
	int ret;

	ret = kstrtou32(buf, 0, &n);
	if (ret)
		return ret;
	if (!n || n > PTS_SCAN_MAX_SAMPLES)
		return -EINVAL;
	ret = mutex_lock_interruptible(&pts_test_lock);
	if (ret)
		return ret;
	ret = measure_page_map(n, &result);
	if (!ret)
		pts_last_page_map = result;
	mutex_unlock(&pts_test_lock);
	return ret ? ret : count;
}

static ssize_t pts_page_map_overhead_show(struct kobject *kobj,
		struct kobj_attribute *attr, char *buf)
{
	const struct pts_page_map_results *r = &pts_last_page_map;
	const struct pts_scan_results *s;
	u64 map_median, combined_median, ratio;
	u32 metric;
	ssize_t len;

	mutex_lock(&pts_test_lock);
	if (!r->metrics[0].scan.count) {
		len = -ENODATA;
		goto out;
	}
	len = sysfs_emit(buf,
		"# bytes=%u cpu=%u unit=cpu_cycles baseline=%llu baseline_subtracted=1 monitor=%u\n"
		"# arch=x86_64 counter=rdpmc pmc=0x%x width=%u levels=%u\n"
		"# implementation=lead-byte-table cache=warm fill=nop\n"
		"# table_path=preallocated root=inactive allocation=excluded tlbi=none\n"
		"# mapping=checked_walk+set_pte leaf_prot=PAGE_KERNEL selftest=passed\n",
		PTS_SCAN_BYTES, r->cpu, r->baseline, r->monitor, r->pmc,
		r->width, r->levels);
	map_median = r->metrics[PTS_MAP_INSERT].scan.median;
	combined_median = r->metrics[PTS_MAP_SCAN_INSERT].scan.median;
	if (map_median) {
		ratio = mul_u64_u64_div_u64(combined_median, 1000, map_median);
		len += sysfs_emit_at(buf, len,
			"# scan_map_over_map=%llu.%03llu extra_median_cycles=%lld\n",
			ratio / 1000, ratio % 1000,
			(s64)combined_median - (s64)map_median);
	} else {
		len += sysfs_emit_at(buf, len, "# scan_map_over_map=undefined\n");
	}
	len += sysfs_emit_at(buf, len,
		"metric,samples,min,median,average,p95,p99,max,sample_stdev_cycles\n");
	for (metric = 0; metric < PTS_MAP_METRICS; metric++) {
		s = &r->metrics[metric];
		len += sysfs_emit_at(buf, len, "%s,%u,%llu,%llu,%llu,%llu,%llu,%llu,",
			pts_page_map_names[metric], s->scan.count, s->scan.min,
			s->scan.median, s->scan.average, s->p95, s->p99, s->scan.max);
		if (s->scan.stdev != PTS_STDEV_UNAVAILABLE)
			len += sysfs_emit_at(buf, len, "%llu", s->scan.stdev);
		len += sysfs_emit_at(buf, len, "\n");
	}
out:
	mutex_unlock(&pts_test_lock);
	return len;
}

static struct kobj_attribute pts_page_map_overhead_attr =
	__ATTR(pts_page_map_overhead, 0600,
	       pts_page_map_overhead_show, pts_page_map_overhead_store);

static ssize_t pts_shepherd_status_show(struct kobject *kobj,
		struct kobj_attribute *attr, char *buf)
{
	/* Count the free-list links, head and occupancy counter. */
	size_t metadata_bytes = sizeof(u32) * (PTS_X86_PTBR_CAPACITY + 2);

	return sysfs_emit(buf,
		"allocator=%s capacity=%u used=%u extra_metadata_bytes=%zu ownership_enforced=%u\n",
		pts_ptbr_allocator_name(), PTS_X86_PTBR_CAPACITY, pts_ptbr_used(),
		metadata_bytes, pts_owner_checking());
}

static struct kobj_attribute pts_shepherd_status_attr = __ATTR_RO(pts_shepherd_status);

int pts_overhead_blocks_init(struct kobject *kobj)
{
	int ret;

	ret = sysfs_create_file(kobj, &pts_overhead_blocks_attr.attr);
	if (ret)
		return ret;
	ret = sysfs_create_bin_file(kobj, &pts_overhead_blocks_csv_attr);
	if (ret)
		goto remove_trigger;
	ret = sysfs_create_bin_file(kobj, &pts_ptbr_samples_attr);
	if (ret)
		goto remove_blocks_csv;
	ret = sysfs_create_file(kobj, &pts_instruction_scan_overhead_attr.attr);
	if (ret)
		goto remove_ptbr_csv;
	ret = sysfs_create_file(kobj, &pts_page_map_overhead_attr.attr);
	if (ret)
		goto remove_scan;
	ret = sysfs_create_file(kobj, &pts_shepherd_status_attr.attr);
	if (!ret)
		return 0;
	sysfs_remove_file(kobj, &pts_page_map_overhead_attr.attr);
remove_scan:
	sysfs_remove_file(kobj, &pts_instruction_scan_overhead_attr.attr);
remove_ptbr_csv:
	sysfs_remove_bin_file(kobj, &pts_ptbr_samples_attr);
remove_blocks_csv:
	sysfs_remove_bin_file(kobj, &pts_overhead_blocks_csv_attr);
remove_trigger:
	sysfs_remove_file(kobj, &pts_overhead_blocks_attr.attr);
	return ret;
}
