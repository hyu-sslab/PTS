/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PTS_X86_MEASUREMENT_H
#define PTS_X86_MEASUREMENT_H

#include <linux/mutex.h>
#include <linux/types.h>

struct perf_event;

struct pts_cycle_counter {
	struct perf_event *event;
	u32 selector;
	u32 general_width;
	u32 fixed_width;
	u64 mask;
};

extern struct mutex pts_test_lock;

/* The caller pins itself before opening a CPU-local counter. */
int pts_cycle_counter_open(struct pts_cycle_counter *counter);
/* Keep local IRQs disabled from refresh until the last counter read. */
int pts_cycle_counter_refresh(struct pts_cycle_counter *counter);

static __always_inline u64 pts_cycles_start(const struct pts_cycle_counter *counter)
{
	u32 low, high;

	asm volatile("lfence\n\trdpmc"
		     : "=a" (low), "=d" (high) : "c" (counter->selector) : "memory");
	return ((u64)high << 32) | low;
}

static __always_inline u64 pts_cycles_end(const struct pts_cycle_counter *counter)
{
	u32 low, high;

	asm volatile("rdpmc\n\tlfence"
		     : "=a" (low), "=d" (high) : "c" (counter->selector) : "memory");
	return ((u64)high << 32) | low;
}

#endif
