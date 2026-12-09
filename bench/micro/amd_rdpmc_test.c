// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <asm/unistd.h>
#include <inttypes.h>
#include <linux/perf_event.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

static int read_cycles(const struct perf_event_mmap_page *page, uint64_t *cycles)
{
	uint32_t sequence, index, low, high;

	for (;;) {
		sequence = __atomic_load_n(&page->lock, __ATOMIC_ACQUIRE);
		if (sequence & 1)
			continue;
		index = page->index;
		if (!page->cap_user_rdpmc || !index)
			return -1;
		/* The perf mmap index is one-based. */
		asm volatile("lfence; rdpmc"
			     : "=a"(low), "=d"(high) : "c"(index - 1) : "memory");
		if (sequence == __atomic_load_n(&page->lock, __ATOMIC_ACQUIRE))
			break;
	}
	*cycles = ((uint64_t)high << 32) | low;
	return 0;
}

int main(void)
{
	struct perf_event_attr event = {
		.type = PERF_TYPE_HARDWARE,
		.size = sizeof(event),
		.config = PERF_COUNT_HW_CPU_CYCLES,
		.disabled = 1,
		.pinned = 1,
		.exclude_kernel = 1,
		.exclude_hv = 1,
	};
	struct perf_event_mmap_page *page;
	cpu_set_t affinity;
	uint64_t before, after;
	volatile uint64_t work = 0;
	long page_size = sysconf(_SC_PAGESIZE);
	int cpu = sched_getcpu();
	int fd, status = 1;

	if (cpu < 0 || cpu >= CPU_SETSIZE || page_size <= 0) {
		fputs("Cannot determine the current CPU or page size.\n", stderr);
		return 1;
	}
	CPU_ZERO(&affinity);
	CPU_SET(cpu, &affinity);
	if (sched_setaffinity(0, sizeof(affinity), &affinity)) {
		perror("sched_setaffinity");
		return 1;
	}
	fd = syscall(__NR_perf_event_open, &event, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
	if (fd < 0) {
		perror("perf_event_open");
		return 1;
	}
	page = mmap(NULL, page_size, PROT_READ, MAP_SHARED, fd, 0);
	if (page == MAP_FAILED) {
		perror("mmap");
		goto close_event;
	}
	if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)) {
		perror("PERF_EVENT_IOC_ENABLE");
		goto unmap;
	}
	if (read_cycles(page, &before))
		goto unavailable;
	for (uint64_t i = 0; i < 1000000; i++)
		work += i;
	if (read_cycles(page, &after))
		goto unavailable;
	if (after > before) {
		printf("RDPMC OK: cpu=%d before=%" PRIu64 " after=%" PRIu64
		       " delta=%" PRIu64 "\n", cpu, before, after, after - before);
		status = 0;
	} else {
		fputs("RDPMC cycle count did not increase.\n", stderr);
	}
	goto unmap;

unavailable:
	fputs("RDPMC is unavailable for the pinned user-space perf event.\n", stderr);
unmap:
	munmap(page, page_size);
close_event:
	close(fd);
	return status;
}
