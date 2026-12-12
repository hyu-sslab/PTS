// SPDX-License-Identifier: GPL-2.0-only
/* 2 MiB executable-PMD far-branch load for the Arm/x86 TRP experiment. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#if (!defined(__aarch64__) && !defined(__x86_64__)) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error This worker generates little-endian AArch64 or x86-64 instructions.
#endif

#ifndef MADV_COLLAPSE
#define MADV_COLLAPSE 25
#endif

#define HUGE_BYTES (2UL * 1024 * 1024)
#define HUGE_KB (HUGE_BYTES / 1024)
#define CHECK_SECONDS 30
#define NOP 0xd503201fU
#define BTI_JC 0xd50324dfU
#define RET 0xd65f03c0U

typedef void (*entry_fn)(void);

static volatile sig_atomic_t stopping;

static void stop_handler(int signal_number)
{
	(void)signal_number;
	stopping = 1;
}

static void fail(const char *what)
{
	fprintf(stderr, "huge-far: %s: %s\n", what, strerror(errno));
	exit(1);
}

static unsigned int number(const char *text, unsigned int low,
			   unsigned int high, const char *name)
{
	char *end;
	unsigned long value;

	errno = 0;
	value = strtoul(text, &end, 10);
	if (errno || !text[0] || *end || value < low || value > high) {
		fprintf(stderr, "huge-far: invalid %s: %s\n", name, text);
		exit(2);
	}
	return (unsigned int)value;
}

static uint64_t monotonic_ns(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		fail("clock_gettime");
	return (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;
}

/* In this kernel smaps counts anonymous huge pages at the PMD walk level. */
static int smaps_huge_kb(void *base, size_t bytes, unsigned long long *huge_kb)
{
	FILE *smaps = fopen("/proc/self/smaps", "r");
	char *line = NULL;
	size_t capacity = 0;
	int found = 0, counted = 0, result = -1;

	if (!smaps)
		return -1;
	while (getline(&line, &capacity, smaps) != -1) {
		unsigned long long low, high;
		char perms[5] = {};

		if (sscanf(line, "%llx-%llx %4s", &low, &high, perms) == 3) {
			if (found)
				break;
			if (low == (uintptr_t)base) {
				if (high != (uintptr_t)base + bytes ||
				    strcmp(perms, "r-xp"))
					break;
				found = 1;
			}
		} else if (found &&
			   sscanf(line, "AnonHugePages: %llu kB", huge_kb) == 1) {
			counted = 1;
		}
	}
	if (found && counted)
		result = 0;
	free(line);
	fclose(smaps);
	return result;
}

static void verify_huge(void *base, unsigned int pages_2m)
{
	unsigned long long huge_kb = 0;
	size_t bytes = (size_t)pages_2m * HUGE_BYTES;

	if (smaps_huge_kb(base, bytes, &huge_kb) ||
	    huge_kb != (unsigned long long)pages_2m * HUGE_KB) {
		fprintf(stderr,
			"huge-far: executable 2 MiB PMD verification failed "
			"(got %llu kB, expected %lu kB)\n",
			huge_kb, (unsigned long)pages_2m * HUGE_KB);
		exit(1);
	}
}

static void write_ready(const char *path, unsigned int cpu,
			unsigned int pages_2m, unsigned int seconds)
{
	char temporary[PATH_MAX];
	int fd, written;

	if (snprintf(temporary, sizeof(temporary), "%s.tmp.%ld", path,
		     (long)getpid()) >= (int)sizeof(temporary)) {
		fprintf(stderr, "huge-far: READY path too long\n");
		exit(2);
	}
	if (!access(path, F_OK)) {
		fprintf(stderr, "huge-far: READY file already exists: %s\n", path);
		exit(2);
	}
	fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
	if (fd < 0)
		fail("create READY temp file");
	written = dprintf(fd,
		"{\"schema\":1,\"pid\":%ld,\"cpu\":%u,\"pages_2m\":%u,"
		"\"verified_pages_2m\":%u,\"anon_huge_kb\":%lu,"
		"\"seconds\":%u}\n",
		(long)getpid(), cpu, pages_2m, pages_2m,
		(unsigned long)pages_2m * HUGE_KB, seconds);
	if (written < 0 || fsync(fd) || close(fd) || rename(temporary, path))
		fail("publish READY file");
}

int main(int argc, char **argv)
{
	unsigned int cpu, pages_2m, seconds, i, j;
	uint32_t random_state;
	uint64_t began, deadline, next_check, now, cycles = 0;
	uint8_t *base, *raw;
	size_t bytes, reserve_bytes, prefix, suffix;
	entry_fn *functions;
	unsigned int *order;
	cpu_set_t mask;
	struct sigaction action = { .sa_handler = stop_handler };

	if (argc != 5) {
		fprintf(stderr, "Usage: %s CPU PAGES_2M SECONDS READY_JSON_PATH\n", argv[0]);
		return 2;
	}
	cpu = number(argv[1], 0, CPU_SETSIZE - 1, "CPU");
	pages_2m = number(argv[2], 1, 32, "PAGES_2M");
	seconds = number(argv[3], 1, 8 * 86400, "SECONDS");
	bytes = (size_t)pages_2m * HUGE_BYTES;
	reserve_bytes = bytes + HUGE_BYTES;
	setvbuf(stdout, NULL, _IOLBF, 0);
	(void)prctl(PR_SET_NAME, "pts-huge-far", 0, 0, 0);
	CPU_ZERO(&mask);
	CPU_SET(cpu, &mask);
	if (sched_setaffinity(0, sizeof(mask), &mask))
		fail("sched_setaffinity");
	if (sigaction(SIGINT, &action, NULL) ||
	    sigaction(SIGTERM, &action, NULL))
		fail("sigaction");
	functions = calloc(pages_2m, sizeof(*functions));
	order = calloc(pages_2m, sizeof(*order));
	if (!functions || !order)
		fail("allocate function table");
	raw = mmap(NULL, reserve_bytes, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (raw == MAP_FAILED)
		fail("mmap");
	base = (uint8_t *)(((uintptr_t)raw + HUGE_BYTES - 1) & ~(HUGE_BYTES - 1));
	prefix = (size_t)(base - raw);
	suffix = reserve_bytes - prefix - bytes;
	if ((prefix && munmap(raw, prefix)) ||
	    (suffix && munmap(base + bytes, suffix)))
		fail("align VMA");
	if (madvise(base, bytes, MADV_HUGEPAGE))
		fail("MADV_HUGEPAGE");
	for (i = 0; i < pages_2m; i++) {
		uint32_t *words = (uint32_t *)(base + (size_t)i * HUGE_BYTES);

#ifdef __x86_64__
		/* ENDBR64; RET supports IBT-enabled userspace as well. */
		memset(words, 0x90, HUGE_BYTES);
		memcpy(words, "\xf3\x0f\x1e\xfa\xc3", 5);
#else
		for (j = 0; j < HUGE_BYTES / sizeof(*words); j++)
			words[j] = NOP;
		words[0] = BTI_JC;
		words[1] = RET;
#endif
		functions[i] = (entry_fn)words;
		order[i] = i;
		if (madvise(words, HUGE_BYTES, MADV_COLLAPSE))
			fail("MADV_COLLAPSE (actual 2 MiB PMD required)");
	}
	if (mprotect(base, bytes, PROT_READ | PROT_EXEC))
		fail("mprotect RX");
	__builtin___clear_cache((char *)base, (char *)(base + bytes));
	verify_huge(base, pages_2m);
	random_state = 0x9e3779b9U ^ (uint32_t)getpid() ^ cpu;
	for (i = pages_2m - 1; i > 0; i--) {
		unsigned int swap;

		random_state = random_state * 1664525U + 1013904223U;
		j = random_state % (i + 1);
		swap = order[i];
		order[i] = order[j];
		order[j] = swap;
	}
	write_ready(argv[4], cpu, pages_2m, seconds);
	printf("READY cpu=%u pages_2m=%u verified_pages_2m=%u "
	       "anon_huge_kb=%lu pid=%ld\n", cpu, pages_2m, pages_2m,
	       (unsigned long)pages_2m * HUGE_KB, (long)getpid());
	began = monotonic_ns();
	deadline = began + (uint64_t)seconds * 1000000000ULL;
	next_check = began + (uint64_t)CHECK_SECONDS * 1000000000ULL;
	while (!stopping) {
		for (i = 0; i < pages_2m; i++)
			functions[order[i]]();
		cycles++;
		if (cycles & 1023)
			continue;
		now = monotonic_ns();
		if (now >= deadline)
			break;
		if (now >= next_check) {
			verify_huge(base, pages_2m);
			printf("CHECK cpu=%u verified_pages_2m=%u cycles=%" PRIu64
			       " elapsed_seconds=%" PRIu64 "\n",
			       cpu, pages_2m, cycles,
			       (uint64_t)((now - began) / 1000000000ULL));
			next_check = now + (uint64_t)CHECK_SECONDS * 1000000000ULL;
		}
	}
	verify_huge(base, pages_2m);
	printf("DONE cpu=%u verified_pages_2m=%u cycles=%" PRIu64
	       " calls=%" PRIu64 " stopped=%u\n", cpu, pages_2m,
	       cycles, cycles * pages_2m, stopping ? 1U : 0U);
	return 0;
}
