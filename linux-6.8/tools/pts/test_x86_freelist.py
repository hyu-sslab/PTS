#!/usr/bin/env python3
"""Execute the real x86 allocator assembly on the host, without CR3 writes."""
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(platform.machine() in ('x86_64', 'amd64') and shutil.which('cc'),
                     'requires an x86-64 host and C compiler')
class AllocatorTest(unittest.TestCase):
    def test_real_allocator(self):
        source = (ROOT / 'arch/x86_pts/x86_trp.S').read_text()
        macro = source[source.index('.macro PT_IMM_SLOT_OFFSET'):source.index('.endm') + 5]
        functions = []
        for name in ('_tlb_alloc_cr3_entry', '_tlb_free_cr3_entry'):
            start = source.index('\nSYM_CODE_START(' + name + ')') + 1
            end = source.index('SYM_CODE_END(' + name + ')', start)
            body = source[start:end].replace('SYM_CODE_START(' + name + ')', '.globl ' + name + '\n' + name + ':')
            functions.append(body)
        asm = macro + '\n.text\n' + '\n'.join(functions) + '''
.equ CR3_NR_ENTRIES, 78592
.equ CR3_BM_QWORDS, 1228
.equ PT_IMM_VALUE_OFFSET, 2
.bss
.balign 8
.globl cr3_bitmap, cr3_pool_used, cr3_free_head, cr3_next_free
.globl PT_imm_table, pts_cr3_linear
cr3_bitmap: .zero 9824
cr3_free_head: .zero 4
cr3_pool_used: .zero 4
cr3_next_free: .zero 314368
PT_imm_table: .zero 1571840
pts_cr3_linear: .zero 1
.section .note.GNU-stack,"",@progbits
'''
        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
extern long _tlb_alloc_cr3_entry(uint64_t, int);
extern long _tlb_free_cr3_entry(uint64_t);
typedef uint32_t u32;
typedef uint64_t u64;
extern u32 cr3_pool_used, cr3_free_head, cr3_next_free[];
extern bool pts_cr3_linear;
extern unsigned char PT_imm_table[];
extern uint64_t cr3_bitmap[];
#define N 78592
#define PTS_X86_CR3_NR_ENTRIES N
#define PTS_X86_CR3_BITMAP_QWORDS (N / 64)
#define PTS_X86_CR3_PCID_MASK 4095ULL
#define U32_MAX UINT32_MAX
#define BIT_ULL(n) (1ULL << (n))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_store_release(p, v) (*(p) = (v))
#define __ffs64 __builtin_ctzll
#define noinline
#define notrace
static bool pts_cr3_allocator_started;
ALLOCATOR_INIT

static bool reject_update;

struct pts_x86_scan_result {
    int unused;
};

static u64 *pts_x86_pt_imm_value(unsigned long index)
{
    return (u64 *)(PT_imm_table + index * 20 + 2);
}

/* Stub the scanner so a validation failure can be tested without a kernel. */
static int pts_x86_scan_trp_qword_replacement(u64 *target, u64 replacement,
                                              struct pts_x86_scan_result *ignored)
{
    return reject_update ? -EPERM : 0;
}

CHECKED_ALLOCATOR

static uint64_t value(unsigned i) {
    uint64_t v; memcpy(&v, PT_imm_table + i * 20 + 2, 8); return v;
}
int main(int argc, char **argv) {
    unsigned i;
    pts_cr3_linear = argc > 1;
    pts_cr3_allocator_init();
    for (i = 0; i < N; i++) {
        assert(_tlb_alloc_cr3_entry(0x12345000, i & 1) == i);
        assert(value(i) == (0x12345000ULL | ((i & 1) ? ((i + 1024) & 4095) : 0)));
        assert(cr3_pool_used == i + 1);
    }
    assert(_tlb_alloc_cr3_entry(0x1000, 0) == -1);
    assert(_tlb_free_cr3_entry(N) == -1);
    assert(_tlb_free_cr3_entry(UINT64_MAX) == -1);
    /* Evens first: exercise fragmented reuse and both ends of the table. */
    for (i = 0; i < N; i += 2) {
        assert(!_tlb_free_cr3_entry(i));
        assert(!value(i));
        assert(_tlb_free_cr3_entry(i) == -1);
    }
    for (i = 0; i < N / 2; i++) {
        long slot = _tlb_alloc_cr3_entry(0x56789000, 0);
        unsigned expected = pts_cr3_linear ? i * 2 : N - 2 - i * 2;
        assert(slot == expected);
        assert(value(slot) == 0x56789000);
    }
    assert(cr3_pool_used == N);
    pts_cr3_allocator_init();
    assert(_tlb_alloc_cr3_entry(0x1000, 0) == -1);
    for (i = 0; i < N; i++) assert(!_tlb_free_cr3_entry(i));
    assert(cr3_pool_used == 0);
    for (i = 0; i < N / 64; i++) assert(cr3_bitmap[i] == 0);

    /* The checked and legacy entry points share the same slot metadata. */
    unsigned first = pts_cr3_linear ? 0 : N - 1;
    unsigned second = pts_cr3_linear ? 1 : N - 2;
    reject_update = true;
    assert((long)pts_x86_ptlist_add_monitor(0x1000, 0, 0, 0, 0, 0) == -EPERM);
    assert(cr3_pool_used == 0);
    assert(_tlb_alloc_cr3_entry(0x2000, 0) == first);
    reject_update = false;
    assert(pts_x86_ptlist_add_monitor(0x1000, 0, 0, 0, 0, 0) == second);
    assert(cr3_pool_used == 2);
    reject_update = true;
    assert((long)pts_x86_ptlist_free_monitor(first, 0, 0, 0, 0, 0) == -EPERM);
    assert(cr3_pool_used == 2 && value(first) == 0x2000);
    reject_update = false;
    assert(!pts_x86_ptlist_free_monitor(first, 0, 0, 0, 0, 0));
    assert(_tlb_alloc_cr3_entry(0x3000, 0) == first);
    assert(!_tlb_free_cr3_entry(second));
    assert(!pts_x86_ptlist_free_monitor(first, 0, 0, 0, 0, 0));
    assert(cr3_pool_used == 0);
    puts(pts_cr3_linear ? "linear: PASS" : "freelist: PASS");
    return 0;
}
'''
        c_source = (ROOT / 'arch/x86_pts/pts.c').read_text()
        start = c_source.index('static void pts_cr3_allocator_init(void)')
        end = c_source.index('\n}', start) + 2
        harness = harness.replace('ALLOCATOR_INIT', c_source[start:end])
        start = c_source.index('static noinline notrace unsigned long\npts_x86_ptlist_add_monitor')
        end = c_source.index('u64 pts_x86_ptlist_add_checked(', start)
        harness = harness.replace('CHECKED_ALLOCATOR', c_source[start:end])
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            (p / 'allocator.S').write_text(asm)
            (p / 'test.c').write_text(harness)
            subprocess.run(['cc', '-O2', '-no-pie', str(p / 'test.c'), str(p / 'allocator.S'), '-o', str(p / 'test')], check=True)
            subprocess.run([str(p / 'test')], check=True)
            subprocess.run([str(p / 'test'), 'linear'], check=True)


if __name__ == '__main__':
    unittest.main()
