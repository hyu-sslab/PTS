/* SPDX-License-Identifier: GPL-2.0-only */
/* TRP-specific TLB resident code and data sections. */

#include <linux/linkage.h>
#include <asm/mmu.h>
#include <asm/assembler.h>
#include <asm/asm-offsets.h>
#include <asm/memory.h>
#include <asm/pts.h>

.section .trp.text, "ax", %progbits
	.align 21 // Align data in 2MB
.globl _tlb_resident_start
_tlb_resident_start:

.equ TTBR_NR_ENTRIES,        PTS_TTBR_NR_ENTRIES
.equ TTBR_BM_QWORDS,         (TTBR_NR_ENTRIES / 64)                   /* 1216 */
.equ TTBR_EXEC_ENTRY_SIZE,   PTS_TTBR_EXEC_ENTRY_SIZE
.equ TTBR_EXEC_LIST_BYTES,   (TTBR_NR_ENTRIES * TTBR_EXEC_ENTRY_SIZE) /* 1520KiB */

	.macro ttbr_slot_addr base, index, dst
	add	\dst, \base, \index, lsl #4
	add	\dst, \dst, \index, lsl #2
	.endm

	.macro ttbr_flush_slot slot
	dsb	ishst
	dc	cvau, \slot
	add	x15, \slot, #(TTBR_EXEC_ENTRY_SIZE - 1)
	dc	cvau, x15
	dsb	ish
	ic	ivau, \slot
	ic	ivau, x15
	dsb	ish
	isb
	.endm

	.macro ttbr_patch_slot_noflush ttbr, slot
	movz	w13, #0x0002
	movk	w13, #0xd280, lsl #16
	and	x14, \ttbr, #0xffff
	orr	w13, w13, w14, lsl #5
	str	w13, [\slot, #0]

	movz	w13, #0x0002
	movk	w13, #0xf2a0, lsl #16
	ubfx	x14, \ttbr, #16, #16
	orr	w13, w13, w14, lsl #5
	str	w13, [\slot, #4]

	movz	w13, #0x0002
	movk	w13, #0xf2c0, lsl #16
	ubfx	x14, \ttbr, #32, #16
	orr	w13, w13, w14, lsl #5
	str	w13, [\slot, #8]

	movz	w13, #0x0002
	movk	w13, #0xf2e0, lsl #16
	ubfx	x14, \ttbr, #48, #16
	orr	w13, w13, w14, lsl #5
	str	w13, [\slot, #12]

	movz	w13, #0x0220
	movk	w13, #0xd61f, lsl #16
	str	w13, [\slot, #16]
	.endm

	.macro ttbr_patch_slot ttbr, slot
	ttbr_patch_slot_noflush \ttbr, \slot
	ttbr_flush_slot \slot
	.endm

	.macro ttbr_clear_slot_noflush slot
	stp	xzr, xzr, [\slot]
	str	wzr, [\slot, #16]
	.endm

	.macro ttbr_exec_slot_nosync slot
	adr	x17, 999f
	br	\slot
999:
	.endm

	/*
	 * Runtime slot publication performs the D-to-I cache synchronization on
	 * the writer.  The executing PE still needs a context synchronization
	 * event before its first fetch of the updated slot.
	 */
	.macro ttbr_exec_slot slot
	isb
	ttbr_exec_slot_nosync \slot
	.endm

	.align 12
	.globl ttbr_exec_list
ttbr_exec_list:
	.zero TTBR_EXEC_LIST_BYTES
	.globl ttbr_exec_list_end
ttbr_exec_list_end:

.section .trp.bss, "aw", %nobits
	.align 12 // Align data in 4KB
.globl _tlb_resident_data
_tlb_resident_data:

	.align 3
	.globl ttbr_bitmap
ttbr_bitmap:
	.zero (TTBR_BM_QWORDS * 8) /* 9728 bytes */

	/* Two heads followed by one 32-bit link for each index. Zero is empty. */
	.globl pts_ttbr_free_head
pts_ttbr_free_head:
	.zero (PTS_TTBR_NR_POOLS * 4)
	.globl pts_ttbr_next_free
pts_ttbr_next_free:
	.zero (TTBR_NR_ENTRIES * 4)
#ifdef CONFIG_PTS_TEST
	.globl pts_ttbr_pool_used
pts_ttbr_pool_used:
	.zero (PTS_TTBR_NR_POOLS * 4)
#endif

	.globl monitor_pgd_index
monitor_pgd_index:
	.quad 0
	.align 12 // Align data in 4KB
.globl _tlb_resident_data_end
_tlb_resident_data_end:

.section .trp.text, "ax", %progbits
	.align 12 // Align code in 4KB

.globl _tlb_resident_code
_tlb_resident_code:
/*
* void _trp_init()
* Initialize kernel pgd in ttbr_exec_list
* 0: swapper, 1: tramp, 2: reserved, 3: idmap
*
* Called from pts_init() after paging_init().
* Must convert virtual addresses to physical using kimage_voffset.
*/
SYM_CODE_START(_trp_init)
	/* Load kimage_voffset for VA to PA conversion */
	adr_l	x4, kimage_voffset
	ldr	x4, [x4]			// x4 = kimage_voffset

	adrp    x6, ttbr_exec_list
	add     x6, x6, :lo12:ttbr_exec_list

	/* Index 0: swapper_pg_dir */
	adrp    x3, swapper_pg_dir
	add     x3, x3, :lo12:swapper_pg_dir
	sub     x3, x3, x4			// x3 = phys addr of swapper_pg_dir
	phys_to_ttbr x2, x3
	mov	x12, x6
	ttbr_patch_slot x2, x12		// ttbr_exec_list[0] = swapper

	/* Index 1: trampoline slot */
	add     x3, x0, #PAGE_SIZE
	phys_to_ttbr x2, x3
	add	x12, x6, #TTBR_EXEC_ENTRY_SIZE
	ttbr_patch_slot x2, x12		// ttbr_exec_list[1] = tramp

	/* Index 2: reserved_pg_dir */
	adrp    x3, reserved_pg_dir
	add     x3, x3, :lo12:reserved_pg_dir
	sub     x3, x3, x4			// x3 = phys addr of reserved_pg_dir
	phys_to_ttbr x2, x3
	add	x12, x6, #(TTBR_EXEC_ENTRY_SIZE * 2)
	ttbr_patch_slot x2, x12		// ttbr_exec_list[2] = reserved

	/* Index 3: idmap (init_idmap_pg_dir) */
	adrp    x0, init_idmap_pg_dir
	add     x0, x0, :lo12:init_idmap_pg_dir
	sub     x0, x0, x4			// x0 = phys addr of init_idmap_pg_dir
	phys_to_ttbr x2, x0
	add	x12, x6, #(TTBR_EXEC_ENTRY_SIZE * 3)
	ttbr_patch_slot x2, x12		// ttbr_exec_list[3] = idmap

	/* Mark reserved entries (0-3) as used in the bitmap */
	adrp    x3, ttbr_bitmap
	add     x3, x3, :lo12:ttbr_bitmap
	mov     x5, #0xF                 // bits 0..3 set
	str     x5, [x3]

	ret
SYM_CODE_END(_trp_init)

/*
* u64 _ttbr_add_entry(u64 ptbr_address, bool set_asid,
*                     u16 asid_base, u16 asid_slots, u16 asid_stride,
*                     bool linear)
* ABI:
* x0: ptbr address with asid
* x1: set_asid
* x2: PTS ASID base
* x3: PTS private slot count
* x4: PTS ASID stride
* x5: select the linear-search measurement control
* The caller holds list_lock with IRQs masked and has entered the writer view.
*/
SYM_CODE_START(_ttbr_add_entry)
#ifdef CONFIG_PTS_TEST
	and	x17, x3, #0xffff	// preserve the private slot count
#endif
	and	x1, x1, #1		// set_asid is also the pool number
	and	x15, x4, #0xffff	// preserve the runtime ASID stride
	adrp	x16, ttbr_exec_list
	add	x16, x16, :lo12:ttbr_exec_list
	adrp	x3, ttbr_bitmap
	add		x3, x3, :lo12:ttbr_bitmap

#ifdef CONFIG_PTS_TEST
	tbnz	w5, #0, .Lttbr_linear
#endif
	adr_l	x9, pts_ttbr_free_head
	add	x9, x9, x1, lsl #2
	ldr	w8, [x9]
	cbz	w8, .Lttbr_full

	/* Pop a free index. Once reserved, index publication cannot fail. */
	adr_l	x10, pts_ttbr_next_free
	ldr	w6, [x10, x8, lsl #2]
	str	w6, [x9]
	lsr	x9, x8, #6
	add	x11, x3, x9, lsl #3
	and	x7, x8, #63
	mov	x6, #1
	lsl	x6, x6, x7
	ldr	x5, [x11]
	orr	x5, x5, x6
	str	x5, [x11]

#ifdef CONFIG_PTS_TEST
	b	.Lttbr_publish
.Lttbr_linear:
	/* Linear-search control for same-build A/B measurements. */
	/* Keep ordinary mm PGDs out of the ASID-indexed PTS slot range. */
	cbz	x1, 0f
	add	x10, x17, #63
	lsr	x10, x10, #6
	mov	x9, #0
	b	1f
0:	mov	x10, #TTBR_BM_QWORDS    // total qwords in bitmap
	add	x9, x17, #63
	lsr	x9, x9, #6

/*
 * Scan bitmap for a zero bit (free entry), set it atomically,
 * then patch ttbr_exec_list[idx] as an executable TTBR slot and return idx.
 */
1:  cmp     x9, x10
	b.hs    .Lttbr_full            // no more words -> return -1

	add     x11, x3, x9, lsl #3   // x11 = &bitmap[word]
	ldr     x5, [x11]
	mvn     x6, x5                // free bits become 1
	cbz     x6, 7f                // word full, next word

	// Find lowest set bit in x6 (first free slot in this word)
	rbit    x6, x6
	clz     x7, x6                // bit position 0..63

/* Attempt to set the bit with LL/SC */
2:  ldaxr   x5, [x11]
	mvn     x6, x5
	cbz     x6, 7f                // someone filled it; retry next word
	rbit    x6, x6
	clz     x7, x6
	mov     x6, #1
	lsl     x6, x6, x7            // x6 = 1 << bit
	tst     x5, x6
	b.ne    2b                    // bit turned busy; retry same word
	orr     x8, x5, x6            // set bit
	stlxr   w12, x8, [x11]
	cbnz    w12, 2b               // store failed; retry

	// Compute global index: idx = word*64 + bit
	mov     x8, x9
	lsl     x8, x8, #6
	add     x8, x8, x7

	// Enforce bounds (should hold because bitmap size matches)
	cmp     x8, #PTS_TTBR_FIRST_DYNAMIC
	b.lo    8f                    // shouldn't happen if reserved bits were pre-set
	mov_q	x4, TTBR_NR_ENTRIES
	cmp     x8, x4
	b.hs    8f

	/* ASID-tagged PTS entries must stay inside the reserved ASID window. */
	cbz	x1, .Lttbr_publish
	cmp	x8, x17
	b.hs	8f
	b	.Lttbr_publish

8:  // Out-of-range (defensive); clear bit back and continue scan
	ldaxr   x5, [x11]
	bic     x5, x5, x6
	stlxr   w12, x5, [x11]
	cbnz    w12, 8b

7:  add     x9, x9, #1
	b       1b

.Lttbr_publish:
	adr_l	x10, pts_ttbr_pool_used
	add	x10, x10, x1, lsl #2
	ldr	w11, [x10]
	add	w11, w11, #1
	str	w11, [x10]
#endif

	//Encode ASID as index if requested
	cbz	 x1, 6f                // skip ASID encoding if set_asid is zero
	// Set ASID in TTBR: bits [63:48] ASID is base + index * stride
	and	x4, x2, #0xffff
	madd	x4, x8, x15, x4
	bfi	x0, x4, #48, #16
6:
	ttbr_slot_addr x16, x8, x12
	/* pts_clean_ttbr_exec_slot() performs the runtime cache publication. */
	ttbr_patch_slot_noflush x0, x12
	mov     x0, x8
	ret

.Lttbr_full:
	mov     x0, #-1
	ret
SYM_CODE_END(_ttbr_add_entry)

/* The caller validates the index and keeps it allocated until synchronization. */
SYM_CODE_START(_ttbr_invalidate_entry)
	adrp	x16, ttbr_exec_list
	add	x16, x16, :lo12:ttbr_exec_list
	ttbr_slot_addr x16, x0, x12
	ttbr_clear_slot_noflush x12
	ret
SYM_CODE_END(_ttbr_invalidate_entry)

/*
* u64 _ttbr_get_entry(u64 ttbr_index)
* ABI:
* x0: ttbr_index
*/
SYM_CODE_START(_ttbr_get_entry)
	adrp	x1, ttbr_exec_list
	add	x1, x1, :lo12:ttbr_exec_list

	ttbr_slot_addr x1, x0, x1
	ldr	w2, [x1]
	cbz	w2, 1f
	ttbr_exec_slot x1
	mov	x0, x2
	ret

1:	mov	x0, xzr
	ret
SYM_CODE_END(_ttbr_get_entry)


/*
* void _ttbr0_install_reserved_pg_dir()
* x0, x1, x2: tmp
*/
SYM_CODE_START(_ttbr0_install_reserved_pg_dir)
	mov     x0, #0 // ttbr0_el1
	mov     x1, #2 // index 2 = reserved

	adrp	x2, ttbr_exec_list
	add	x2, x2, :lo12:ttbr_exec_list
	add	x2, x2, #(TTBR_EXEC_ENTRY_SIZE * 2)
	ttbr_exec_slot x2

	b       _ttbr_write
SYM_CODE_END(_ttbr0_install_reserved_pg_dir)

/*
 * void _ttbr1_write_by_index(u64 pgd_index)
 *
 * ABI:
 * x0: pgd_index
 * x1, x2: tmp
 */
SYM_CODE_START(_ttbr1_write_by_index)
	/* 1. x2 = ttbr_exec_list[pgd_index] */
	mov     x1, x0 // x1 = pgd_index
	mov     x0, #1 // ttbr1_el1

	adrp	x2, ttbr_exec_list
	add	x2, x2, :lo12:ttbr_exec_list
	ttbr_slot_addr x2, x1, x2
	ttbr_exec_slot x2

	b       _ttbr_write
SYM_CODE_END(_ttbr1_write_by_index)

/*
 * void _ttbr1_write_by_index_with_fields(u64 pgd_index, u16 asid, u16 cnp)
 *
 * ABI:
 * x0: pgd_index
 * x1: ASID
 * x2: cnp
 * x3: tmp
 */
SYM_CODE_START(_ttbr1_write_by_index_with_fields)
	mov	x3, x2				// x3 = CnP
	adrp	x2, ttbr_exec_list
	add	x2, x2, :lo12:ttbr_exec_list
	ttbr_slot_addr x2, x0, x2
	ttbr_exec_slot x2			// x2 = ttbr_exec_list[x0]

	// Clear old ASID
	cbz     x1, 1f
	ubfx    x2, x2, #0, #48        // Clear ASID bits [63:48]

	// Set ASID in TTBR1: bits [63:48]
	and		x1, x1, #0xFFFF		// Ensure ASID is 16-bits
	bfi     x2, x1, #48, #16	// Set ASID bits [63:48]
1:
	// Set CnP in TTBR1: bit 0 (TTBR_CNP_BIT)
	bfi    x2, x3, #0, #1    // Set CnP bit (bit 0) as per x3

	/* 2. Write to TTBR1 */
	mov     x1, x0 // x1 = pgd_index
	mov     x0, #1 // ttbr1_el1
	b       _ttbr_write
SYM_CODE_END(_ttbr1_write_by_index_with_fields)

/*
 * void _ttbr0_write_by_index_with_fields(u64 pgd_index, u16 asid, u16 cnp)
 *
 * ABI:
 * x0: pgd_index
 * x1: ASID
 * x2: cnp
 * x3: tmp
 */
SYM_CODE_START(_ttbr0_write_by_index_with_fields)
	mov     x3, x2
	adrp	x2, ttbr_exec_list
	add	x2, x2, :lo12:ttbr_exec_list
	ttbr_slot_addr x2, x0, x2
	ttbr_exec_slot x2			// x2 = ttbr_exec_list[x0]

	// Clear old ASID
	lsl	x2, x2, #16
	lsr		x2, x2, #16			// Clear ASID bits [63:48]

	// Set ASID in TTBR0: bits [63:48]
	and		x1, x1, #0xFFFF		// Ensure ASID is 16-bits
	bfi     x2, x1, #48, #16	// Set ASID bits [63:48]

	// Set CnP in TTBR0: bit 0 (TTBR_CNP_BIT)
	bic		x2, x2, #TTBR_CNP_BIT	// Clear CnP bit (bit 0)
	and		x3, x3, #1		// Keep only LSB of cnp
	orr		x2, x2, x3		// Set CnP if requested

	// 2. Write to TTBR0
	mov     x1, x0 // x1 = pgd_index
	mov     x0, #0 // ttbr0_el1
	b       _ttbr_write
SYM_CODE_END(_ttbr0_write_by_index_with_fields)

write_ttbr_panic_msg:
	.asciz "TRP: TTBR mismatch idx=%llu read=%#llx exp=%#llx\n"

#ifdef CONFIG_PTS_RETENTION_TEST
/*
 * The diagnostic kernel serializes the protected TTBR1 interval with host
 * EL1 broadcast invalidations.  Keep the acquisition before the actual
 * TTBR write; the validation and abort instructions below remain together.
 * The lock word is outside TRP so a decoy mapping cannot hide its state.
 */
.macro pts_trp_guard_enter
	adrp	x6, pts_trp_tlbi_guard
	add	x6, x6, :lo12:pts_trp_tlbi_guard
	mov	w8, #1
.Lpts_guard_retry\@:
	ldaxr	w7, [x6]
	cbnz	w7, .Lpts_guard_busy\@
	stxr	w9, w8, [x6]
	cbnz	w9, .Lpts_guard_retry\@
	b	.Lpts_guard_acquired\@
.Lpts_guard_busy\@:
	clrex
	yield
	b	.Lpts_guard_retry\@
.Lpts_guard_acquired\@:
	/* The experiment wrapper marks ownership for abort/decoy recovery. */
	movz	x16, #0x7453
	movk	x16, #0x5054, lsl #16
	cmp	x19, x16
	b.ne	.Lpts_guard_no_wrapper\@
	movz	x19, #0x7454
	movk	x19, #0x5054, lsl #16
.Lpts_guard_no_wrapper\@:
	isb
.endm

.macro pts_trp_guard_exit
	adrp	x6, pts_trp_tlbi_guard
	add	x6, x6, :lo12:pts_trp_tlbi_guard
	stlr	wzr, [x6]
	movz	x16, #0x7454
	movk	x16, #0x5054, lsl #16
	cmp	x19, x16
	b.ne	.Lpts_guard_no_wrapper\@
	movz	x19, #0x7455
	movk	x19, #0x5054, lsl #16
.Lpts_guard_no_wrapper\@:
.endm
#endif
/*
* x0: TTBR num (0=TTBR0, 1=TTBR1)
* x1: ttbr index
* x2: ttbr address
* x3: tmp
*/
SYM_CODE_START(_ttbr_write)
	mrs	x4, daif		// Save DAIF
	msr	daifset, #15
_CRITICAL_SECTION_START:
	cmp	x1, #3
	beq	.error // Shouldn't allow idmap (index 3) to be written using trp functions.
	cbz	x0, 1f
#ifdef CONFIG_PTS_RETENTION_TEST
	/* Ordinary callers already masked DAIF above; direct A2 needs its own. */
	b	.Lpts_ttbr1_guard_start
#endif
	.global pts_retention_a2
pts_retention_a2:
#ifdef CONFIG_PTS_RETENTION_TEST
	/* Direct A2 entry must also acquire the exclusion, not just callers. */
	mrs	x4, daif
	msr	daifset, #15
.Lpts_ttbr1_guard_start:
	pts_trp_guard_enter
	.global pts_retention_ttbr_write
pts_retention_ttbr_write:
#endif
	msr	ttbr1_el1, x2
	.global pts_retention_post_write
pts_retention_post_write:
	isb
	b	2f
1:
#ifdef CONFIG_PTS_RETENTION_TEST
	pts_trp_guard_enter
#endif
	msr	ttbr0_el1, x2
	isb
2:
	/* Verify the write */
	mov     x5, x2		// x5 = written ptbr value
	adrp	x0, ttbr_exec_list
	add	x0, x0, :lo12:ttbr_exec_list
	ttbr_slot_addr x0, x1, x0
	/* The TTBR write's ISB above already synchronized this PE. */
	ttbr_exec_slot_nosync x0	// x2 = ttbr_exec_list[index]

	/* Mask out CnP bit (bit 0) from both values before comparison */
	bic	x2, x2, #1	// Clear CnP bit (bit 0) from list value
	bic	x3, x5, #1	// Clear CnP bit (bit 0) from written value

	// Mask out ASID bits [63:48] from both values before comparison
	ubfx    x2, x2, #0, #48        // Clear ASID bits [63:48] from list value
	ubfx    x3, x3, #0, #48        // Clear ASID bits [63:48] from written value

	cmp     x2, x3          // Compare readback vs expected
	b.ne	.error         // If any bits differ, it's an error
	sb
_CRITICAL_SECTION_END:
#ifdef CONFIG_PTS_RETENTION_TEST
	pts_trp_guard_exit
#endif
	msr	daif, x4	// Restore DAIF
	ret

.error:
	.global pts_retention_abort
pts_retention_abort:
	adrp    x0, write_ttbr_panic_msg
	add     x0, x0, :lo12:write_ttbr_panic_msg
	/* x0=fmt, x1=index, x2=readback, x3=expected */
	.global pts_retention_abort_call
pts_retention_abort_call:
#ifdef CONFIG_PTS_RETENTION_TEST
	bl pts_retention_abort_dispatch
#else
	bl panic
#endif
	ret
SYM_CODE_END(_ttbr_write)

exception_in_critical_section_msg:
	.asciz "TRP: Exception occurred in TLB resident critical section!\n"
bad_stack_msg:
	.asciz "TRP: Can't check exception origin due to bad stack!\n"
// Macro for exception vector table
.macro trp_ventry idx
	.align 7
	stp x0, x1, [sp, #-16]!
	mrs x0, ttbr1_el1	// Get current TTBR1 into x0
	lsr x0, x0, #48
	cmp x0, #0xF000
	beq 1000f

	mrs x0, elr_el1	// Get faulting PC into x0

	adrp x1, _CRITICAL_SECTION_START
	add x1, x1, :lo12:_CRITICAL_SECTION_START
	cmp x0, x1
	b.lo 1000f	// If PC < start (unsigned), not in critical section

	adrp x1, _CRITICAL_SECTION_END
	add x1, x1, :lo12:_CRITICAL_SECTION_END
	cmp x0, x1
	b.hs 1000f	// If PC >= end (unsigned), not in critical section
	// Panic on an exception in the critical section.
0:
	ldp x0, x1, [sp], #16
	adrp    x0, exception_in_critical_section_msg
	add     x0, x0, :lo12:exception_in_critical_section_msg
	bl panic
	eret
1000:
	// Defer to the kernel vector.
	ldp x0, x1, [sp], #16
	b vectors + (\idx * 128)
.endm

	.align 12
SYM_CODE_START(__trp_vectors)
	trp_ventry 0
	trp_ventry 1
	trp_ventry 2
	trp_ventry 3
	trp_ventry 4
	trp_ventry 5
	trp_ventry 6
	trp_ventry 7
	trp_ventry 8
	trp_ventry 9
	trp_ventry 10
	trp_ventry 11
	trp_ventry 12
	trp_ventry 13
	trp_ventry 14
	trp_ventry 15
SYM_CODE_END(__trp_vectors)

SYM_CODE_START(exception_stub)
.handler_start:
    stp x0, x1, [sp, #-16]!
	mrs x0, ttbr1_el1	// Get current TTBR1 into x0
	lsr x0, x0, #48
	cmp x0, #0xF000
	beq 1000f

	mrs x0, elr_el1	// Get faulting PC into x0
	adrp x1, _CRITICAL_SECTION_START
	add x1, x1, :lo12:_CRITICAL_SECTION_START
	cmp x0, x1
	b.lo 1000f	// If PC < start (unsigned), not in critical section

	adrp x1, _CRITICAL_SECTION_END
	add x1, x1, :lo12:_CRITICAL_SECTION_END
	cmp x0, x1
	b.hs 1000f	// If PC >= end (unsigned), not in critical section
	// Panic on an exception in the critical section.
0:
	ldp x0, x1, [sp], #16
	adrp    x0, exception_in_critical_section_msg
	add     x0, x0, :lo12:exception_in_critical_section_msg
	bl panic
	ret
1000:
	// Return to the caller for other exceptions.
	ldp x0, x1, [sp], #16
.handler_end:
    ret
SYM_CODE_END(exception_stub)

SYM_CODE_START(smc_perf_stub)
    isb
    mrs x3, cntvct_el0
.smc_start:
	smc #0
.smc_end:
	isb
    mrs x4, cntvct_el0
    sub x5, x4, x3
    mov x0, x5 // Save elapsed time in x0 for return value
    ret
SYM_CODE_END(smc_perf_stub)

/*
* u64 __pts_call_common(u64 index, void (*func)(void), unsigned long *vec, u64* idx_ptr, void* sp)
* Common code for calling a function in the context of a specified TTBR index.
*/
SYM_CODE_START(__pts_call_common)
	// x0: index, x1: func, x2: vec ptr, x3: idx_ptr, x4: sp

	/* Load vector elements onto registers */
	ldp x5, x6, [x2, #0]
	ldp x7, x8, [x2, #16]
	ldp x9, x10, [x2, #32]

	/* save old sp*/
	mov x11, sp
	/*
	 * An outer PTS call gets a per-CPU stack which is guaranteed to be
	 * mapped by every private TTBR.  Nested cross-TTBR calls pass NULL and
	 * must keep using the already active PTS stack.
	 */
	cbz x4, 1f
	mov sp, x4
1:
	/* Reserve the 112-byte gate frame, including alignment padding. */
	sub sp, sp, #16*7

	/* Save the args onto new stack */
	stp x11, x0, [sp, #0] /* push old sp, index */
	stp x1, x3, [sp, #16] /* push func, idx_ptr */

	/* Save caller context registers on new stack */
	stp x5, x6, [sp, #32]
	stp x7, x8, [sp, #48]
	stp x9, x10, [sp, #64]

	/* Save previous TTBR index and ASID to restore later */
	ldr x0, [x3] /* load idx_ptr to x0 */
	mrs x1, ttbr1_el1
	lsr x1, x1, #48 /* extract ASID from TTBR1 */
	stp x0, x1, [sp, #80] /* push saved index and ASID */

	/* Save lr for return address */
	str x30, [sp, #96]

	/* Publish the target index while the current task page is mapped. */
	ldr x0, [sp, #8] /* load index */
	ldr x1, [sp, #24] /* x1 = idx_ptr */
	str x0, [x1] /* *idx_ptr = index */

	/* switch to target TTBR */
	mov x1, xzr
	mov x2, xzr
	bl _ttbr1_write_by_index_with_fields

#ifdef CONFIG_PTS_RETENTION_TEST
	/*
	 * The ordinary root's global RX TRP entry can shadow the monitor
	 * root's private 4 KiB writable view.  Drop it on this PE only after
	 * entering the monitor root, before any monitor function writes TRP.
	 */
	ldr x11, [sp, #8]
	adrp x12, monitor_pgd_index
	add x12, x12, :lo12:monitor_pgd_index
	ldr x12, [x12]
	cmp x11, x12
	b.ne .Lpts_no_monitor_tlbi
	dsb nshst
	tlbi vmalle1
	dsb nsh
	isb
.Lpts_no_monitor_tlbi:
#endif

	/* load func ptr */
	ldr x6, [sp, #16]
	/* load 6 args into x0~x5 */
	ldp x0, x1, [sp, #32]

	ldp x2, x3, [sp, #48]
	ldp x4, x5, [sp, #64]

	/* call target */
	blr x6

	/* save return value */
	str x0, [sp, #32] /* save return value in stack arg0 slot */

	/* restore original TTBR */
	ldp x0, x1, [sp, #80] /* load prev_index, prev_asid */
	mov x2, xzr
	bl _ttbr1_write_by_index_with_fields
	ldr x0, [sp, #80] /* reload prev_index to x0 for potential changes */
	ldr x1, [sp, #24] /* load idx_ptr to x1 for potential changes */
	str x0, [x1] /* *idx_ptr = prev_index */

	/* restore lr */
	ldr x30, [sp, #96]

	/* restore return value in x0 */
	ldr x0, [sp, #32]

	/*switch back to original stack*/
	ldr x1, [sp] /* pop old sp */
	mov sp, x1
	ret
SYM_CODE_END(__pts_call_common)

.globl _tlb_resident_code_end
_tlb_resident_code_end:

.globl _tlb_resident_end
_tlb_resident_end:
