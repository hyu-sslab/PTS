#include <linux/linkage.h>
#include <asm/nospec-branch.h>
#include <asm/segment.h>
#include <asm/asm-offsets.h>
#include <asm/irq_vectors.h>
#include <asm/processor-flags.h>

.macro PT_IMM_SLOT_OFFSET reg tmp
    /*
     * 20-byte PT_imm_table slot:
     *   offset = index * 20 = index * 16 + index * 4
     *
     * Keep this as a macro because the slot size is no longer a power of two.
     */
    movq    \reg, \tmp
    shlq    $4, \reg
    shlq    $2, \tmp
    addq    \tmp, \reg
.endm

.pushsection .trp.text, "ax", @progbits
.balign 0x1000
.globl _tlb_resident_start
_tlb_resident_start:

.balign 0x1000
.globl _tlb_resident_code
_tlb_resident_code:

.globl _tlb_alloc_cr3_entry
SYM_CODE_START(_tlb_alloc_cr3_entry)
    /* rdi: phys, rsi: set_asid */
    cmpb    $0, pts_cr3_linear(%rip)
    jne     .Llinear_select

    /* The PT-list lock serializes free-list and bitmap updates. */
    movl    cr3_free_head(%rip), %r11d
    cmpq    $CR3_NR_ENTRIES, %r11
    jae     .Lbm_fail
    leaq    cr3_bitmap(%rip), %rdx
    lock btsq %r11, (%rdx)
    jc      .Lbm_fail
    leaq    cr3_next_free(%rip), %rdx
    movl    (%rdx, %r11, 4), %eax
    movl    %eax, cr3_free_head(%rip)
    jmp     .Lslot_selected

.Llinear_select:
    leaq    cr3_bitmap(%rip), %rdx
    xorl    %eax, %eax

.Lbm_scan:
    cmpq    $CR3_BM_QWORDS, %rax
    jae     .Lbm_fail

    movq    (%rdx, %rax, 8), %r8
    movq    %r8, %r9
    notq    %r9
    testq   %r9, %r9
    jz      .Lbm_next

    bsfq    %r9, %r10

    lock btsq %r10, (%rdx, %rax, 8)
    jc      .Lbm_scan

    movq    %rax, %r11
    shlq    $6, %r11
    addq    %r10, %r11

.Lslot_selected:
    movq    %rdi, %r8
    testq   %rsi, %rsi
    jz      .Lstore

    movq    %r11, %r9
    addq    $1024, %r9
    andq    $0xfff, %r9
    orq     %r9, %r8

.Lstore:
    /* Store the PTBR into the movabs imm64 field. */
    movq    %r11, %r9
    PT_IMM_SLOT_OFFSET %r9, %rcx
    leaq    PT_imm_table(%rip), %rcx
    movq    %r8, PT_IMM_VALUE_OFFSET(%rcx, %r9)
    incl    cr3_pool_used(%rip)

    movq    %r11, %rax
    ret

.Lbm_next:
    incq    %rax
    jmp     .Lbm_scan

.Lbm_fail:
    movq    $-1, %rax
    ret
SYM_CODE_END(_tlb_alloc_cr3_entry)

	.globl _tlb_free_cr3_entry
SYM_CODE_START(_tlb_free_cr3_entry)
    /* rdi: index */

    /* bounds check: index < CR3_NR_ENTRIES */
    cmpq    $CR3_NR_ENTRIES, %rdi
    jae     .Lfree_fail

    /* word = index >> 6, bit = index & 63 */
    movq    %rdi, %rax
    shrq    $6, %rax                 /* word */
    movq    %rdi, %rcx
    andq    $63, %rcx                /* bit */

    /* atomically clear bitmap bit, old value -> CF */
    leaq    cr3_bitmap(%rip), %rsi
    lock btrq %rcx, (%rsi, %rax, 8)
    jnc     .Lfree_fail              /* already free -> error */

    /* Clear the matching movabs imm64 field before reusing the slot. */
    movq    %rdi, %rax
    PT_IMM_SLOT_OFFSET %rax, %rcx
    leaq    PT_imm_table(%rip), %rsi
    movq    $0, PT_IMM_VALUE_OFFSET(%rsi, %rax)

    decl    cr3_pool_used(%rip)
    cmpb    $0, pts_cr3_linear(%rip)
    jne     .Lfree_done
    movl    cr3_free_head(%rip), %eax
    leaq    cr3_next_free(%rip), %rsi
    movl    %eax, (%rsi, %rdi, 4)
    movl    %edi, cr3_free_head(%rip)
.Lfree_done:
    /* success: return 0 */
    xorq    %rax, %rax
    ret

.Lfree_fail:
    /* error: return -1 */
    movq    $-1, %rax
    ret
SYM_CODE_END(_tlb_free_cr3_entry)

	.globl _tlb_get_cr3_entry
SYM_CODE_START(_tlb_get_cr3_entry)
	/* rdi: index */
    cmpq    $CR3_NR_ENTRIES, %rdi
    jae     .Lget_fail

    movq    %rdi, %rax
    PT_IMM_SLOT_OFFSET %rax, %rdx
    leaq    PT_imm_table(%rip), %rsi
    addq    %rsi, %rax
    leaq    .Lget_imm_loaded(%rip), %r11
    jmp     *%rax

.Lget_imm_loaded:
    ENDBR
    movq    %r10, %rax
    RET

.Lget_fail:
    ud2
SYM_CODE_END(_tlb_get_cr3_entry)

/*
 * NOTE: avoid macro name collisions in .S (preprocessed)
 * Use private names here.
 */
.equ TLB_CR3_NOFLUSH,    0x8000000000000000
.equ TLB_CR3_BASE_MASK,  0x000FFFFFFFFFF000

/*
 * Callers mask IRQs before switching. Successful validation falls through
 * to the inline continuation without a helper return that reads the stack.
 */
.macro PTS_SWITCH_PT tag, diagnostic=0
    movabsq $TLB_CR3_BASE_MASK, %r8

    cmpq    $CR3_NR_ENTRIES, %rdi
	jae     .L__tlb_cr3_bad_index

    /* Fetch the PTBR through its instruction-embedded movabs slot. */
    movq    %rdi, %rax
    PT_IMM_SLOT_OFFSET %rax, %r9
    leaq    PT_imm_table(%rip), %r9
    addq    %r9, %rax
    leaq    .Lpt_imm_initial_loaded\@(%rip), %r11
    jmp     *%rax

.Lpt_imm_initial_loaded\@:
    ENDBR

    orq     %rdx, %r10               /* Add CR3 flags and the PCID */
    orq     %rsi, %r10
    orq     %rcx, %r10

    /* Preserve the exact value written to CR3 across the re-fetch. */
    movq    %r10, %rdx

    .globl \tag\()_start
\tag\()_start:
    .if \diagnostic
    .globl pts_retention_a2
pts_retention_a2:
    .endif
    movq    %r10, %cr3               /* Install CR3 */
    .if \diagnostic
    .globl pts_retention_post_write
pts_retention_post_write:
    .endif

    /* Re-fetch the same instruction slot after the CR3 update. */
    movq    %rdi, %rax
    PT_IMM_SLOT_OFFSET %rax, %r9
    leaq    PT_imm_table(%rip), %r9
    addq    %r9, %rax
    leaq    .Lpt_imm_verify_loaded\@(%rip), %r11
    jmp     *%rax

.Lpt_imm_verify_loaded\@:
    ENDBR

    andq    %r8, %r10                /* re-fetched PTBR address */
    andq    %r8, %rdx                /* written CR3 address */

#ifdef CONFIG_AMD_MEM_ENCRYPT
    /* Mask the AMD SME encryption bit before comparison. */
    movq    sme_me_mask(%rip), %r9
    notq    %r9
    andq    %r9, %r10
    andq    %r9, %rdx
#endif

    cmpq    %rdx, %r10
	jne     .L__tlb_cr3_mismatch

    /* Serialize after successful validation before leaving the critical path. */
    lfence

    .globl \tag\()_end
\tag\()_end:
.endm

    .globl _cr3_write_by_index_with_fields
SYM_CODE_START(_cr3_write_by_index_with_fields)
    push    %r8
    push    %r9
    push    %r10
    push    %r11
    pushfq
    cli
    PTS_SWITCH_PT cr3_critical, 1
    popfq
    pop     %r11
    pop     %r10
    pop     %r9
    pop     %r8
    ret
SYM_CODE_END(_cr3_write_by_index_with_fields)
EXPORT_SYMBOL(_cr3_write_by_index_with_fields);

/* The shared fatal paths align either caller's stack before calling panic. */
.L__tlb_cr3_bad_index:
	movq	%rdi, %rsi
	xorl	%edx, %edx
	xorl	%ecx, %ecx
	leaq	.L__tlb_cr3_panic_msg(%rip), %rdi
	andq	$-16, %rsp
	call	panic
	ud2

.L__tlb_cr3_mismatch:
    .globl pts_retention_abort
pts_retention_abort:
	/* Prepare mismatch arguments for the terminal handler. */
	movq	%rdi, %rsi
	movq	%rdx, %rcx
	movq	%r10, %rdx
	leaq	.L__tlb_cr3_panic_msg(%rip), %rdi
	andq	$-16, %rsp
	.globl pts_retention_abort_call
pts_retention_abort_call:
#ifdef CONFIG_PTS_RETENTION_TEST
	call	pts_retention_abort_dispatch
#else
	call	panic
#endif
	ud2

.L__tlb_cr3_panic_msg:
	.asciz	"TRP: CR3 validation failed idx=%llu read=%#llx expected=%#llx\n"
	.balign 16

/* PTBR readers */
    .globl get_cr3_value
SYM_CODE_START(get_cr3_value)
    ENDBR
    movq    %rdi, %rax
    PT_IMM_SLOT_OFFSET %rax, %r10
    leaq    PT_imm_table(%rip), %r10
    addq    %r10, %rax
    leaq    .Lhelper_get_imm_loaded(%rip), %r11
    jmp     *%rax

.Lhelper_get_imm_loaded:
    ENDBR
    movq    %r10, %rax
    RET
SYM_CODE_END(get_cr3_value)

    .globl get_cr3_value_flag
SYM_CODE_START(get_cr3_value_flag)
    ENDBR
    movq    %rdi, %rax
    PT_IMM_SLOT_OFFSET %rax, %r10
    leaq    PT_imm_table(%rip), %r10
    addq    %r10, %rax
    leaq    .Lhelper_get_flag_imm_loaded(%rip), %r11
    jmp     *%rax

.Lhelper_get_flag_imm_loaded:
    ENDBR
    orq     %rdx, %r10
    orq     %rsi, %r10
    movq    %r10, %rax
    RET
SYM_CODE_END(get_cr3_value_flag)

/* PTS Interrupt */
//.pushsection .entry.text, "ax"

.macro CHECK_CR3_RANGE tag, target
    leaq    \tag\()_start(%rip), %rcx
    cmpq    %rcx, %rax
    jb      1f

    leaq    \tag\()_end(%rip), %rcx
    cmpq    %rcx, %rax
    jae     1f

    jmp     \target
1:
.endm

.macro CHECK_CR3_CRITICAL target
    CHECK_CR3_RANGE cr3_critical, \target
    CHECK_CR3_RANGE __pts_call_common_enter, \target
    CHECK_CR3_RANGE __pts_call_common_leave, \target
.endm

SYM_CODE_START_LOCAL(check_critical_sections)
    pushq   %rax
    pushq   %rcx

    movq    24(%rsp), %rax
    CHECK_CR3_CRITICAL .Lpanic_irq

    popq    %rcx
    popq    %rax
    jmp     asm_common_interrupt

.Lpanic_irq:
//  ud2
    popq    %rcx
    popq    %rax
    jmp     asm_common_interrupt
SYM_CODE_END(check_critical_sections)

.align 64
SYM_CODE_START(my_irq_entries_start)
    .set vector, FIRST_EXTERNAL_VECTOR
    .rept NR_EXTERNAL_VECTORS
        UNWIND_HINT_IRET_REGS
        ENDBR
        pushq $vector
		jmp check_critical_sections
        .p2align 6, 0xcc   /* 64-byte stride */
        .set vector, vector + 1
    .endr
SYM_CODE_END(my_irq_entries_start)

SYM_CODE_START(my_asm_exc_nmi)
    UNWIND_HINT_IRET_ENTRY
    ENDBR

    testb   $3, 8(%rsp)
    jnz     .Lgo_original

    pushq   %rax
    pushq   %rcx

    movq    16(%rsp), %rax
    CHECK_CR3_CRITICAL .Lpanic_nmi

    popq    %rcx
    popq    %rax

.Lgo_original:
    jmp     asm_exc_nmi

.Lpanic_nmi:
    popq    %rcx
    popq    %rax
    jmp     .Lgo_original  
SYM_CODE_END(my_asm_exc_nmi)
    .extern cr3_critical_start
    .extern cr3_critical_end

/* void exception_stub(unsigned long ip);  ip in %rdi */
SYM_CODE_START(exception_stub)
    leaq    cr3_critical_start(%rip), %rax
    cmpq    %rax, %rdi              /* ip < start ? (flags only) */

    leaq    cr3_critical_end(%rip), %rax
    cmpq    %rax, %rdi              /* ip >= end ? (flags only) */

    /* ---- "ASID" compare: use PCID (CR3[11:0]) ---- */
    movq    %cr3, %rax
    andq    $0xfff, %rax            /* pcid */
    cmpq    $1024, %rax             /* compare-only */

    ret
SYM_CODE_END(exception_stub)

SYM_CODE_START(empty_stub)
    ret
SYM_CODE_END(empty_stub)

//.popsection

/*
* u64 __pts_call_common(u64 index, void (*func)(void), unsigned long *vec, u64* idx_ptr, void* sp)
* Common code for calling a function in the context of a specified CR3 index.
*/
SYM_CODE_START(__pts_call_common)
	/* save original caller rsp */
	mov		%rsp, %r11

	/*
	 * Outer calls receive the current CPU's monitor stack. Nested cross-PGD
	 * calls receive NULL and continue below the active PTS frame.
	 */
	test		%r9, %r9
	jz		.Lpts_stack_ready
	mov		%r9, %rsp
.Lpts_stack_ready:
	and		$-16, %rsp

	sub		$128, %rsp

	/* save basic state */
	mov		%r11, 0(%rsp)		/* old rsp */
	mov		%rdi, 8(%rsp)		/* target index */
	mov		%rsi, 16(%rsp)		/* func */
	mov		%rcx, 24(%rsp)		/* idx_ptr */
	mov		%r8, 80(%rsp)		/* old index from C */

	/* save original *idx_ptr value */
	mov		24(%rsp), %rax
	mov		(%rax), %rax
	mov		%rax, 96(%rsp)

	/* load vec[0..5] directly into scratch/save slots */
	mov		0(%rdx), %rax
	mov		%rax, 32(%rsp)
	mov		8(%rdx), %rax
	mov		%rax, 40(%rsp)
	mov		16(%rdx), %rax
	mov		%rax, 48(%rsp)
	mov		24(%rdx), %rax
	mov		%rax, 56(%rsp)
	mov		32(%rdx), %rax
	mov		%rax, 64(%rsp)
	mov		40(%rdx), %rax
	mov		%rax, 72(%rsp)

	/* save current CR3 low 12 bits */
	mov		%cr3, %rax
	and		$0xfff, %rax
	mov		%rax, 88(%rsp)
	/* Make the CR3/bookkeeping transition atomic against maskable IRQs. */
	pushfq
	popq		%rax
	mov		%rax, 104(%rsp)
	cli

	/* switch to target CR3 */
	mov		8(%rsp), %rdi
	xor		%esi, %esi
	xor		%edx, %edx
	xor		%ecx, %ecx
	PTS_SWITCH_PT __pts_call_common_enter

	/* bookkeeping: *idx_ptr = target index */
	mov		8(%rsp), %rax
	mov		24(%rsp), %rcx
	mov		%rax, (%rcx)
	/* Restore the caller interrupt state before invoking the callback. */
	mov		104(%rsp), %rax
	pushq		%rax
	popfq


	/* load function pointer */
	mov		16(%rsp), %r11

	/* load args into rdi..r9 */
	mov		32(%rsp), %rdi
	mov		40(%rsp), %rsi
	mov		48(%rsp), %rdx
	mov		56(%rsp), %rcx
	mov		64(%rsp), %r8
	mov		72(%rsp), %r9

	/* call target */
	call		*%r11

	/* save return value */
	mov		%rax, 32(%rsp)
	/* Atomically restore the caller CR3 and per-thread target. */
	pushfq
	popq		%rax
	mov		%rax, 112(%rsp)
	cli

	/* restore original CR3 */
	mov		80(%rsp), %rdi
	mov		88(%rsp), %rsi
	xor		%edx, %edx
	xor		%ecx, %ecx
	PTS_SWITCH_PT __pts_call_common_leave

	/* restore original *idx_ptr value */
	mov		96(%rsp), %rax
	mov		24(%rsp), %rcx
	mov		%rax, (%rcx)
	/* Preserve the callback outgoing interrupt state. */
	mov		112(%rsp), %rax
	pushq		%rax
	popfq


	/* restore return value */
	mov		32(%rsp), %rax

	/* restore original stack */
	mov		0(%rsp), %rsp
	ret
SYM_CODE_END(__pts_call_common)

/*
 * The instruction-embedded PTBR table stores values in movabs imm64
 * fields. Adding or freeing entries patches the field, and CR3 switching
 * and getters retrieve the value by executing the matching slot.
 *
 * Slot layout (20 bytes):
 *   movabsq $ptbr, %r10
 *   jmp *%r11
 *   padding
 *
 * The imm64 field starts at slot+2.  With a 20-byte slot, not every imm64
 * field is naturally 8-byte aligned; x86 permits the resulting unaligned
 * 64-bit stores used by add/free.
 *
 * Current capacity is 78,592 PTBR immediates:
 *   20-byte slot * 78,592 entries = 1,571,840 bytes.
 * This is 1 KiB below 1.5 MiB, while keeping the entry count divisible by 64
 * for the allocation bitmap.
 */
.equ PT_IMM_ENTRY_SIZE,  20
.equ PT_IMM_NR_ENTRIES,  78592
.equ PT_IMM_VALUE_OFFSET, 2

.balign 16
.globl PT_imm_table
PT_imm_table:
.rept PT_IMM_NR_ENTRIES
	.byte	0x49, 0xba		/* movabsq imm64, %r10 */
	.quad	0
	.byte	0x41, 0xff, 0xe3	/* jmp *%r11 */
	.fill	7, 1, 0x90
.endr
.globl PT_imm_table_end
PT_imm_table_end:


.balign 0x1000
.globl _tlb_resident_code_end
_tlb_resident_code_end:
.popsection

.pushsection .trp.bss, "aw", @nobits
.balign 0x1000
.globl _tlb_resident_data
_tlb_resident_data:

.equ CR3_NR_ENTRIES,   PT_IMM_NR_ENTRIES                     /* 78592 */
.equ CR3_BM_QWORDS,    (CR3_NR_ENTRIES / 64)                 /* 1228 */

    .globl cr3_bitmap
cr3_bitmap:
    .zero (CR3_BM_QWORDS * 8)

    .align 4096
    .globl my_idt_table
my_idt_table:
    .space 4096

.balign 0x1000
.globl _tlb_resident_data_end
_tlb_resident_data_end:
.popsection

.globl _tlb_resident_end
_tlb_resident_end:

/* Free-list links and occupancy are mutable data outside the executable TRP. */
.pushsection .bss, "aw", @nobits
.balign 4
.globl cr3_free_head, cr3_next_free, cr3_pool_used
cr3_free_head:
    .zero 4
cr3_pool_used:
    .zero 4
cr3_next_free:
    .zero (CR3_NR_ENTRIES * 4)
.popsection
