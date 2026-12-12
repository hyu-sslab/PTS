/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>
#include <asm/segment.h>
#include <asm/nospec-branch.h>
#include <asm/processor-flags.h>

/*
 * Never put these stubs in .trp: both roots map them identically. r12-r15,
 * rbx and rbp are reserved across the real A2/validation/abort sequence.
 * No logging, PMU access or counters occur in that interval.
 */
.text
.balign 16
SYM_CODE_START(pts_retention_trial)
	ENDBR
	pushq %rbp
	pushq %rbx
	pushq %r12
	pushq %r13
	pushq %r14
	pushq %r15
	subq $24, %rsp
	sidt (%rsp)
	pushfq
	cli
	movq %rsp, %r14
	movq %cr3, %r13
	movabsq $0x5054537452505445, %r12
	movq %rsi, %rbx
	movq %rdx, %rbp
	movq %rcx, %r15
	/* 24..31 is unused frame space, below the saved callee registers. */
	movq %cr4, %r9
	movq %r9, 24(%r14)
	testq $X86_CR4_PGE, %r9
	jz .Linvalid_pge
	lidt (%r8)
	testq %rbp, %rbp
	jnz .Lpositive
	/* Enter the actual CR3 write directly, with the registers A2 needs. */
	movq %rdi, %r10
	movq %rdi, %rdx
	xorl %edi, %edi               /* re-fetch existing PTList slot zero */
	movabsq $0x000ffffffffff000, %r8
	leaq pts_retention_a2(%rip), %rax
	testq %rbx, %rbx
	cmovzq %rax, %rbx
	movq %rbx, %r11                /* page-chain base, consumed before A2 */
	jmp *%rbx                     /* chain's last instruction is jmp *%rax */
.Lpositive:
	/* Control only: force a new-mapping fetch, excluded from N_main. */
	movq %rdi, %cr3
	movq 24(%r14), %rcx
	andq $~X86_CR4_PGE, %rcx
	movq %rcx, %cr4
	movq 24(%r14), %rcx
	movq %rcx, %cr4
	jmp *%rbp
.Linvalid_pge:
	movl $4, %eax
	xorl %r10d, %r10d
	xorl %r11d, %r11d
	xorl %r9d, %r9d
	xorl %r8d, %r8d
	jmp .Lreturn_trusted
SYM_CODE_END(pts_retention_trial)

SYM_CODE_START(pts_retention_abort_dispatch)
	movabsq $0x5054537452505445, %rax
	cmpq %rax, %r12
	jne .Lordinary_panic
	/* A cookie alone is not sufficient to intercept a real kernel abort. */
	sidt -16(%rsp)
	leaq pts_retention_idt(%rip), %rax
	cmpq %rax, -14(%rsp)
	jne .Lordinary_panic
	movl $1, %eax
	xorl %r10d, %r10d
	xorl %r11d, %r11d
	xorl %r9d, %r9d
	xorl %r8d, %r8d
	jmp .Lrecover
.Lordinary_panic:
	jmp panic
SYM_CODE_END(pts_retention_abort_dispatch)

/* All 256 IDT entries have a distinct fixed-size stub outside TRP. */
.balign 32
SYM_CODE_START(pts_retention_vectors)
.set vector, 0
.rept 256
	.if (vector != 8) && (vector != 10) && (vector != 11) && (vector != 12) && (vector != 13) && (vector != 14) && (vector != 17) && (vector != 21) && (vector != 29) && (vector != 30)
	pushq $0
	.endif
	pushq $vector
	jmp .Lexception
	.balign 32, 0xcc
	.set vector, vector + 1
.endr
SYM_CODE_END(pts_retention_vectors)

.Lexception:
	/* vector, error, RIP, CS, RFLAGS, old RSP, old SS */
	movq 0(%rsp), %r11
	movq 8(%rsp), %r9
	movq 16(%rsp), %r10
	movq %cr2, %r8
	movl $3, %eax
	cmpq $3, %r11
	jne .Lexception_return
	/* An INT3 at ANY byte of backing B is a decoy, including the last. */
	leaq _trp_start(%rip), %rcx
	cmpq %rcx, %r10
	jbe .Lexception_return
	leaq _trp_end(%rip), %rcx
	cmpq %rcx, %r10
	ja .Lexception_return
	movl $2, %eax
.Lexception_return:
	/* IRET clears NMI blocking; keep IRQs masked until trusted recovery. */
	leaq .Lrecover(%rip), %rcx
	movq %rcx, 16(%rsp)
	andq $~0x300, 32(%rsp)          /* clear IF and single-step TF */
	addq $16, %rsp
	iretq

.Lrecover:
	cli
	movq %r13, %cr3
	/* Preserve result/fault registers and restore the exact saved CR4. */
	movq 24(%r14), %rdx
	movq %rdx, %rcx
	andq $~X86_CR4_PGE, %rcx
	movq %rcx, %cr4
	movq %rdx, %cr4
.Lreturn_trusted:
	lidt 8(%r14)
	movq %r10, 0(%r15)
	movq %r11, 8(%r15)
	movq %r9, 16(%r15)
	movq %r8, 24(%r15)
	movq %r14, %rsp
	popfq
	addq $24, %rsp
	popq %r15
	popq %r14
	popq %r13
	popq %r12
	popq %rbx
	popq %rbp
	RET

SYM_CODE_START(pts_retention_fault_control)
	ud2
SYM_CODE_END(pts_retention_fault_control)
