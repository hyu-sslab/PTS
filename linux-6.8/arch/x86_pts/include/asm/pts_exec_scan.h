/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _PTS_EXEC_SCAN_H
#define _PTS_EXEC_SCAN_H
#include <linux/types.h>

#define PTS_X86_MAX_INSN_SIZE 15

/*
 * Sensitive x86 instruction classes checked by the PTS byte scanner.
 *
 * The scanner treats every byte in a supplied region as a possible
 * instruction boundary.  This is required for executable bytes containing
 * immediates, which an attacker may enter at a deliberately misaligned
 * address.
 */
enum pts_x86_scan_class {
	PTS_X86_SCAN_CLASS_NONE = 0,
	PTS_X86_SCAN_CLASS_CONTROL_REGISTER,
	PTS_X86_SCAN_CLASS_DESCRIPTOR_TABLE,
	PTS_X86_SCAN_CLASS_MSR,
	PTS_X86_SCAN_CLASS_TLB,
	PTS_X86_SCAN_CLASS_INTERRUPT_STATE,
};

enum pts_x86_sensitive_insn {
	PTS_X86_INSN_NONE = 0,
	PTS_X86_INSN_MOV_FROM_CR,
	PTS_X86_INSN_MOV_TO_CR,
	PTS_X86_INSN_LMSW,
	PTS_X86_INSN_CLTS,
	PTS_X86_INSN_LIDT,
	PTS_X86_INSN_WRMSR,
	PTS_X86_INSN_INVLPG,
	PTS_X86_INSN_INVLPGA,
	PTS_X86_INSN_INVLPGB,
	PTS_X86_INSN_TLBSYNC,
	PTS_X86_INSN_INVPCID,
	PTS_X86_INSN_CLI,
	PTS_X86_INSN_STI,
	PTS_X86_INSN_CLGI,
	PTS_X86_INSN_STGI,
	PTS_X86_INSN_POPFQ,
	PTS_X86_INSN_IRETQ,
	PTS_X86_INSN_SYSRET,
	PTS_X86_INSN_SYSEXIT,
};

#define PTS_X86_SCAN_NO_CONTROL_REGISTER	0xff

struct pts_x86_scan_result {
	enum pts_x86_scan_class class;
	enum pts_x86_sensitive_insn instruction;
	size_t offset;
	u8 length;
	u8 control_register;
};

void pts_x86_clear_scan_result(struct pts_x86_scan_result *result, size_t safe_len);
int pts_x86_scan_one(const u8 *code, size_t len, struct pts_x86_scan_result *result);

/*
 * Returns -EPERM and fills @result when a sensitive instruction is found.
 * The caller must include any bytes needed to cover instructions crossing the
 * supplied buffer boundary.
 */
int pts_x86_scan_instructions(const void *code, size_t len,
			      struct pts_x86_scan_result *result);

#endif
