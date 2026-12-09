// SPDX-License-Identifier: GPL-2.0-only
/* Byte scanner shared by the PTS mapping checks and the benchmark. */
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/string.h>
#include <asm/pts_exec_scan.h>

struct pts_x86_prefix_state {
	size_t opcode_offset;
	u8 rex;
	u8 mandatory_prefix;
	bool has_legacy_prefix;
	bool has_non_operand_prefix;
	bool has_lock_prefix;
};

enum pts_x86_lead_kind {
	PTS_X86_LEAD_OPCODE = 1,
	PTS_X86_LEAD_LEGACY,
	PTS_X86_LEAD_REX,
};

/* The decoder's prefixes and the first opcode bytes of its PTS rules. */
static const u8 pts_x86_lead_bytes[256] = {
	[0x0f] = PTS_X86_LEAD_OPCODE,
	[0x9d] = PTS_X86_LEAD_OPCODE,
	[0xcf] = PTS_X86_LEAD_OPCODE,
	[0xfa] = PTS_X86_LEAD_OPCODE,
	[0xfb] = PTS_X86_LEAD_OPCODE,
	[0x26] = PTS_X86_LEAD_LEGACY,
	[0x2e] = PTS_X86_LEAD_LEGACY,
	[0x36] = PTS_X86_LEAD_LEGACY,
	[0x3e] = PTS_X86_LEAD_LEGACY,
	[0x64] = PTS_X86_LEAD_LEGACY,
	[0x65] = PTS_X86_LEAD_LEGACY,
	[0x66] = PTS_X86_LEAD_LEGACY,
	[0x67] = PTS_X86_LEAD_LEGACY,
	[0xf0] = PTS_X86_LEAD_LEGACY,
	[0xf2] = PTS_X86_LEAD_LEGACY,
	[0xf3] = PTS_X86_LEAD_LEGACY,
	[0x40 ... 0x4f] = PTS_X86_LEAD_REX,
};

notrace void
pts_x86_clear_scan_result(struct pts_x86_scan_result *result, size_t safe_len)
{
	if (!result)
		return;

	result->class = PTS_X86_SCAN_CLASS_NONE;
	result->instruction = PTS_X86_INSN_NONE;
	result->offset = safe_len;
	result->length = 0;
	result->control_register = PTS_X86_SCAN_NO_CONTROL_REGISTER;
}

static notrace int
pts_x86_decode_prefixes(const u8 *code, size_t len,
			struct pts_x86_prefix_state *prefix)
{
	size_t pos = 0;

	memset(prefix, 0, sizeof(*prefix));

	/*
	 * Accept repeated prefixes, but never let the candidate grow beyond the
	 * architectural 15-byte instruction limit.  If a legacy prefix follows
	 * a REX prefix, that REX no longer immediately precedes the opcode and is
	 * therefore ignored; a later REX can replace it.
	 */
	while (pos < len && pos < PTS_X86_MAX_INSN_SIZE) {
		u8 byte = code[pos];
		u8 kind = pts_x86_lead_bytes[byte];

		if (kind == PTS_X86_LEAD_LEGACY) {
			prefix->has_legacy_prefix = true;
			if (byte != 0x66)
				prefix->has_non_operand_prefix = true;
			prefix->rex = 0;
			if (byte == 0xf0)
				prefix->has_lock_prefix = true;
			if (byte == 0x66 || byte == 0xf2 || byte == 0xf3)
				prefix->mandatory_prefix = byte;
			pos++;
			continue;
		}

		if (kind == PTS_X86_LEAD_REX) {
			prefix->rex = byte;
			pos++;
			continue;
		}

		break;
	}

	prefix->opcode_offset = pos;
	if (pos >= len || pos >= PTS_X86_MAX_INSN_SIZE)
		return -ENODATA;

	return 0;
}

static notrace bool
pts_x86_decode_modrm(const u8 *code, size_t len, size_t modrm_offset,
		     size_t *insn_len)
{
	size_t pos = modrm_offset;
	u8 modrm, mod, rm;

	if (pos >= len || pos >= PTS_X86_MAX_INSN_SIZE)
		return false;

	modrm = code[pos++];
	mod = modrm >> 6;
	rm = modrm & 7;

	if (mod != 3 && rm == 4) {
		u8 sib;

		if (pos >= len || pos >= PTS_X86_MAX_INSN_SIZE)
			return false;
		sib = code[pos++];
		if (mod == 0 && (sib & 7) == 5)
			pos += 4;
	} else if (mod == 0 && rm == 5) {
		pos += 4;
	}

	if (mod == 1)
		pos++;
	else if (mod == 2)
		pos += 4;

	if (pos > len || pos > PTS_X86_MAX_INSN_SIZE)
		return false;

	*insn_len = pos;
	return true;
}

static notrace int
pts_x86_record_match(struct pts_x86_scan_result *result,
		     enum pts_x86_scan_class class,
		     enum pts_x86_sensitive_insn instruction,
		     size_t length, u8 control_register)
{
	if (result) {
		result->class = class;
		result->instruction = instruction;
		result->offset = 0;
		result->length = length;
		result->control_register = control_register;
	}

	return -EPERM;
}

/* Decode one possible instruction beginning at @code[0]. */
notrace int pts_x86_scan_one(const u8 *code, size_t len,
				    struct pts_x86_scan_result *result)
{
	struct pts_x86_prefix_state prefix;
	size_t op, insn_len;
	u8 opcode, modrm, mod, reg;

	if (pts_x86_decode_prefixes(code, len, &prefix))
		return 0;

	op = prefix.opcode_offset;
	opcode = code[op];

	/* Interrupt and privilege-state restoration/transition instructions. */
	if (!prefix.has_legacy_prefix && opcode == 0xfa)
		return pts_x86_record_match(result,
				PTS_X86_SCAN_CLASS_INTERRUPT_STATE,
				PTS_X86_INSN_CLI, op + 1,
				PTS_X86_SCAN_NO_CONTROL_REGISTER);
	if (!prefix.has_legacy_prefix && opcode == 0xfb)
		return pts_x86_record_match(result,
				PTS_X86_SCAN_CLASS_INTERRUPT_STATE,
				PTS_X86_INSN_STI, op + 1,
				PTS_X86_SCAN_NO_CONTROL_REGISTER);
	if (!prefix.has_legacy_prefix && opcode == 0x9d)
		return pts_x86_record_match(result,
				PTS_X86_SCAN_CLASS_INTERRUPT_STATE,
				PTS_X86_INSN_POPFQ, op + 1,
				PTS_X86_SCAN_NO_CONTROL_REGISTER);
	if (!prefix.has_legacy_prefix && opcode == 0xcf)
		return pts_x86_record_match(result,
				PTS_X86_SCAN_CLASS_INTERRUPT_STATE,
				PTS_X86_INSN_IRETQ, op + 1,
				PTS_X86_SCAN_NO_CONTROL_REGISTER);

	if (op + 1 >= len || op + 1 >= PTS_X86_MAX_INSN_SIZE ||
	    opcode != 0x0f)
		return 0;

	opcode = code[op + 1];

	/* Prefix-free entry at the escape byte remains executable on its own. */
	if (!prefix.has_legacy_prefix && opcode == 0x06)
		return pts_x86_record_match(result,
				PTS_X86_SCAN_CLASS_CONTROL_REGISTER,
				PTS_X86_INSN_CLTS, op + 2, 0);
	if (!prefix.has_legacy_prefix && opcode == 0x30)
		return pts_x86_record_match(result,
				PTS_X86_SCAN_CLASS_MSR,
				PTS_X86_INSN_WRMSR, op + 2,
				PTS_X86_SCAN_NO_CONTROL_REGISTER);
	if (!prefix.has_legacy_prefix && opcode == 0x07)
		return pts_x86_record_match(result,
				PTS_X86_SCAN_CLASS_INTERRUPT_STATE,
				PTS_X86_INSN_SYSRET, op + 2,
				PTS_X86_SCAN_NO_CONTROL_REGISTER);
	if (!prefix.has_legacy_prefix && opcode == 0x35)
		return pts_x86_record_match(result,
				PTS_X86_SCAN_CLASS_INTERRUPT_STATE,
				PTS_X86_INSN_SYSEXIT, op + 2,
				PTS_X86_SCAN_NO_CONTROL_REGISTER);

	/* MOV CR ignores ModR/M.mod and the operand-size prefix. */
	if (!prefix.has_non_operand_prefix &&
	    (opcode == 0x20 || opcode == 0x22)) {
		u8 control_register;

		if (op + 2 >= len || op + 2 >= PTS_X86_MAX_INSN_SIZE)
			return 0;
		modrm = code[op + 2];

		control_register = ((modrm >> 3) & 7) |
				   ((prefix.rex & 4) ? 8 : 0);
		if (control_register != 0 && control_register != 3 &&
		    control_register != 4 && control_register != 8)
			return 0;

		return pts_x86_record_match(result,
				PTS_X86_SCAN_CLASS_CONTROL_REGISTER,
				opcode == 0x20 ? PTS_X86_INSN_MOV_FROM_CR :
						 PTS_X86_INSN_MOV_TO_CR,
				op + 3, control_register);
	}

	/* System, interrupt-state and TLB operations in the 0f 01 group. */
	if (!prefix.has_legacy_prefix && opcode == 0x01) {
		if (op + 2 >= len || op + 2 >= PTS_X86_MAX_INSN_SIZE)
			return 0;

		modrm = code[op + 2];
		mod = modrm >> 6;
		reg = (modrm >> 3) & 7;
		if (!pts_x86_decode_modrm(code, len, op + 2, &insn_len))
			return 0;

		if (reg == 3 && mod != 3)
			return pts_x86_record_match(result,
					PTS_X86_SCAN_CLASS_DESCRIPTOR_TABLE,
					PTS_X86_INSN_LIDT, insn_len,
					PTS_X86_SCAN_NO_CONTROL_REGISTER);
		if (modrm == 0xdc)
			return pts_x86_record_match(result,
					PTS_X86_SCAN_CLASS_INTERRUPT_STATE,
					PTS_X86_INSN_STGI, insn_len,
					PTS_X86_SCAN_NO_CONTROL_REGISTER);
		if (modrm == 0xdd)
			return pts_x86_record_match(result,
					PTS_X86_SCAN_CLASS_INTERRUPT_STATE,
					PTS_X86_INSN_CLGI, insn_len,
					PTS_X86_SCAN_NO_CONTROL_REGISTER);
		if (modrm == 0xdf)
			return pts_x86_record_match(result,
					PTS_X86_SCAN_CLASS_TLB,
					PTS_X86_INSN_INVLPGA, insn_len,
					PTS_X86_SCAN_NO_CONTROL_REGISTER);
		if (modrm == 0xfe)
			return pts_x86_record_match(result,
					PTS_X86_SCAN_CLASS_TLB,
					PTS_X86_INSN_INVLPGB, insn_len,
					PTS_X86_SCAN_NO_CONTROL_REGISTER);
		if (modrm == 0xff)
			return pts_x86_record_match(result,
					PTS_X86_SCAN_CLASS_TLB,
					PTS_X86_INSN_TLBSYNC, insn_len,
					PTS_X86_SCAN_NO_CONTROL_REGISTER);
		if (reg == 6)
			return pts_x86_record_match(result,
					PTS_X86_SCAN_CLASS_CONTROL_REGISTER,
					PTS_X86_INSN_LMSW, insn_len, 0);
		if (reg == 7 && mod != 3)
			return pts_x86_record_match(result,
					PTS_X86_SCAN_CLASS_TLB,
					PTS_X86_INSN_INVLPG, insn_len,
					PTS_X86_SCAN_NO_CONTROL_REGISTER);

		return 0;
	}

	/* INVPCID is the mandatory-66 0f 38 82 form with a memory operand. */
	if (opcode == 0x38 && prefix.mandatory_prefix == 0x66 &&
	    !prefix.has_lock_prefix) {
		if (op + 3 >= len || op + 3 >= PTS_X86_MAX_INSN_SIZE ||
		    code[op + 2] != 0x82)
			return 0;

		modrm = code[op + 3];
		if ((modrm >> 6) == 3 ||
		    !pts_x86_decode_modrm(code, len, op + 3, &insn_len))
			return 0;

		return pts_x86_record_match(result, PTS_X86_SCAN_CLASS_TLB,
				PTS_X86_INSN_INVPCID, insn_len,
				PTS_X86_SCAN_NO_CONTROL_REGISTER);
	}

	return 0;
}

noinline notrace int pts_x86_scan_instructions(const void *code, size_t len,
				      struct pts_x86_scan_result *result)
{
	const u8 *bytes = code;
	size_t offset;

	pts_x86_clear_scan_result(result, len);
	if (!code && len)
		return -EINVAL;

	/* Check every offset. Only candidate starts need the full decoder. */
	for (offset = 0; offset < len; offset++) {
		if (!pts_x86_lead_bytes[bytes[offset]])
			continue;
		if (pts_x86_scan_one(bytes + offset, len - offset, result) != -EPERM)
			continue;

		if (result)
			result->offset = offset;
		return -EPERM;
	}

	return 0;
}
EXPORT_SYMBOL_GPL(pts_x86_scan_instructions);
