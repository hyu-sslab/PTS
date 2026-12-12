/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _PTS_RETENTION_CHAIN_H
#define _PTS_RETENTION_CHAIN_H

#include <linux/types.h>

static inline bool pts_retention_safe_byte(u8 b)
{
	if (b >= 0x40 && b <= 0x4f)
		return false;
	switch (b) {
	case 0x0f: case 0x26: case 0x2e: case 0x36: case 0x3e:
	case 0x64: case 0x65: case 0x66: case 0x67: case 0x9d:
	case 0xcf: case 0xf0: case 0xf2: case 0xf3: case 0xfa: case 0xfb:
		return false;
	default:
		return true;
	}
}

/*
 * Construct the full next-node VA without a relative-distance constraint:
 * movabs A,r11; movabs B,r9; xor r9,r11; jmp r11, where A^B is the VA.
 * Encode every immediate byte to avoid the scanner's unaligned-entry hazards.
 * Only r9/r11 are clobbered; rax (A2), rdx/r10 (root), r8 (mask), rdi (index)
 * and the stack remain untouched. The caller scans the complete emitted area.
 */
static inline void pts_retention_emit_jump(u8 *code, u64 target)
{
	unsigned int i, a;
	const u8 ops[] = { 0x49, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0,
		0x49, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0,
		0x4d, 0x31, 0xcb, 0x41, 0xff, 0xe3 };

	for (i = 0; i < sizeof(ops); i++)
		code[i] = ops[i];
	for (i = 0; i < 8; i++) {
		u8 b = target >> (i * 8);

		for (a = 0; a < 256; a++)
			if (pts_retention_safe_byte(a) &&
			    pts_retention_safe_byte(a ^ b))
				break;
		code[2 + i] = a;
		code[12 + i] = a ^ b;
	}
}

#endif
