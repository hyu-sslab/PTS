/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_PTS_ENTRY_H
#define _ASM_X86_PTS_ENTRY_H

#include <linux/pts_entry.h>

int __init pts_x86_entry_prepare_monitor(unsigned long index, u64 address);
int __init pts_x86_entry_prepare_manager(unsigned long index, u64 address,
				       const struct pts_entry_spec *specs, size_t count);
int pts_x86_entry_resolve(unsigned long validated_index, u64 validated_address,
			 unsigned long function_number, pts_entry_fn *entry);

#endif
