/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _PTS_RETENTION_H
#define _PTS_RETENTION_H

#include <linux/types.h>

struct desc_ptr;
extern char _trp_start[], _trp_end[];
extern char pts_retention_a2[], pts_retention_post_write[];
extern char pts_retention_abort_call[];
extern char pts_retention_vectors[], pts_retention_fault_control[];
u64 pts_retention_trial(u64 root, unsigned long chain, unsigned long pc,
		       u64 *fault, const struct desc_ptr *idt);

#endif
