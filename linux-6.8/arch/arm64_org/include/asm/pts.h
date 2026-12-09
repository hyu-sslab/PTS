/* arch/arm64/include/asm/pts.h */
#pragma once
#ifndef __TRP_H
#define __TRP_H

#include <linux/types.h>

#define monitor_pgd_ready 0
static inline void install_monitor_pgd(int sync) {}
static inline void install_kernel_pgd(void) {}
static inline void mirror_va(unsigned long va) {}

#endif /* __TRP_H */