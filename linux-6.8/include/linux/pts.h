/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __PTS_H
#define __PTS_H

#include <linux/types.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/gfp.h>
#include <linux/highmem.h>
#include <linux/slab.h>
#include <linux/bpf.h>

struct iommu_domain;

#ifdef CONFIG_PTS_LKM

struct module *pts_module_address(unsigned long addr);
/*
 * Lookup an isolated module and acquire its callback-domain reference where
 * the domain uses an in-flight reference. A successful reference must be
 * consumed by exactly one pts_module_call(), pts_module_read(), or
 * pts_module_put().
 */
struct module *pts_module_get(unsigned long addr);
void pts_module_put(struct module *mod);
bool pts_module_active(const struct module *mod);
long pts_module_call(struct module *mod, void (*func)(void),
		     const unsigned long *args, unsigned int arg_cnt, void *sp);
unsigned long pts_module_read(struct module *mod,
			      const unsigned long *args,
			      unsigned int arg_cnt, unsigned long *dest,
			      void *sp);
int pts_module_prepare(struct module *mod);
int pts_module_seal_core(struct module *mod);
void pts_module_unseal(struct module *mod);
void pts_module_free(struct module *mod);

struct pts_call_args {
	void *func;
	int argc;
	long args[6];
	long ret;
};

int pts_invoke_isolated(struct pts_call_args *pargs);

#ifdef CONFIG_X86
/*
 * Invoke @func through its owning module's PTS context when that module is
 * sealed.  @isolated is set only when the indirect call was consumed here.
 */
unsigned long pts_call_isolated_module(void *func,
				       const unsigned long *args,
				       unsigned int arg_cnt, bool *isolated);

/*
 * Like pts_call_isolated_module(), but select the module context from an
 * object owned by the module while invoking a kernel-core wrapper function.
 */
unsigned long pts_call_isolated_owner(const void *owner, void *func,
				      const unsigned long *args,
				      unsigned int arg_cnt, bool *isolated);
#endif /* CONFIG_X86 */

#endif /* CONFIG_PTS_LKM */

#ifdef CONFIG_PTS_BPF

int pts_bpf_prepare(struct bpf_prog *bpf);
int pts_bpf_seal_core(struct bpf_prog *bpf);
void pts_bpf_unseal(struct bpf_prog *bpf);
void pts_bpf_free(struct bpf_prog *bpf);

#endif /* CONFIG_PTS_BPF */

#ifdef CONFIG_PTS_DMA_PROTECTION

/*
 * Activate the PTS DMA range/MMIO policy after the monitor page table is
 * ready. The domain helper and permanent TRP range check are available
 * during bootstrap.
 */
int __init pts_dma_prepare(void);
int pts_dma_init(void);

/*
 * This adds a monotonic deny-list entry
 */
int pts_dma_protect_range(phys_addr_t phys, size_t size, const void *owner);

/* Internal bootstrap helper for page tables backing monitor-private aliases. */
int pts_dma_protect_monitor_pt_page(phys_addr_t phys);

/*
 * A NULL domain denotes a direct-DMA API mapping. IOMMU_READ and IOMMU_WRITE
 * mappings are denied when their physical interval overlaps protected data.
 *
 */
int pts_dma_validate_map(const struct iommu_domain *domain,
			 phys_addr_t phys, size_t size, int prot);
/* Only IOMMU_DOMAIN_BLOCKED and translated paging domains are accepted. */
int pts_dma_validate_domain(const struct iommu_domain *domain);

/*
 * Register a standard ARM SMMUv2 aperture during trusted boot.  The scalar
 * geometry is copied into monitor-owned state; owner selects an aperture but
 * is not an authorization token.  Registration is closed after bootstrap.
 */
int pts_dma_register_smmuv2_mmio(void __iomem *base, phys_addr_t phys,
				 size_t size, const void *owner,
				 unsigned int pgshift,
				 unsigned int numpage,
				 unsigned int num_context_banks,
				 unsigned int num_mapping_groups);
/* Alias checks must be serialized through PTE publication vs registration. */
int pts_dma_validate_kernel_mapping(phys_addr_t phys, size_t size,
				    bool writable);

/*
 * Only -EAGAIN (before activation) and -EOPNOTSUPP (disabled build) permit a
 * caller to use its boot-time raw write path.  Every other error is a
 * fail-closed policy denial; owner merely selects the registered aperture.
 */
int pts_dma_mmio_write32(const void *owner, void __iomem *addr, u32 value);
int pts_dma_mmio_write64(const void *owner, void __iomem *addr, u64 value);

#else /* CONFIG_PTS_DMA_PROTECTION */

static inline int pts_dma_init(void)
{
	return 0;
}

static inline int __init pts_dma_prepare(void)
{
	return 0;
}

static inline int pts_dma_protect_range(phys_addr_t phys, size_t size,
					const void *owner)
{
	return 0;
}

static inline int pts_dma_protect_monitor_pt_page(phys_addr_t phys)
{
	return 0;
}

static inline int pts_dma_validate_map(const struct iommu_domain *domain,
				       phys_addr_t phys, size_t size, int prot)
{
	return 0;
}

static inline int
pts_dma_validate_domain(const struct iommu_domain *domain)
{
	return 0;
}

static inline int
pts_dma_register_smmuv2_mmio(void __iomem *base, phys_addr_t phys,
			     size_t size, const void *owner,
			     unsigned int pgshift, unsigned int numpage,
			     unsigned int num_context_banks,
			     unsigned int num_mapping_groups)
{
	return 0;
}

static inline int
pts_dma_validate_kernel_mapping(phys_addr_t phys, size_t size, bool writable)
{
	return 0;
}

static inline int pts_dma_mmio_write32(const void *owner,
				       void __iomem *addr, u32 value)
{
	return -EOPNOTSUPP;
}

static inline int pts_dma_mmio_write64(const void *owner,
				       void __iomem *addr, u64 value)
{
	return -EOPNOTSUPP;
}

#endif /* CONFIG_PTS_DMA_PROTECTION */

#endif /* __PTS_H */
