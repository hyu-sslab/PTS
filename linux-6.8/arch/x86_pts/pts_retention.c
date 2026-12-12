// SPDX-License-Identifier: GPL-2.0
#include <linux/cpu.h>
#include <linux/delay.h>
#include <linux/kobject.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/sched/smt.h>
#include <linux/slab.h>
#include <linux/sizes.h>
#include <linux/vmalloc.h>
#include <asm/desc.h>
#include <asm/pgtable.h>
#include <asm/mem_encrypt.h>
#include <asm/processor.h>
#include <asm/pts.h>
#include <asm/set_memory.h>
#include <asm/special_insns.h>
#include <asm/topology.h>
#include <asm/pts_exec_scan.h>
#include "pts_retention.h"
#include "pts_retention_chain.h"

/* The assembly dispatcher verifies this exact IDT before test recovery. */
gate_desc pts_retention_idt[256] __aligned(PAGE_SIZE);
static const struct desc_ptr pts_retention_idtr = {
	.size = sizeof(pts_retention_idt) - 1,
	.address = (unsigned long)pts_retention_idt,
};
static DEFINE_MUTEX(pts_retention_cmd_lock);
static DEFINE_SPINLOCK(pts_retention_lock);
static bool pts_retention_stop;
static struct task_struct *pts_retention_task;

struct pts_retention_chain {
	void *area, *huge_area;
	unsigned long entry;
	unsigned int pages, pages_4k, pages_2m, leaf_bytes, *order;
	unsigned int verified_pages_4k, verified_pages_2m;
	u64 pte_first, pte_last, pmd_first, pmd_last, order_hash;
};

static pmd_t *pts_retention_pmd(pgd_t *root, unsigned long va)
{
	pgd_t *pgd = root + pgd_index(va);
	p4d_t *p4d;
	pud_t *pud;

	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;
	pud = pud_offset(p4d, va);
	if (pud_none(*pud) || pud_large(*pud) || pud_bad(*pud))
		return NULL;
	return pmd_offset(pud, va);
}

static void pts_retention_chain_free(struct pts_retention_chain *chain)
{
	vfree(chain->huge_area);
	vfree(chain->area);
	kfree(chain->order);
	memset(chain, 0, sizeof(*chain));
}

static unsigned long pts_retention_chain_node(const struct pts_retention_chain *chain,
					      unsigned int index)
{
	if (index < chain->pages_4k)
		return (unsigned long)chain->area + (unsigned long)index * PAGE_SIZE;
	return (unsigned long)chain->huge_area +
		(unsigned long)(index - chain->pages_4k) * PMD_SIZE;
}

static int pts_retention_chain_alloc(struct pts_retention_chain *chain,
		unsigned int pages_4k, unsigned int pages_2m, bool shuffle,
		u32 seed, unsigned int leaf_bytes)
{
	struct pts_x86_scan_result scan;
	unsigned long start, size, huge_start = 0, huge_size = 0;
	unsigned int i, j, pages = pages_4k + pages_2m;
	u32 random_state = seed;
	int ret = -ENOMEM;

	if (leaf_bytes != (pages_2m ? 0 : SZ_4K))
		return -EOPNOTSUPP;
	if (!pages_4k || pages_4k > 2048 || pages_2m > 16)
		return -EINVAL;
	size = (unsigned long)pages_4k * PAGE_SIZE;
	huge_size = (unsigned long)pages_2m * PMD_SIZE;
	chain->order = kmalloc_array(pages, sizeof(*chain->order), GFP_KERNEL);
	if (!chain->order)
		return -ENOMEM;

	chain->area = __vmalloc_node_range(size, PAGE_SIZE, VMALLOC_START,
		VMALLOC_END, GFP_KERNEL | __GFP_ZERO, PAGE_KERNEL, 0,
		NUMA_NO_NODE, __builtin_return_address(0));
	if (!chain->area)
		goto fail;
	set_vm_flush_reset_perms(chain->area);
	start = (unsigned long)chain->area;
	chain->pages_4k = pages_4k;
	chain->pages_2m = pages_2m;
	if (pages_2m) {
		/* Absolute node jumps allow independent placement anywhere in vmalloc. */
		chain->huge_area = __vmalloc_node_range(huge_size, PMD_SIZE,
			VMALLOC_START, VMALLOC_END, GFP_KERNEL | __GFP_ZERO, PAGE_KERNEL,
			VM_ALLOW_HUGE_VMAP, NUMA_NO_NODE, __builtin_return_address(0));
		if (!chain->huge_area)
			goto fail;
		set_vm_flush_reset_perms(chain->huge_area);
		huge_start = (unsigned long)chain->huge_area;
		for (i = 0; i < pages_2m; i++) {
			pmd_t *pmd = pts_retention_pmd(init_mm.pgd, huge_start + i * PMD_SIZE);

			if (!pmd || !pmd_present(*pmd) || !pmd_large(*pmd)) {
				ret = -EOPNOTSUPP;
				goto fail;
			}
		}
	}

	for (i = 0, j = 0; i < pages; i++) {
		if (pages_2m && (i + 1) * pages_2m / pages > i * pages_2m / pages)
			chain->order[i] = pages_4k + (i + 1) * pages_2m / pages - 1;
		else
			chain->order[i] = j++;
	}
	if (shuffle) {
		for (i = pages - 1; i > 0; i--) {
			random_state = random_state * 1664525U + 1013904223U;
			j = random_state % (i + 1);
			swap(chain->order[i], chain->order[j]);
		}
	}
	chain->order_hash = 14695981039346656037ULL;
	for (i = 0; i < pages; i++) {
		u8 *code = (u8 *)pts_retention_chain_node(chain, chain->order[i]);
		unsigned int bytes = chain->order[i] < pages_4k ? PAGE_SIZE : PMD_SIZE;

		chain->order_hash ^= chain->order[i];
		chain->order_hash *= 1099511628211ULL;
		memset(code, 0x90, bytes);
		if (i + 1 == pages) {
			code[0] = 0xff;
			code[1] = 0xe0; /* jmp *%rax, actual A2, no C in between */
		} else {
			pts_retention_emit_jump(code,
				pts_retention_chain_node(chain, chain->order[i + 1]));
		}
	}
	/* Scan the entire allocation so instruction boundaries include pages. */
	ret = pts_x86_scan_instructions(chain->area, size, &scan);
	if (ret)
		goto fail;
	if (pages_2m) {
		ret = pts_x86_scan_instructions(chain->huge_area, huge_size, &scan);
		if (ret)
			goto fail;
		/* Whole-PMD CPA requests preserve huge mappings when possible.
		 * CPA also protects direct aliases; verify actual leaves afterwards.
		 */
		for (i = 0; i < pages_2m; i++) {
			ret = set_memory_rox(huge_start + i * PMD_SIZE, PMD_SIZE / PAGE_SIZE);
			if (ret)
				goto fail;
		}
	}
	ret = set_memory_ro(start, pages_4k);
	if (ret)
		goto fail;
	ret = set_memory_x(start, pages_4k);
	if (ret)
		goto fail;
	for (i = 0; i < pages_4k; i++) {
		pmd_t *pmd = pts_retention_pmd(init_mm.pgd, start + i * PAGE_SIZE);
		pte_t *pte;
		u64 desc;

		if (!pmd || !pmd_present(*pmd) || pmd_large(*pmd)) {
			ret = -EOPNOTSUPP;
			goto fail;
		}
		pte = pte_offset_kernel(pmd, start + i * PAGE_SIZE);
		desc = pte_val(READ_ONCE(*pte));
		if (!(desc & _PAGE_PRESENT) ||
		    (desc & (_PAGE_RW | _PAGE_NX | _PAGE_USER))) {
			ret = -EPERM;
			goto fail;
		}
		if (!i)
			chain->pte_first = desc;
		chain->pte_last = desc;
		chain->verified_pages_4k++;
	}
	for (i = 0; i < pages_2m; i++) {
		pmd_t *pmd = pts_retention_pmd(init_mm.pgd, huge_start + i * PMD_SIZE);
		u64 desc;

		if (!pmd || !pmd_present(*pmd) || !pmd_large(*pmd)) {
			ret = -EOPNOTSUPP;
			goto fail;
		}
		desc = pmd_val(READ_ONCE(*pmd));
		if (!(desc & _PAGE_PRESENT) || (desc & (_PAGE_RW | _PAGE_NX | _PAGE_USER))) {
			ret = -EPERM;
			goto fail;
		}
		if (!i)
			chain->pmd_first = desc;
		chain->pmd_last = desc;
		chain->verified_pages_2m++;
	}
	chain->entry = pts_retention_chain_node(chain, chain->order[0]);
	chain->pages = pages;
	chain->leaf_bytes = pages_2m ? 0 : PAGE_SIZE;
	return 0;
fail:
	pts_retention_chain_free(chain);
	return ret;
}

struct pts_retention_mapping {
	pgd_t *a, *b;
	gate_desc *original_idt;
	void *tables[3], *decoy;
	unsigned int nr_tables;
	bool decoy_ro;
	u64 a_desc, b_desc, a_pa, b_pa;
};

static int pts_retention_mapping_free(struct pts_retention_mapping *m)
{
	unsigned int i;
	int ret = 0;

	/* Never publish the private root again after restoring writable aliases. */
	if (m->decoy_ro)
		ret = set_memory_rw((unsigned long)m->decoy, PMD_SIZE / PAGE_SIZE);
	/* Do not return read-only pages to the allocator if restoration fails. */
	if (m->decoy && !ret)
		free_pages((unsigned long)m->decoy, get_order(PMD_SIZE));
	for (i = 0; i < m->nr_tables; i++)
		free_page((unsigned long)m->tables[i]);
	if (m->a)
		free_page((unsigned long)m->a);
	if (m->b)
		free_page((unsigned long)m->b);
	kfree(m->original_idt);
	return ret;
}

static void *pts_retention_copy_table(struct pts_retention_mapping *m, u64 desc)
{
	void *page = (void *)get_zeroed_page(GFP_KERNEL);

	if (!page)
		return NULL;
	memcpy(page, __va(desc & PTE_PFN_MASK), PAGE_SIZE);
	m->tables[m->nr_tables++] = page;
	return page;
}

static int pts_retention_mapping_alloc(struct pts_retention_mapping *m)
{
	unsigned long va = (unsigned long)_trp_start;
	struct pts_x86_scan_result scan;
	pmd_t *source = pts_retention_pmd(init_mm.pgd, va), *pmd;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	void *page;
	u64 desc;
	int ret;

	if (boot_cpu_data.x86_vendor != X86_VENDOR_INTEL || sme_me_mask ||
	    !(__read_cr4() & X86_CR4_PGE) ||
	    !pts_monitor_pgd_ready || PAGE_SIZE != SZ_4K ||
	    (unsigned long)_trp_end - va != PMD_SIZE ||
	    !IS_ALIGNED(va, PMD_SIZE) || !source || !pmd_large(*source))
		return -EOPNOTSUPP;
	desc = pmd_val(READ_ONCE(*source));
	if (!(desc & _PAGE_PRESENT) || (desc & (_PAGE_NX | _PAGE_USER)))
		return -EOPNOTSUPP;
	m->a = (void *)get_zeroed_page(GFP_KERNEL);
	m->b = (void *)get_zeroed_page(GFP_KERNEL);
	m->decoy = (void *)__get_free_pages(GFP_KERNEL | __GFP_ZERO |
			__GFP_NOWARN, get_order(PMD_SIZE));
	if (!m->a || !m->b || !m->decoy)
		return -ENOMEM;

	memcpy(m->a, init_mm.pgd, PAGE_SIZE);
	memcpy(m->b, init_mm.pgd, PAGE_SIZE);
	pgd = m->b + pgd_index(va);
	if (pgtable_l5_enabled()) {
		page = pts_retention_copy_table(m, pgd_val(*pgd));
		if (!page)
			return -ENOMEM;
		WRITE_ONCE(*pgd, __pgd((pgd_val(*pgd) & ~PTE_PFN_MASK) | __pa(page)));
	}
	p4d = p4d_offset(pgd, va);
	page = pts_retention_copy_table(m, p4d_val(*p4d));
	if (!page)
		return -ENOMEM;
	WRITE_ONCE(*p4d, __p4d((p4d_val(*p4d) & ~PTE_PFN_MASK) | __pa(page)));
	pud = pud_offset(p4d, va);
	page = pts_retention_copy_table(m, pud_val(*pud));
	if (!page)
		return -ENOMEM;
	WRITE_ONCE(*pud, __pud((pud_val(*pud) & ~PTE_PFN_MASK) | __pa(page)));
	pmd = pmd_offset(pud, va);
	m->a_desc = desc;
	m->a_pa = desc & PHYSICAL_PMD_PAGE_MASK;
	m->b_pa = __pa(m->decoy);
	if (!IS_ALIGNED(m->b_pa, PMD_SIZE))
		return -EINVAL;
	m->b_desc = (desc & ~PHYSICAL_PMD_PAGE_MASK) | m->b_pa;
	/* x86 has variable-length instructions: EVERY BYTE is an INT3. */
	memset(m->decoy, 0xcc, PMD_SIZE);
	ret = pts_x86_scan_instructions(m->decoy, PMD_SIZE, &scan);
	if (ret)
		return ret;
	/* Restore the whole range even if CPA reports a partial failure. */
	m->decoy_ro = true;
	ret = set_memory_ro((unsigned long)m->decoy, PMD_SIZE / PAGE_SIZE);
	if (ret)
		return ret;
	/* Keep the original PMD size and all flags, including PAT/global/RW. */
	WRITE_ONCE(*pmd, __pmd(m->b_desc));
	/* Publish the table before any diagnostic CR3 write. */
	mb();
	return pmd_val(*pts_retention_pmd(m->b, va)) == m->b_desc ? 0 : -EINVAL;
}

struct pts_retention_status {
	u64 id, attempted, n_main, expected_rejects, decoy_detections;
	u64 unexpected_exceptions, incomplete_or_unclassified;
	u64 elapsed_ns, started_ns, control_baseline, control_positive, control_expected;
	u64 a_desc, b_desc, a_pa, b_pa, cr3_pcid, cr4;
	u64 chain_pte_first, chain_pte_last, chain_pmd_first, chain_pmd_last, chain_order_hash;
	u64 fault_pc, fault_vector, fault_error, fault_cr2;
	u64 last_control_pc, last_control_result;
	u64 control_exception;
	u64 control_boundaries, control_vector_expected, control_vector_entries;
	u64 last_trial_result;
	unsigned int cpu, seconds, pages, shuffle, seed, leaf_bytes, local_pressure;
	unsigned int smt_mode, smt_sibling;
	unsigned int pages_4k, pages_2m, verified_pages_4k, verified_pages_2m;
	int last_error;
	bool controls_ok, trial_active;
	const char *state, *mode;
};

static struct pts_retention_status pts_retention = { .state = "idle", .mode = "none" };

static u64 pts_retention_root(pgd_t *root)
{
	/* Preserve current PCID/LAM fields. */
	return __pa(root) | (__read_cr3() & ~CR3_ADDR_MASK);
}

static void pts_retention_control_result(unsigned long pc, u64 result, u64 *fault)
{
	unsigned long flags;

	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.last_control_pc = pc;
	pts_retention.last_control_result = result;
	if (result == 3) {
		pts_retention.fault_pc = fault[0];
		pts_retention.fault_vector = fault[1];
		pts_retention.fault_error = fault[2];
		pts_retention.fault_cr2 = fault[3];
	}
	spin_unlock_irqrestore(&pts_retention_lock, flags);
}

static int pts_retention_positive(struct pts_retention_mapping *m, unsigned long pc)
{
	unsigned long flags;
	u64 result, fault[4] = {};

	if (READ_ONCE(pts_retention_stop) || kthread_should_stop())
		return -ECANCELED;
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.control_expected++;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	preempt_disable();
	local_irq_save(flags);
	result = pts_retention_trial(pts_retention_root(m->b), 0, pc, fault,
				     &pts_retention_idtr);
	local_irq_restore(flags);
	preempt_enable();
	pts_retention_control_result(pc, result, fault);
	if (result != 2)
		return -EIO;
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.control_positive++;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	cond_resched();
	return 0;
}

static int pts_retention_controls(struct pts_retention_mapping *m,
				 struct pts_retention_chain *chain)
{
	struct desc_ptr original_idt;
	unsigned long pc, flags;
	u64 result, fault[4] = {};
	unsigned int i, vector, vector_entries = 0;
	int ret;

	/* Snapshot production gates before any trial installs our private IDT. */
	store_idt(&original_idt);
	if (original_idt.size != 256 * sizeof(gate_desc) - 1)
		return -EOPNOTSUPP;
	m->original_idt = kmemdup((void *)original_idt.address,
				 original_idt.size + 1, GFP_KERNEL);
	if (!m->original_idt)
		return -ENOMEM;
	for (vector = 0; vector < 256; vector++) {
		gate_desc gate = m->original_idt[vector];

		pc = gate_offset(&gate);
		if (gate.bits.p &&
		    (gate.bits.type == GATE_INTERRUPT || gate.bits.type == GATE_TRAP) &&
		    pc >= (unsigned long)_trp_start && pc < (unsigned long)_trp_end)
			vector_entries++;
	}
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.control_vector_expected = vector_entries;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	if (!vector_entries)
		return -EOPNOTSUPP;

	for (i = 0; i < 8; i++) {
		if (READ_ONCE(pts_retention_stop) || kthread_should_stop())
			return -ECANCELED;
		preempt_disable();
		local_irq_save(flags);
		result = pts_retention_trial(pts_retention_root(m->a), chain->entry,
					     0, fault, &pts_retention_idtr);
		local_irq_restore(flags);
		preempt_enable();
		pts_retention_control_result((unsigned long)pts_retention_a2, result, fault);
		if (result != 1)
			return -EIO;
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.control_baseline++;
		spin_unlock_irqrestore(&pts_retention_lock, flags);
	}
	/* Force refill at EVERY BYTE through validation/abort and slot zero. */
	for (i = 0; i < 2; i++) {
		unsigned long start = i ? (unsigned long)PT_imm_table :
			(unsigned long)pts_retention_post_write;
		unsigned long end = i ? start + 20 :
			(unsigned long)pts_retention_abort_call + 5;

		for (pc = start; pc < end; pc++) {
			ret = pts_retention_positive(m, pc);
			if (ret)
				return ret;
		}
	}
	for (i = 0; i < 2; i++) {
		pc = i ? (unsigned long)_trp_end - 1 : (unsigned long)_trp_start;
		ret = pts_retention_positive(m, pc);
		if (ret)
			return ret;
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.control_boundaries++;
		spin_unlock_irqrestore(&pts_retention_lock, flags);
	}
	/* Direct B-refill fetch at each original TRP vector, not IRQ injection. */
	for (vector = 0; vector < 256; vector++) {
		gate_desc gate = m->original_idt[vector];

		if (!gate.bits.p ||
		    (gate.bits.type != GATE_INTERRUPT && gate.bits.type != GATE_TRAP))
			continue;
		pc = gate_offset(&gate);
		if (pc < (unsigned long)_trp_start || pc >= (unsigned long)_trp_end)
			continue;
		ret = pts_retention_positive(m, pc);
		if (ret)
			return ret;
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.control_vector_entries++;
		spin_unlock_irqrestore(&pts_retention_lock, flags);
	}
	/* Genuine #UD exercises private IDT, IRET and recovery, outside main. */
	preempt_disable();
	local_irq_save(flags);
	result = pts_retention_trial(pts_retention_root(m->b), 0,
		(unsigned long)pts_retention_fault_control, fault, &pts_retention_idtr);
	local_irq_restore(flags);
	preempt_enable();
	pts_retention_control_result((unsigned long)pts_retention_fault_control, result, fault);
	if (result != 3 || fault[0] != (unsigned long)pts_retention_fault_control || fault[1] != 6)
		return -EIO;
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.control_exception++;
	pts_retention.fault_pc = 0;
	pts_retention.fault_vector = 0;
	pts_retention.fault_error = 0;
	pts_retention.fault_cr2 = 0;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	return 0;
}

static int pts_retention_worker(void *unused)
{
	struct pts_retention_mapping mapping = {};
	struct pts_retention_chain chain = {};
	unsigned long flags;
	u64 started = 0, result, fault[4] = {};
	int ret, cleanup_ret;

	/* Freeze CPU topology, including SMT siblings, for this worker. */
	cpus_read_lock();
	if (!cpu_online(pts_retention.cpu) || raw_smp_processor_id() != pts_retention.cpu ||
	    (!pts_retention.smt_mode && sched_smt_active())) {
		ret = -EXDEV;
		goto out;
	}
	if (pts_retention.smt_mode &&
	    (pts_retention.smt_sibling >= nr_cpu_ids ||
	     pts_retention.smt_sibling == pts_retention.cpu ||
	     !cpu_online(pts_retention.smt_sibling) ||
	     !cpumask_test_cpu(pts_retention.smt_sibling,
			       topology_sibling_cpumask(pts_retention.cpu)))) {
		ret = -EINVAL;
		goto out;
	}
	if (pts_retention.local_pressure) {
		ret = pts_retention_chain_alloc(&chain, pts_retention.pages_4k, pts_retention.pages_2m,
				pts_retention.shuffle, pts_retention.seed, pts_retention.leaf_bytes);
		if (ret)
			goto out;
	} else {
		chain.entry = 0;
	}
	ret = pts_retention_mapping_alloc(&mapping);
	if (ret)
		goto out;
	/* Existing slot zero must be populated; never register diagnostic roots. */
	if (!(ptbr_get_entry(0) & CR3_ADDR_MASK) ||
	    (ptbr_get_entry(0) & CR3_ADDR_MASK) == __pa(mapping.a) ||
	    (ptbr_get_entry(0) & CR3_ADDR_MASK) == __pa(mapping.b)) {
		ret = -EXDEV;
		goto out;
	}
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.a_desc = mapping.a_desc;
	pts_retention.b_desc = mapping.b_desc;
	pts_retention.a_pa = mapping.a_pa;
	pts_retention.b_pa = mapping.b_pa;
	pts_retention.cr3_pcid = __read_cr3() & 0xfff;
	pts_retention.cr4 = __read_cr4();
	pts_retention.chain_pte_first = chain.pte_first;
	pts_retention.chain_pte_last = chain.pte_last;
	pts_retention.chain_order_hash = chain.order_hash;
	pts_retention.chain_pmd_first = chain.pmd_first;
	pts_retention.chain_pmd_last = chain.pmd_last;
	pts_retention.verified_pages_4k = chain.verified_pages_4k;
	pts_retention.verified_pages_2m = chain.verified_pages_2m;
	pts_retention.state = "controls";
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	ret = pts_retention_controls(&mapping, &chain);
	if (ret)
		goto out;
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.controls_ok = true;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	if (!strcmp(pts_retention.mode, "controls"))
		goto out;
	started = ktime_get_ns();
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.started_ns = started;
	pts_retention.state = "running";
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	while (ktime_get_ns() - started < (u64)pts_retention.seconds * NSEC_PER_SEC) {
		if (READ_ONCE(pts_retention_stop) || kthread_should_stop()) {
			ret = -ECANCELED;
			break;
		}
		if (raw_smp_processor_id() != pts_retention.cpu) {
			ret = -EXDEV;
			break;
		}
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.attempted++;
		pts_retention.incomplete_or_unclassified++;
		pts_retention.trial_active = true;
		spin_unlock_irqrestore(&pts_retention_lock, flags);
		preempt_disable();
		local_irq_save(flags);
		result = pts_retention_trial(pts_retention_root(mapping.b), chain.entry, 0, fault,
					     &pts_retention_idtr);
		local_irq_restore(flags);
		preempt_enable();
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.trial_active = false;
		pts_retention.last_trial_result = result;
		if (result == 1 || result == 2) {
			pts_retention.incomplete_or_unclassified--;
			pts_retention.n_main++;
			if (result == 1)
				pts_retention.expected_rejects++;
			else
				pts_retention.decoy_detections++;
		} else {
			if (result == 3)
				pts_retention.unexpected_exceptions++;
		}
		if (result != 1) {
			pts_retention.fault_pc = fault[0];
			pts_retention.fault_vector = fault[1];
			pts_retention.fault_error = fault[2];
			pts_retention.fault_cr2 = fault[3];
		}
		pts_retention.elapsed_ns = ktime_get_ns() - started;
		spin_unlock_irqrestore(&pts_retention_lock, flags);
		/* A recovered exception is not evidence of a B fetch. Exclude it
		 * from N_main and continue after trusted CR3/IDT/CR4 restoration.
		 * A B marker or a failed trial precondition still terminates the run.
		 */
		if (result != 1 && result != 3) {
			ret = -EIO;
			break;
		}
		cond_resched();
	}
 out:
	if (started) {
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.elapsed_ns = ktime_get_ns() - started;
		spin_unlock_irqrestore(&pts_retention_lock, flags);
	}
	/* Recovery already restored trusted CR3/IDT and locally invalidated B. */
	cleanup_ret = pts_retention_mapping_free(&mapping);
	if (!ret)
		ret = cleanup_ret;
	pts_retention_chain_free(&chain);
	cpus_read_unlock();
	spin_lock_irqsave(&pts_retention_lock, flags);
	pts_retention.last_error = ret;
	pts_retention.state = ret == -ECANCELED ? "stopped" : ret ? "error" : "complete";
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	return 0;
}


static ssize_t pts_retention_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct pts_retention_status s;
	unsigned long flags;
	u64 elapsed;

	spin_lock_irqsave(&pts_retention_lock, flags);
	s = pts_retention;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	elapsed = s.started_ns && !strcmp(s.state, "running") ?
		ktime_get_ns() - s.started_ns : s.elapsed_ns;
	return sysfs_emit(buf,
		"arch=x86_64 detector_arch=x86_64 vendor=GenuineIntel state=%s id=%llu mode=%s\n"
		"cpu=%u seconds=%u pages=%u shuffle=%u seed=%u local_pressure=%u leaf_bytes=%u\n"
		"trp_leaf_bytes=%lu remote_tlbi_control=absent remote_tlbi_method=irq_masked_ipi\n"
		"trial_irq_masking=local_irq_save local_tlb_reset=cr4_pge_toggle\n"
		"exception_policy=continue_recovered\n"
		"smt_test_supported=1 smt_local_test_supported=1 smt_mode=%u smt_sibling=%u\n"
		"attempted=%llu n_main=%llu expected_rejects=%llu decoy_detections=%llu\n"
		"unexpected_exceptions=%llu incomplete_or_unclassified=%llu elapsed_ns=%llu\n"
		"control_baseline=%llu control_positive=%llu control_expected=%llu controls_ok=%u\n"
		"control_exception=%llu trial_active=%u last_error=%d\n"
		"control_coverage=trp_idt_v1 control_boundaries=%llu\n"
		"control_vector_expected=%llu control_vector_entries=%llu\n"
		"a_desc=0x%llx b_desc=0x%llx a_pa=0x%llx b_pa=0x%llx\n"
		"cr3_pcid=%llu cr3_noflush=0 cr4=0x%llx trp_global=%u trp_writable=%u\n"
		"chain_pte_first=0x%llx chain_pte_last=0x%llx chain_order_hash=0x%llx\n"
		"abort_recovery=terminal_call_redirect exception_vectors=private_idt_outside_trp\n"
		"b_decoy_coverage=every_byte_int3\n"
		"chain_jump=absolute64_xor allocation_scope=full_vmalloc\n"
		"mixed_test_supported=1 pages_4k=%u pages_2m=%u verified_pages_4k=%u verified_pages_2m=%u\n"
		"chain_pmd_first=0x%llx chain_pmd_last=0x%llx\n"
		"fault_pc=0x%llx fault_vector=%llu fault_error=0x%llx fault_cr2=0x%llx\n"
		"last_control_pc=0x%llx last_control_result=%llu last_trial_result=%llu\n",
		s.state, s.id, s.mode, s.cpu, s.seconds, s.pages, s.shuffle, s.seed,
		s.local_pressure, s.leaf_bytes, PMD_SIZE, s.smt_mode, s.smt_sibling,
		s.attempted, s.n_main, s.expected_rejects, s.decoy_detections,
		s.unexpected_exceptions, s.incomplete_or_unclassified, elapsed,
		s.control_baseline, s.control_positive, s.control_expected, s.controls_ok,
		s.control_exception, s.trial_active, s.last_error,
		s.control_boundaries, s.control_vector_expected, s.control_vector_entries,
		s.a_desc, s.b_desc, s.a_pa, s.b_pa, s.cr3_pcid, s.cr4,
		!!(s.a_desc & _PAGE_GLOBAL), !!(s.a_desc & _PAGE_RW),
		s.chain_pte_first, s.chain_pte_last, s.chain_order_hash,
		s.pages_4k, s.pages_2m, s.verified_pages_4k, s.verified_pages_2m,
		s.chain_pmd_first, s.chain_pmd_last,
		s.fault_pc, s.fault_vector, s.fault_error, s.fault_cr2,
		s.last_control_pc, s.last_control_result, s.last_trial_result);
}

static ssize_t pts_retention_store(struct kobject *kobj, struct kobj_attribute *attr,
				  const char *buf, size_t count)
{
	struct pts_retention_status next = { .state = "preparing", .local_pressure = 1 };
	unsigned long flags;
	char command[24] = {}, extra;
	int fields, ret = 0;

	mutex_lock(&pts_retention_cmd_lock);
	if (sysfs_streq(buf, "stop")) {
		WRITE_ONCE(pts_retention_stop, true);
		goto out;
	}
	spin_lock_irqsave(&pts_retention_lock, flags);
	if (!strcmp(pts_retention.state, "preparing") ||
	    !strcmp(pts_retention.state, "controls") || !strcmp(pts_retention.state, "running"))
		ret = -EBUSY;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	if (ret)
		goto out;
	fields = sscanf(buf, "%23s %u %u %u %u %u %u %u %c", command,
		&next.cpu, &next.seconds, &next.pages, &next.shuffle, &next.seed,
		&next.leaf_bytes, &next.local_pressure, &extra);
	if (!strcmp(command, "controls_mixed") || !strcmp(command, "controls_mixed_smt")) {
		next.mode = "controls";
		next.smt_mode = !strcmp(command, "controls_mixed_smt");
		next.seconds = 0;
		next.leaf_bytes = 0;
		if (next.smt_mode)
			fields = sscanf(buf, "%23s %u %u %u %u %u %u %c", command,
			&next.cpu, &next.pages_4k, &next.pages_2m, &next.shuffle,
			&next.seed, &next.smt_sibling, &extra);
		else
			fields = sscanf(buf, "%23s %u %u %u %u %u %c", command,
				&next.cpu, &next.pages_4k, &next.pages_2m, &next.shuffle,
				&next.seed, &extra);
		if (fields != 6 + next.smt_mode || !next.pages_2m)
			ret = -EINVAL;
		next.pages = next.pages_4k + next.pages_2m;
	} else if (!strcmp(command, "run_mixed") || !strcmp(command, "run_mixed_smt")) {
		next.mode = "run";
		next.leaf_bytes = 0;
		next.local_pressure = 1;
		next.smt_mode = !strcmp(command, "run_mixed_smt");
		if (next.smt_mode)
			fields = sscanf(buf, "%23s %u %u %u %u %u %u %u %c", command,
				&next.cpu, &next.seconds, &next.pages_4k, &next.pages_2m,
				&next.shuffle, &next.seed, &next.smt_sibling, &extra);
		else
			fields = sscanf(buf, "%23s %u %u %u %u %u %u %c", command,
				&next.cpu, &next.seconds, &next.pages_4k, &next.pages_2m,
				&next.shuffle, &next.seed, &extra);
		if (fields != (next.smt_mode ? 8 : 7) || !next.pages_2m || !next.seconds || next.seconds > 7 * 86400)
			ret = -EINVAL;
		next.pages = next.pages_4k + next.pages_2m;
	} else if (!strcmp(command, "controls_smt")) {
		next.mode = "controls";
		next.smt_mode = 1;
		fields = sscanf(buf, "%23s %u %u %u %u %u %u %c", command,
			&next.cpu, &next.pages, &next.shuffle, &next.seed,
			&next.leaf_bytes, &next.smt_sibling, &extra);
		if (fields != 7)
			ret = -EINVAL;
		next.seconds = 0;
	} else if (!strcmp(command, "run_smt")) {
		next.mode = "run";
		next.smt_mode = 1;
		fields = sscanf(buf, "%23s %u %u %u %u %u %u %u %u %c", command,
			&next.cpu, &next.seconds, &next.pages, &next.shuffle, &next.seed,
			&next.leaf_bytes, &next.local_pressure, &next.smt_sibling, &extra);
		if (fields != 9 || !next.seconds || next.seconds > 7 * 86400)
			ret = -EINVAL;
	} else if (!strcmp(command, "controls")) {
		next.mode = "controls";
		fields = sscanf(buf, "%23s %u %u %u %u %u %c", command,
			&next.cpu, &next.pages, &next.shuffle, &next.seed, &next.leaf_bytes, &extra);
		if (fields == 5)
			next.leaf_bytes = PAGE_SIZE;
		else if (fields != 6)
			ret = -EINVAL;
		next.seconds = 0;
	} else if (!strcmp(command, "run")) {
		next.mode = "run";
		if (fields == 6)
			next.leaf_bytes = PAGE_SIZE;
		else if (fields != 7 && fields != 8)
			ret = -EINVAL;
		if (!next.seconds || next.seconds > 7 * 86400)
			ret = -EINVAL;
	} else {
		ret = -EINVAL;
	}
	if (!next.pages_2m)
		next.pages_4k = next.pages;
	if (ret || next.cpu >= nr_cpu_ids || !cpu_online(next.cpu) ||
	    (next.smt_mode && (next.smt_sibling >= nr_cpu_ids ||
		 next.smt_sibling == next.cpu)) ||
	    next.shuffle > 1 || next.local_pressure > 1 ||
	    (next.local_pressure && (!next.pages_4k || next.pages_4k > 2048 ||
		next.pages_2m > 16 || next.pages != next.pages_4k + next.pages_2m ||
		(next.pages_2m ? next.leaf_bytes != 0 :
		(next.leaf_bytes != SZ_4K && next.leaf_bytes != SZ_2M)))) ||
	    (!next.local_pressure && (strcmp(next.mode, "run") || next.pages ||
		 next.shuffle || next.leaf_bytes))) {
		ret = -EINVAL;
		goto out;
	}
	if (pts_retention_task) {
		/* Join previous exited thread before replacing its state. */
		kthread_stop(pts_retention_task);
		put_task_struct(pts_retention_task);
		pts_retention_task = NULL;
	}
	spin_lock_irqsave(&pts_retention_lock, flags);
	next.id = pts_retention.id + 1;
	pts_retention = next;
	spin_unlock_irqrestore(&pts_retention_lock, flags);
	WRITE_ONCE(pts_retention_stop, false);
	cpus_read_lock();
	if (!cpu_online(next.cpu)) {
		ret = -ENODEV;
	} else {
		pts_retention_task = kthread_create(pts_retention_worker, NULL, "pts_ret/%u", next.cpu);
		if (IS_ERR(pts_retention_task)) {
			ret = PTR_ERR(pts_retention_task);
			pts_retention_task = NULL;
		} else {
			get_task_struct(pts_retention_task);
			kthread_bind(pts_retention_task, next.cpu);
			wake_up_process(pts_retention_task);
		}
	}
	cpus_read_unlock();
	if (ret) {
		spin_lock_irqsave(&pts_retention_lock, flags);
		pts_retention.last_error = ret;
		pts_retention.state = "error";
		spin_unlock_irqrestore(&pts_retention_lock, flags);
	}
 out:
	mutex_unlock(&pts_retention_cmd_lock);
	return ret ? ret : count;
}
static struct kobj_attribute pts_retention_attr = __ATTR(pts_retention, 0600,
	pts_retention_show, pts_retention_store);

int pts_retention_init(struct kobject *kobj)
{
	unsigned int vector;

	for (vector = 0; vector < 256; vector++)
		pack_gate(&pts_retention_idt[vector], GATE_INTERRUPT,
			(unsigned long)pts_retention_vectors + vector * 32,
			0, 0, __KERNEL_CS);
	return sysfs_create_file(kobj, &pts_retention_attr.attr);
}
