// SPDX-License-Identifier: GPL-2.0
#include <linux/errno.h>
#include <linux/pts_entry.h>
#include <linux/string.h>

int pts_entry_register(struct pts_entry_store *store,
		       enum pts_entry_domain_id role, unsigned long pt_index,
		       u64 pt_address, const struct pts_entry_spec *specs,
		       size_t count)
{
	struct pts_entry_domain next = {};
	size_t i;

	if (!store || (unsigned int)role >= PTS_ENTRY_DOMAIN_COUNT ||
	    !pt_index || !pt_address || !specs || !count ||
	    count > PTS_ENTRY_MAX_FUNCTIONS)
		return -EINVAL;
	if (store->domains[role].registered)
		return -EEXIST;
	for (i = 0; i < PTS_ENTRY_DOMAIN_COUNT; i++)
		if (store->domains[i].registered &&
		    (store->domains[i].pt_index == pt_index ||
		     store->domains[i].pt_address == pt_address))
			return -EEXIST;

	/* Validate the complete list before publishing anything. */
	for (i = 0; i < count; i++) {
		unsigned long number = specs[i].number;

		if (!number || number > PTS_ENTRY_MAX_FUNCTIONS || !specs[i].entry)
			return -EINVAL;
		if (next.entries[number])
			return -EEXIST;
		next.entries[number] = specs[i].entry;
	}
	next.pt_index = pt_index;
	next.pt_address = pt_address;
	next.registered = true;
	store->domains[role] = next;
	return 0;
}

int pts_entry_unregister(struct pts_entry_store *store,
			 enum pts_entry_domain_id role, unsigned long pt_index,
			 u64 pt_address)
{
	struct pts_entry_domain *domain;

	if (!store || (unsigned int)role >= PTS_ENTRY_DOMAIN_COUNT)
		return -EINVAL;
	domain = &store->domains[role];
	if (!domain->registered || domain->pt_index != pt_index ||
	    domain->pt_address != pt_address)
		return -ENOENT;
	memset(domain, 0, sizeof(*domain));
	return 0;
}

int pts_entry_resolve(const struct pts_entry_store *store,
		      unsigned long validated_index, u64 validated_address,
		      unsigned long function_number, pts_entry_fn *entry)
{
	unsigned int i;

	if (!entry)
		return -EINVAL;
	*entry = NULL;
	if (!store || !validated_index || !validated_address)
		return -EINVAL;
	/* Check full pointer-width input before any indexing or narrowing. */
	if (!function_number || function_number > PTS_ENTRY_MAX_FUNCTIONS)
		return -EINVAL;
	for (i = 0; i < PTS_ENTRY_DOMAIN_COUNT; i++) {
		const struct pts_entry_domain *domain = &store->domains[i];

		if (!domain->registered || domain->pt_index != validated_index)
			continue;
		if (domain->pt_address != validated_address)
			return -ESTALE;
		if (!domain->entries[function_number])
			return -ENOENT;
		*entry = domain->entries[function_number];
		return 0;
	}
	return -ENOENT;
}
