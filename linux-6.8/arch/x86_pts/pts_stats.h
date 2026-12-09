/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PTS_X86_STATS_H
#define PTS_X86_STATS_H

#include <linux/math.h>
#include <linux/math64.h>
#include <linux/overflow.h>

#define PTS_STDEV_UNAVAILABLE U64_MAX

/* Sample standard deviation (n - 1).
 * Results are integer CPU cycles, rounded down. A single sample or an
 * overflowing sum of squares has no reportable standard deviation.
 */
static inline void pts_mean_and_stdev(const u64 *samples, u32 count,
				     u64 *average, u64 *stdev)
{
	u64 mean = 0, remainders = 0, squared_sum = 0;
	u32 i, remainder;

	*average = 0;
	*stdev = PTS_STDEV_UNAVAILABLE;
	if (!count)
		return;
	/* Split the sum into quotients/remainders to avoid sum overflow. */
	for (i = 0; i < count; i++) {
		mean += div_u64_rem(samples[i], count, &remainder);
		remainders += remainder;
	}
	mean += div_u64_rem(remainders, count, &remainder);
	*average = mean;
	if (count < 2)
		return;
	for (i = 0; i < count; i++) {
		u64 delta = samples[i] >= mean ? samples[i] - mean : mean - samples[i];
		u64 square;

		if (check_mul_overflow(delta, delta, &square) ||
		    check_add_overflow(squared_sum, square, &squared_sum))
			return;
	}
	/* Correct for the fractional mean before flooring the variance. */
	squared_sum -= DIV_ROUND_UP_ULL((u64)remainder * remainder, count);
	*stdev = int_sqrt64(div_u64(squared_sum, count - 1));
}

#endif
