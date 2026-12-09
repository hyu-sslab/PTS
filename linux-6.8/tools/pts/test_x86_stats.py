"""Compare the kernel's integer sample deviation with exact rational statistics."""

import ctypes
from fractions import Fraction
import math
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest


class SampleStatisticsTests(unittest.TestCase):
    def test_exact_mean_variance_and_unavailable_cases(self):
        compiler = shutil.which("cc")
        if not compiler:
            self.skipTest("C compiler unavailable")
        header = Path(__file__).resolve().parents[2] / "arch/x86_pts/pts_stats.h"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "linux").mkdir()
            (root / "linux/math.h").write_text(r'''
#include <stdint.h>
#include <stddef.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define U64_MAX UINT64_MAX
#define DIV_ROUND_UP_ULL(n,d) (((n) + (d) - 1) / (d))
static u64 int_sqrt64(u64 n) {
    u64 lo = 0, hi = UINT32_MAX;
    while (lo < hi) {
        u64 mid = lo + (hi - lo + 1) / 2;
        if (mid <= n / mid) lo = mid;
        else hi = mid - 1;
    }
    return lo;
}
''')
            (root / "linux/math64.h").write_text(r'''
static u64 div_u64_rem(u64 n, u32 d, u32 *r) { *r = n % d; return n / d; }
static u64 div_u64(u64 n, u32 d) { return n / d; }
''')
            (root / "linux/overflow.h").write_text(
                "#define check_mul_overflow __builtin_mul_overflow\n"
                "#define check_add_overflow __builtin_add_overflow\n")
            source = root / "wrapper.c"
            source.write_text(
                '#include "pts_stats.h"\n'
                'void calculate(const u64 *v, u32 n, u64 *m, u64 *s) {\n'
                '    pts_mean_and_stdev(v, n, m, s);\n}\n')
            library = root / "stats.so"
            subprocess.run([compiler, "-O2", "-Wall", "-Werror", "-shared", "-fPIC",
                            "-I", str(root), "-I", str(header.parent),
                            str(source), "-o", str(library)], check=True)
            calculate = ctypes.CDLL(str(library)).calculate
            pointer = ctypes.POINTER(ctypes.c_uint64)
            calculate.argtypes = [pointer, ctypes.c_uint32, pointer, pointer]
            calculate.restype = None
            maximum = (1 << 64) - 1
            cases = [[], [42], [0, 0], [0, 1], [10, 16], [1, 2, 3, 4],
                     [maximum] * 3, [maximum - 1, maximum], [0, maximum],
                     [0, 1 << 32], [0, 1 << 33], [0, 0, 0, 7]]
            rng = random.Random(902)
            for n in (2, 3, 7, 100, 10000):
                cases += [[rng.randrange(100000) for _ in range(n)],
                          [maximum - rng.randrange(1000) for _ in range(n)]]
            for values in cases:
                with self.subTest(n=len(values), first=values[:3]):
                    array = (ctypes.c_uint64 * len(values))(*values)
                    average, stdev = ctypes.c_uint64(), ctypes.c_uint64()
                    calculate(array, len(values), ctypes.byref(average), ctypes.byref(stdev))
                    mean = Fraction(sum(values), len(values)) if values else Fraction(0)
                    self.assertEqual(average.value, int(mean))
                    squares = sum((v - int(mean)) ** 2 for v in values)
                    if len(values) < 2 or squares > maximum:
                        self.assertEqual(stdev.value, maximum)
                    else:
                        variance = sum((v - mean) ** 2 for v in values) / (len(values) - 1)
                        self.assertEqual(stdev.value, math.isqrt(int(variance)))


if __name__ == "__main__":
    unittest.main()
