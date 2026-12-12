"""Execute actual generated chains and scan their bytes."""
from pathlib import Path
import os
import json
import platform
import shutil
import subprocess
import tempfile
import unittest


class IntelChainTests(unittest.TestCase):
    def test_generated_chains_execute_and_pass_actual_scanner(self):
        if platform.machine() != 'x86_64' or not shutil.which('cc'):
            self.skipTest('requires x86-64 C compiler and execution')
        source = Path(__file__).resolve().parents[2] / 'arch/x86_pts'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'linux').mkdir()
            (root / 'linux/types.h').write_text(
                '#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n'
                'typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64; typedef int32_t s32;\n'
                '#define noinline __attribute__((noinline))\n#define notrace\n')
            (root / 'linux/errno.h').write_text('#define EPERM 1\n#define EINVAL 22\n#define ENODATA 61\n')
            (root / 'linux/export.h').write_text('#define EXPORT_SYMBOL_GPL(symbol)\n')
            (root / 'linux/string.h').write_text('#include <string.h>\n')
            (root / 'check.c').write_text(r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "pts_retention_chain.h"
#include <asm/pts_exec_scan.h>
extern unsigned long follow(void *);
asm(".text\n.global follow\nfollow:\nmov %rdi,%r11\nlea 1f(%rip),%rax\n"
    "mov $0x12345678,%edx\nmov $0x23456789,%r10d\nmov $0x3456789a,%r8d\n"
    "mov $0x456789ab,%edi\nmov %rsp,%rcx\njmp *%r11\n1:\n"
    "cmp %rsp,%rcx\njne 2f\ncmp $0x12345678,%rdx\njne 2f\n"
    "cmp $0x23456789,%r10\njne 2f\ncmp $0x3456789a,%r8\njne 2f\n"
    "cmp $0x456789ab,%rdi\njne 2f\nlea 1b(%rip),%rcx\ncmp %rax,%rcx\njne 2f\n"
    "xor %eax,%eax\nret\n2:\nud2\n");

static void profile(unsigned pages, unsigned shuffle, uint32_t seed)
{
    size_t size = (size_t)pages * 4096;
    unsigned char *area = mmap(NULL, size, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned *order = malloc(pages * sizeof(*order));
    unsigned i;
    struct pts_x86_scan_result result;
    assert(area != MAP_FAILED && order);
    memset(area, 0x90, size);
    for (i = 0; i < pages; i++) order[i] = i;
    if (shuffle) {
        for (i = pages - 1; i; i--) {
            unsigned j, tmp;
            seed = seed * 1664525U + 1013904223U;
            j = seed % (i + 1); tmp = order[i]; order[i] = order[j]; order[j] = tmp;
        }
    }
    for (i = 0; i < pages; i++) {
        unsigned char *code = area + (size_t)order[i] * 4096;
        if (i + 1 == pages) { code[0] = 0xff; code[1] = 0xe0; }
        else {
            uint64_t target = (uintptr_t)(area + (size_t)order[i + 1] * 4096);
            uint64_t a, b;
            pts_retention_emit_jump(code, target);
            memcpy(&a, code + 2, 8); memcpy(&b, code + 12, 8);
            assert((a ^ b) == target);
        }
    }
    assert(!pts_x86_scan_instructions(area, size, &result));
    assert(!mprotect(area, size, PROT_READ | PROT_EXEC));
    /* A wrong displacement or instruction encoding faults/hangs this process. */
    assert(!follow(area + (size_t)order[0] * 4096));
    assert(!munmap(area, size)); free(order);
}
/* Exercise interleaved 4K/2M address strides. */
static void mixed(void)
{
    const size_t huge = 2 * 1024 * 1024, size = 18 * huge;
    const unsigned nodes = 144;
    unsigned char *area = mmap(NULL, size, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned long offsets[144];
    struct pts_x86_scan_result result;
    assert(area != MAP_FAILED);
    memset(area, 0x90, size);
    for (unsigned i = 0, j = 0; i < nodes; i++) {
        if ((i + 1) * 16 / nodes > i * 16 / nodes)
            offsets[i] = ((i + 1) * 16 / nodes) * huge;
        else
            offsets[i] = j++ * 4096;
    }
    for (unsigned direction = 0; direction < 2; direction++) {
        for (unsigned i = 0; i < nodes; i++) {
            unsigned at = direction ? nodes - 1 - i : i;
            unsigned char *code = area + offsets[at];
            if (i + 1 == nodes) { code[0] = 0xff; code[1] = 0xe0; }
            else {
                unsigned next = direction ? at - 1 : at + 1;
                pts_retention_emit_jump(code, (uintptr_t)(area + offsets[next]));
            }
        }
        assert(!pts_x86_scan_instructions(area, size, &result));
        assert(!mprotect(area, size, PROT_READ | PROT_EXEC));
        assert(!follow(area + offsets[direction ? nodes - 1 : 0]));
        assert(!mprotect(area, size, PROT_READ | PROT_WRITE));
    }
    assert(!munmap(area, size));
}
/* Sparse VA reservation: both forward and backward edges exceed signed imm32.
 */
static void distant(void)
{
    const size_t gap = 8ULL * 1024 * 1024 * 1024, size = gap + 8192;
    unsigned char *area = mmap(NULL, size, PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    const size_t offsets[] = {0, gap, 4096, gap + 4096};
    struct pts_x86_scan_result result;
    assert(area != MAP_FAILED);
    assert(!mprotect(area, 8192, PROT_READ | PROT_WRITE));
    assert(!mprotect(area + gap, 8192, PROT_READ | PROT_WRITE));
    for (unsigned direction = 0; direction < 2; direction++) {
        for (unsigned i = 0; i < 4; i++) {
            unsigned at = direction ? 3 - i : i;
            unsigned char *code = area + offsets[at];
            memset(code, 0x90, 4096);
            if (i == 3) { code[0] = 0xff; code[1] = 0xe0; }
            else {
                unsigned next = direction ? at - 1 : at + 1;
                pts_retention_emit_jump(code, (uintptr_t)(area + offsets[next]));
            }
            assert(!pts_x86_scan_instructions(code, 4096, &result));
        }
        assert(!mprotect(area, 8192, PROT_READ | PROT_EXEC));
        assert(!mprotect(area + gap, 8192, PROT_READ | PROT_EXEC));
        assert(!follow(area + offsets[direction ? 3 : 0]));
        assert(!mprotect(area, 8192, PROT_READ | PROT_WRITE));
        assert(!mprotect(area + gap, 8192, PROT_READ | PROT_WRITE));
    }
    assert(!munmap(area, size));
}
int main(void)
{
    unsigned char code[64];
    struct pts_x86_scan_result result;
    /* Every possible byte value at each of the eight target-address positions.
     * High canonical kernel addresses are scanned/decoded, never executed here.
     */
    for (unsigned byte = 0; byte < 8; byte++) {
        for (unsigned value = 0; value < 256; value++) {
            uint64_t a, b, target = (0xffffc900fa0f9d00ULL & ~(255ULL << (8 * byte))) |
                                   ((uint64_t)value << (8 * byte));
            memset(code, 0x90, sizeof(code));
            pts_retention_emit_jump(code, target);
            memcpy(&a, code + 2, 8); memcpy(&b, code + 12, 8);
            assert((a ^ b) == target);
            assert(!pts_x86_scan_instructions(code, sizeof(code), &result));
        }
    }
    distant();
    mixed();
    profile(1, 0, 0);
    for (unsigned shuffle = 0; shuffle < 2; shuffle++) {
        profile(128, shuffle, 0); profile(512, shuffle, 42);
        profile(2048, shuffle, 13579);
    }
    return 0;
}
''')
            executable = root / 'check'
            subprocess.run(['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-I' + str(root), '-I' + str(source),
                            '-I' + str(source / 'include'), str(source / 'pts_exec_scan.c'),
                            str(root / 'check.c'), '-o', str(executable)], check=True, timeout=30)
            subprocess.run([str(executable)], check=True, timeout=30)


class RetentionBuildGuardTests(unittest.TestCase):
    def run_build_script(self, initial, outcome, requested):
        # Run the real script in a disposable tree; make/sudo never touch a kernel.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = Path(__file__).resolve().parents[2]
            shutil.copyfile(source / 'x86_build.sh', root / 'x86_build.sh')
            for name in ('arch/x86_pts', 'arch/x86_native', 'scripts', 'bin', 'build_x86_pts'):
                (root / name).mkdir(parents=True)
            (root / 'arch/x86_pts/Makefile').touch()
            (root / 'build_x86_pts/.config').write_text(initial)
            shutil.copyfile(source / 'scripts/config', root / 'scripts/config')
            (root / 'bin/make').write_text(
                '#!/bin/bash\n'
                'case " $* " in\n'
                '  *" olddefconfig "*) printf "%s\\n" "$GUARD_OUTCOME" > build_x86_pts/.config;;\n'
                '  *) touch build-attempted; exit 77;;\n'
                'esac\n')
            (root / 'bin/sudo').write_text('#!/bin/bash\ntouch install-attempted; exit 99\n')
            for file in (root / 'scripts/config', root / 'bin/make', root / 'bin/sudo'):
                file.chmod(0o755)
            environment = dict(os.environ, PATH=str(root / 'bin') + ':' + os.environ['PATH'],
                               PTS_RETENTION_TEST=requested, JOBS='1',
                               X86_BUILD_LOCK_DIR=str(root / 'build-lock'),
                               GUARD_OUTCOME=outcome + '\nCONFIG_PTS=y\nCONFIG_PTS_BATCH=y\n'
                               'CONFIG_PREEMPT_NONE=y\nCONFIG_PREEMPT_NONE_BUILD=y\n')
            result = subprocess.run(['bash', str(root / 'x86_build.sh'), 'pts'],
                                    env=environment, capture_output=True, text=True, timeout=10)
            self.assertFalse((root / 'install-attempted').exists())
            return result, (root / 'build-attempted').exists()

    def test_requested_option_dropped_by_olddefconfig_stops_before_build(self):
        for requested, initial in (('1', ''), ('0', 'CONFIG_PTS_RETENTION_TEST=y\n')):
            with self.subTest(requested=requested):
                result, built = self.run_build_script(initial, '# CONFIG_PTS_RETENTION_TEST is not set', requested)
                self.assertEqual(result.returncode, 1)
                self.assertIn('after olddefconfig', result.stderr)
                self.assertFalse(built)

    def test_ibt_rejected_even_if_retention_option_survives(self):
        result, built = self.run_build_script('', 'CONFIG_PTS_RETENTION_TEST=y\nCONFIG_X86_KERNEL_IBT=y', '1')
        self.assertEqual(result.returncode, 1)
        self.assertFalse(built)

    def test_valid_retention_configuration_reaches_mock_build(self):
        result, built = self.run_build_script('', 'CONFIG_PTS_RETENTION_TEST=y\n# CONFIG_X86_KERNEL_IBT is not set', '1')
        self.assertEqual(result.returncode, 77)
        self.assertTrue(built)

    def test_unrequested_retention_does_not_block_regular_build(self):
        result, built = self.run_build_script('', '# CONFIG_PTS_RETENTION_TEST is not set\nCONFIG_X86_KERNEL_IBT=y', '0')
        self.assertEqual(result.returncode, 77)
        self.assertTrue(built)


class RetentionShortLauncherTests(unittest.TestCase):
    def invoke(self, *args):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake = root / 'systemd-run'
            fake.write_text('#!/usr/bin/python3\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\n')
            fake.chmod(0o755)
            script = Path(__file__).with_name('trp-retention-x86.sh')
            return subprocess.run(['sh', str(script), *args], text=True, capture_output=True,
                                  env=dict(os.environ, PATH=str(root) + ':' + os.environ['PATH']),
                                  timeout=5)

    def test_smt_shortcut_six_hours_and_total_memory_default(self):
        for arguments in (('smt', '6hours'), ('multi', '6hours', '--smt-test')):
            with self.subTest(arguments=arguments):
                result = self.invoke(*arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = json.loads(result.stdout.splitlines()[-1])
                self.assertIn('--smt-test', args)
                self.assertIn('--option=both' if arguments[0] == 'smt' else '--option=multi', args)
                if arguments[0] == 'smt':
                    self.assertEqual(args[args.index('--pages-2m') + 1], '16')
                self.assertIn('--time=6', args)
                self.assertEqual(args[args.index('--vm-mib') + 1], '512')
                self.assertTrue(any(arg.startswith('--unit=pts-trp-smt-') for arg in args))

    def test_multi_twelve_hours_submits_persistent_run_with_controls(self):
        result = self.invoke('multi', '12hours')
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(result.stdout.splitlines()[-1])
        self.assertIn('--collect', args)
        self.assertIn('run', args)  # runner always executes controls first
        self.assertIn('--option=multi', args)
        self.assertIn('--time=12', args)
        self.assertEqual(args[args.index('--vm-mib') + 1], '512')
        self.assertEqual(args[args.index('--cpu') + 1], '0')

    def test_local_has_no_background_vm_option(self):
        result = self.invoke('local', '12h')
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(result.stdout.splitlines()[-1])
        self.assertIn('--option=local', args)
        self.assertNotIn('--vm-mib', args)

    def test_explicit_overrides_follow_defaults(self):
        result = self.invoke('both', '12', '--vm-mib', '1024', '--seed', '9')
        self.assertEqual(result.returncode, 0, result.stderr)
        args = json.loads(result.stdout.splitlines()[-1])
        self.assertEqual(args[-4:], ['--vm-mib', '1024', '--seed', '9'])

    def test_invalid_duration_is_rejected_before_submission(self):
        for duration in ('0hours', '169hours', 'bad', '-1'):
            with self.subTest(duration=duration):
                result = self.invoke('multi', duration)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('Results:', result.stdout)


if __name__ == '__main__':
    unittest.main()
