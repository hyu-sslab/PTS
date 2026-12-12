"""Mixed-leaf profile/evidence regression checks."""
import copy
import tempfile
from pathlib import Path
from unittest import TestCase, mock

import test_trp_retention_x86_runner as base
import test_trp_retention_x86_smt as smt

R = base.RETENTION


class MixedTests(TestCase):
    def args(self, *extra):
        a = R.parser().parse_args(['run', '--platform', 'Intel fixture',
            '--output', '/tmp/not-run', '--option=both', '--pages-2m=16', *extra])
        a.seconds = 21600
        return a

    def test_command_and_profile(self):
        a = self.args()
        self.assertEqual(R.main_run_command(a), 'run_mixed 0 21600 128 16 0 1')
        profile = R.requested_control_profile(a)
        self.assertEqual((profile['pages'], profile['leaf_bytes']), (144, 0))
        self.assertEqual((profile['pages_4k'], profile['pages_2m']), (128, 16))
        R.validate_pressure_options(a)
        for extra in ('--pages-2m=17', '--option=multi', '--leaf-bytes=2097152'):
            with self.assertRaises(ValueError):
                R.validate_pressure_options(self.args(extra))

    def test_verified_pmd_required_after_permissions_change(self):
        profile = R.requested_control_profile(self.args())
        status = dict(profile, verified_pages_4k=128, verified_pages_2m=16,
                      chain_pte_first=1, chain_pte_last=1,
                      chain_pmd_first=129, chain_pmd_last=129)
        self.assertFalse(R.mixed_leaf_errors(status, profile))
        for key, value in [('verified_pages_2m', 0), ('chain_pmd_last', 1),
                           ('chain_pmd_first', 131), ('chain_pte_first', (1 << 63) | 1)]:
            broken = dict(status, **{key: value})
            self.assertTrue(R.mixed_leaf_errors(broken, profile))
            with self.assertRaises(RuntimeError):
                R.require_control_profile(broken, profile)

    def test_mixed_control_sysfs_command(self):
        a = self.args()
        state = dict(base.RetentionTests().fixture()[1], **R.requested_control_profile(a))
        state.update(id=1, state='complete', verified_pages_4k=128, verified_pages_2m=16,
                     chain_pte_first=1, chain_pte_last=1, chain_pmd_first=129, chain_pmd_last=129)
        recorder = mock.Mock()
        recorder.status.return_value = state
        with mock.patch.object(R, 'read_status', return_value=('', {'id': 0, 'mixed_test_supported': 1, 'chain_jump': 'absolute64_xor'})), \
             mock.patch.object(R, 'write_command') as write:
            R.wait_controls(a, recorder)
            self.assertEqual(write.call_args.args[1], 'controls_mixed 0 128 16 0 1')

    def test_external_normal_cpu_coverage_and_memory_bound(self):
        a = self.args()
        plan = R.external_pressure_plan(a, list(range(1, 28)), None, 128 * 1024**3, Path('/tmp/unused'))
        self.assertEqual(len(plan), 55)
        for kind in ('far', 'huge'):
            self.assertEqual([row['cpu'] for row in plan if row['kind'] == kind], list(range(1, 28)))
        self.assertEqual(sum(row['vm_bytes'] for row in plan), 512 * 1024**2)
        with self.assertRaises(ValueError):
            R.external_pressure_plan(a, list(range(1, 28)), None, 1024**3, Path('/tmp/unused'))

    def test_smt_adds_both_sizes_to_every_background_cpu(self):
        a = self.args('--option=multi', '--pages-2m=0', '--smt-test')
        layout = R.smt_layout(smt.SMTTests().topology(), 0)
        plan = R.external_pressure_plan(a, layout['online'][1:], layout, 48 * 1024**3, Path('/tmp/unused'))
        for kind in ('far', 'huge'):
            self.assertEqual([row['cpu'] for row in plan if row['kind'] == kind], list(range(1, 12)))
        self.assertEqual(sum(row['vm_bytes'] for row in plan), 512 * 1024**2)
        self.assertEqual(len(plan), 23)
        self.assertFalse(any(row['cpu'] == 0 for row in plan))

    def test_ready_identity_counts_and_duration(self):
        a = self.args()
        worker = R.external_pressure_plan(a, [1], None, 128 * 1024**3, Path('/tmp/unused'))[-1]
        ready = dict(schema=1, pid=55, cpu=1, pages_2m=16, verified_pages_2m=16,
                     anon_huge_kb=32768, seconds=25200)
        self.assertFalse(R.huge_ready_errors(ready, worker, 55))
        for key in ready:
            broken = dict(ready); broken[key] += 1
            self.assertTrue(R.huge_ready_errors(broken, worker, 55))

    def test_report_does_not_accept_missing_huge_evidence(self):
        manifest, controls, final, observations, _ = base.RetentionTests().fixture()
        manifest['external_pressure_schema'] = 2
        verdict = R.evaluate(manifest, controls, final, observations, [])
        self.assertIn('huge_far_evidence_missing', verdict['failure_reasons'])

    def test_actual_kernel_command_parser(self):
        import subprocess
        source = (Path(__file__).resolve().parents[2] / 'arch/x86_pts/pts_retention.c').read_text()
        declaration = source[source.index('struct pts_retention_status {'):source.index('\nstatic struct pts_retention_status')]
        store = source[source.index('static ssize_t pts_retention_store'):]
        parse = store[store.index('\tfields = sscanf'):store.index('\tif (pts_retention_task)')]
        program = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
typedef uint64_t u64;
#define PAGE_SIZE 4096
#define SZ_4K 4096
#define SZ_2M 2097152
#define nr_cpu_ids 64
#define cpu_online(cpu) ((cpu) < 64)
''' + declaration + r'''
static int parse(const char *buf, struct pts_retention_status *out)
{
    struct pts_retention_status next = { .state = "preparing", .local_pressure = 1 };
    char command[24] = {}, extra;
    int fields, ret = 0;
''' + parse + r'''
out:
    *out = next;
    return ret;
}
int main(void)
{
    struct pts_retention_status s;
    assert(!parse("run_mixed 0 21600 128 16 1 42", &s));
    assert(s.cpu==0 && s.seconds==21600 && s.pages==144 && s.pages_4k==128 && s.pages_2m==16);
    assert(s.shuffle==1 && s.seed==42 && s.leaf_bytes==0 && s.local_pressure==1 && !s.smt_mode);
    assert(!parse("controls_mixed 0 128 16 0 42", &s));
    assert(s.seconds==0 && s.seed==42 && s.leaf_bytes==0 && s.pages==144);
    assert(!parse("controls_mixed_smt 0 128 16 0 42 28", &s));
    assert(s.seconds==0 && s.seed==42 && s.leaf_bytes==0 && s.smt_mode==1 && s.smt_sibling==28);
    assert(!parse("run_mixed_smt 0 21600 128 16 1 42 28", &s));
    assert(s.seconds==21600 && s.pages==144 && s.pages_4k==128 && s.pages_2m==16);
    assert(s.local_pressure==1 && s.smt_mode==1 && s.smt_sibling==28 && s.leaf_bytes==0 && s.seed==42 && s.shuffle==1);
    assert(parse("run_mixed_smt 0 21600 128 16 1 42", &s)==-EINVAL);
    assert(parse("run_mixed_smt 0 21600 128 16 1 42 0", &s)==-EINVAL);
    assert(parse("run_mixed_smt 0 21600 128 16 1 42 28 junk", &s)==-EINVAL);
    assert(!parse("run_smt 0 21600 128 0 42 4096 1 28", &s));
    assert(s.local_pressure==1 && s.pages==128 && s.smt_sibling==28);
    assert(!parse("run_smt 0 21600 0 0 42 0 0 28", &s));
    assert(s.local_pressure==0 && s.pages==0 && s.pages_4k==0 && s.smt_sibling==28);
    assert(!parse("run 0 30 128 0 42 4096 1", &s));
    assert(s.pages_4k==128 && !s.pages_2m && s.seed==42 && s.leaf_bytes==4096);
    assert(parse("controls_mixed 0 128 16 0 42 junk", &s)==-EINVAL);
    assert(parse("controls_mixed_smt 0 128 16 0 42", &s)==-EINVAL);
    assert(parse("run_mixed 0 0 128 16 0 42", &s)==-EINVAL);
    assert(parse("run_mixed 0 30 128 17 0 42", &s)==-EINVAL);
    assert(parse("run_mixed 0 30 0 16 0 42", &s)==-EINVAL);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'parser.c').write_text(program)
            subprocess.run(['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-sign-compare',
                            str(path / 'parser.c'), '-o', str(path / 'parser')], check=True)
            subprocess.run([str(path / 'parser')], check=True, timeout=5)

    def test_smt_both_command_and_topology(self):
        a = self.args('--smt-test')
        with mock.patch.object(R.platform, 'machine', return_value='x86_64'):
            layout = R.prepare_topology(a, smt.SMTTests().topology())
        self.assertEqual(layout['sibling'], 6)
        self.assertEqual(R.main_run_command(a), 'run_mixed_smt 0 21600 128 16 0 1 6')
        profile = R.requested_control_profile(a)
        self.assertEqual((profile['local_pressure'], profile['smt_mode'], profile['pages_2m']), (1, 1, 16))

    def test_smt_both_rejects_previous_kernel_before_writing(self):
        a = self.args('--smt-test')
        a.sibling_cpu = 6
        with mock.patch.object(R, 'read_status', return_value=('', {
                'id': 0, 'mixed_test_supported': 1, 'smt_test_supported': 1})), \
             mock.patch.object(R, 'write_command') as write:
            with self.assertRaisesRegex(RuntimeError, 'SMT with local pressure'):
                R.wait_controls(a, mock.Mock())
            write.assert_not_called()

    def test_smt_both_report_has_local_and_smt_evidence(self):
        fixture = list(base.RetentionTests().fixture())
        a = self.args('--smt-test')
        a.sibling_cpu = 6
        profile = R.requested_control_profile(a)
        fixture[0]['profile'].update(profile, option='both')
        fixture[0]['control_profile'].update(profile)
        fixture[0]['topology']['smt'] = 'enabled'
        for status in fixture[1:3]:
            status.update(profile, verified_pages_4k=128, verified_pages_2m=16,
                          chain_pte_first=1, chain_pte_last=1, chain_pmd_first=129, chain_pmd_last=129)
        fixture[3] = [{'health': smt.SMTTests().health(10)}, {'health': smt.SMTTests().health(20)}]
        result = R.evaluate(*fixture)
        self.assertEqual(result['failure_reasons'], [])
        self.assertTrue(result['requested_run_complete'])
        self.assertIn('smt_exploratory_only', result['incomplete_prerequisites'])
        self.assertNotIn('local_itlb_pressure_not_requested', result['incomplete_prerequisites'])
        fixture[2]['local_pressure'] = 0
        self.assertIn('kernel_profile_mismatch_local_pressure', R.evaluate(*fixture)['failure_reasons'])

    def test_smt_shortcut_selects_both_and_mixed_leaves(self):
        import subprocess, os
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / 'systemd-run'
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            fake.chmod(0o755)
            script = Path(__file__).with_name('trp-retention-x86.sh')
            result = subprocess.run(['sh', str(script), 'smt', '6hours'],
                env=dict(os.environ, PATH=directory + ':' + os.environ['PATH']),
                text=True, capture_output=True, check=True)
            argv = result.stdout.splitlines()
            self.assertIn('--option=both', argv)
            self.assertIn('--smt-test', argv)
            self.assertEqual(argv[argv.index('--pages-2m') + 1], '16')
            self.assertIn('--time=6', argv)

    def test_intel_all_55_cpus_receive_both_instruction_sizes(self):
        a = self.args('--smt-test')
        a.seconds = 86400
        layout = {'online': list(range(56)), 'victim': 0, 'sibling': 28}
        plan = R.external_pressure_plan(a, list(range(1, 56)), layout, 128 * 1024**3, Path('/tmp/unused'))
        self.assertEqual(len(plan), 111)
        for kind in ('far', 'huge'):
            self.assertEqual([w['cpu'] for w in plan if w['kind'] == kind], list(range(1, 56)))
        vm = [w for w in plan if w['kind'] == 'vm']
        self.assertEqual(len(vm), 1)
        self.assertEqual(vm[0]['vm_bytes'], 512 * 1024**2)
        self.assertEqual(vm[0]['affinity'], list(range(1, 56)))
        for w in plan:
            if w['kind'] == 'huge':
                self.assertEqual(w['argv'][3], '90000')
            else:
                self.assertEqual(w['argv'][w['argv'].index('--timeout') + 1], '90000s')
        with self.assertRaisesRegex(ValueError, 'CPU set'):
            R.external_pressure_plan(a, [28], layout, 128 * 1024**3, Path('/tmp/unused'))

    def test_all_cpu_report_rejects_missing_instruction_cpu(self):
        fixture = list(base.RetentionTests().fixture())
        a = self.args()
        plan = R.external_pressure_plan(a, [1, 2], None, 128 * 1024**3, Path('/tmp/unused'))
        fixture[0].update(external_pressure_schema=2,
            external_pressure_scope='all_non_victim_logical_cpus_v1', background_cpus=[1, 2],
            external_pressure_plan=plan, huge_far_helper_binary={'sha256': 'a' * 64})
        for kind in ('far', 'huge'):
            changed = copy.deepcopy(fixture)
            changed[0]['external_pressure_plan'] = [w for w in plan if not (w['kind'] == kind and w['cpu'] == 2)]
            self.assertIn('external_cpu_coverage_' + kind, R.evaluate(*changed)['failure_reasons'])

    def test_old_near_allocation_kernel_rejected_before_control_write(self):
        a = self.args('--smt-test')
        a.sibling_cpu = 6
        with mock.patch.object(R, 'read_status', return_value=('', {
                'id': 0, 'mixed_test_supported': 1, 'smt_test_supported': 1,
                'smt_local_test_supported': 1})), mock.patch.object(R, 'write_command') as write:
            with self.assertRaisesRegex(RuntimeError, 'absolute64 chain fix'):
                R.wait_controls(a, mock.Mock())
            write.assert_not_called()
