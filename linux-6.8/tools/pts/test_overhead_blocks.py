"""Tests for ordered operation blocks and the kernel/user-space CSV contract."""

import contextlib
import errno
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("overhead-blocks.py")
SPEC = importlib.util.spec_from_file_location("overhead_blocks", SCRIPT)
blocks = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(blocks)

# The chronology is high -> low -> high, so sorting blocks by cycle would be wrong.
# A partial final block represents a single sample, with all statistics equal.
CSV = """# samples=5 block_size=2 baseline=17
metric,first,last,count,min,max,median,average
ttbr_switch,1,2,2,100,120,110,110
ttbr_switch,3,4,2,10,12,11,11
ttbr_switch,5,5,1,215,215,215,215
txsz_switch,1,2,2,14,14,14,14
txsz_switch,3,4,2,14,14,14,14
txsz_switch,5,5,1,14,14,14,14
"""

CSV_WITH_STDEV = """# samples=5 block_size=2 baseline=17
metric,first,last,count,min,max,median,average,sample_stdev_cycles
interrupt_prologue,1,2,2,10,16,13,13,4
interrupt_prologue,3,4,2,11,11,11,11,0
interrupt_prologue,5,5,1,215,215,215,215,
"""


def large_csv(samples=78000):
    source = "# samples={} block_size=1000 baseline=17\n".format(samples)
    source += "metric,first,last,count,min,max,median,average\n"
    for metric in blocks.ARM_METRICS:
        for first in range(1, samples + 1, 1000):
            last = min(samples, first + 999)
            source += "{},{},{},{},10,20,15,15\n".format(metric, first, last, last - first + 1)
    return source


def enospc_csv(completed=3, raw_cycles=1000017):
    source = "# samples=5 block_size=2 baseline=17\n"
    source += ("# status=ENOSPC ptbr_completed={} enospc_attempt={} "
               "enospc_raw_cycles={} enospc_cycles={}\n").format(
                   completed, completed + 1, raw_cycles, max(raw_cycles - 17, 0))
    source += "metric,first,last,count,min,max,median,average\n"
    for metric in blocks.ARM_METRICS:
        samples = completed if metric in blocks.PTBR_METRICS else 5
        for first in range(1, samples + 1, 2):
            last = min(samples, first + 1)
            source += "{},{},{},{},15,15,15,15\n".format(metric, first, last, last - first + 1)
    return source


class OrderedBlockTests(unittest.TestCase):
    def test_x86_complete_and_enospc(self):
        for completed in (0, 3, 5):
            source = "# arch=x86_64 counter=rdpmc_cpu_cycles\n"
            if completed == 5:
                source += large_csv(5)
            else:
                source += enospc_csv(completed)
            source = "\n".join(line.replace("ttbr_switch,", "cr3_switch,")
                               for line in source.splitlines()
                               if not line.startswith("txsz_switch,")) + "\n"
            result = blocks.parse_blocks(source)
            self.assertEqual(result.arch, "x86_64")
            expected = set(blocks.X86_METRICS)
            if not completed:
                expected -= blocks.PTBR_METRICS
            self.assertEqual(set(result.metrics), expected)
            rendered = blocks.render_text(result, blocks.X86_METRICS)
            self.assertIn("CR3 switch", rendered)
            self.assertNotIn("TxSZ switch", rendered)

    def test_rejects_cross_architecture_metric(self):
        with self.assertRaises(ValueError):
            blocks.parse_blocks("# arch=x86_64\n" + CSV)

    def test_normal_status_and_legacy_compatibility(self):
        legacy = blocks.parse_blocks(CSV)
        current = blocks.parse_blocks(CSV.replace("\n", "\n# status=complete ptbr_completed=5\n", 1))
        self.assertEqual(legacy.metrics, current.metrics)
        self.assertEqual(current.ptbr_completed, 5)
        self.assertEqual(current.status, "complete")
        self.assertIsNone(current.enospc)
        self.assertEqual(blocks.render_enospc_csv(current), "")
        self.assertNotIn("stdev", blocks.render_text(legacy, ["ttbr_switch"]))

    def test_renders_sample_stdev_and_unavailable_rows(self):
        result = blocks.parse_blocks(CSV_WITH_STDEV)
        rows = result.metrics["interrupt_prologue"]
        self.assertEqual([item.sample_stdev_cycles for item in rows], [4, 0, None])
        lines = blocks.render_text(result, ["interrupt_prologue"]).splitlines()
        header = next(index for index, line in enumerate(lines) if line.rstrip().endswith("stdev"))
        self.assertEqual([line.split()[-1] for line in lines[header + 1:]], ["4", "0", "-"])

    def test_rejects_malformed_sample_stdev(self):
        for source in (
            CSV_WITH_STDEV.replace(",13,13,4", ",13,13,4.2"),
            CSV_WITH_STDEV.replace(",13,13,4", ",13,13,-4"),
            CSV_WITH_STDEV.replace(",13,13,4", ",13,13"),
            CSV_WITH_STDEV.replace(",215,215,\n", ",215,215,0\n"),
        ):
            with self.subTest(source=source), self.assertRaises(ValueError):
                blocks.parse_blocks(source)

    def test_enospc_partial_block_uses_last_success_and_excludes_failed_call(self):
        result = blocks.parse_blocks(enospc_csv())
        self.assertEqual(result.status, "ENOSPC")
        self.assertEqual(result.enospc.last_success, 3)
        self.assertEqual(result.enospc.failed_attempt, 4)
        self.assertEqual(result.enospc.raw_cycles, 1000017)
        self.assertEqual(result.enospc.cycles, 1000000)
        for metric in blocks.ARM_METRICS:
            expected = 3 if metric in blocks.PTBR_METRICS else 5
            self.assertEqual(sum(item.count for item in result.metrics[metric]), expected)
            self.assertEqual(result.metrics[metric][-1].last, expected)
            self.assertTrue(all(item.maximum == 15 for item in result.metrics[metric]))
        self.assertEqual(result.metrics["pt_list_add"][-1].count, 1)
        text = blocks.render_text(result, ["pt_list_add"])
        self.assertIn("last successful PTBR sample: 3", text)
        self.assertIn("Failed PTBR add attempt: 4", text)
        self.assertIn("Raw cycles: 1,000,017", text)
        self.assertIn("baseline-corrected cycles: 1,000,000", text)
        report = blocks.render_enospc_csv(result)
        self.assertEqual(report.splitlines()[1], "ENOSPC,5,3,4,1000017,17,1000000")

    def test_enospc_on_first_attempt_and_baseline_clamp(self):
        result = blocks.parse_blocks(enospc_csv(completed=0, raw_cycles=16))
        self.assertEqual(result.ptbr_completed, 0)
        self.assertEqual(result.enospc.failed_attempt, 1)
        self.assertEqual(result.enospc.cycles, 0)
        self.assertEqual(set(result.metrics), set(blocks.ARM_METRICS) - blocks.PTBR_METRICS)
        self.assertIn("no successful PTBR samples", blocks.render_text(result, ["pt_list_add"]))

    def test_rejects_inconsistent_success_and_failure_metadata(self):
        raw = enospc_csv()
        malformed = (
            raw.replace("ptbr_completed=3", "ptbr_completed=5"),
            raw.replace("enospc_attempt=4", "enospc_attempt=5"),
            raw.replace(" enospc_cycles=1000000", ""),
            raw.replace("enospc_cycles=1000000", "enospc_cycles=1000001"),
            raw.replace("ttbr_switch,3,3,1,15,15,15,15", "ttbr_switch,3,4,2,15,15,15,15"),
            raw.replace("txsz_switch,5,5,1,15,15,15,15\n", ""),
            raw.replace("status=ENOSPC", "status=unknown"),
            raw.replace("status=ENOSPC", "status=complete"),
            raw.replace("pt_list_free,1,2,2,15,15,15,15\npt_list_free,3,3,1,15,15,15,15\n", ""),
        )
        for source in malformed:
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    blocks.parse_blocks(source)

    def test_offline_and_live_enospc_publish_both_success_and_failure_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / "source.csv"
            trigger = directory / "trigger"
            raw = enospc_csv()
            source.write_text(raw)
            for mode in ("offline", "live"):
                with self.subTest(mode=mode):
                    output = directory / mode
                    arguments = ["--output-dir", str(output)]
                    if mode == "offline":
                        arguments.extend(["--input", str(source)])
                    else:
                        arguments.extend(["--sysfs", str(trigger), "--csv-sysfs", str(source),
                                          "--samples", "5", "--block-size", "2"])
                    stdout = io.StringIO()
                    with contextlib.redirect_stdout(stdout):
                        self.assertEqual(blocks.main(arguments), 0)
                    self.assertIn("ENOSPC failed attempt", stdout.getvalue())
                    self.assertEqual((output / "blocks.csv").read_text(), raw)
                    self.assertIn("last successful PTBR sample: 3", (output / "blocks.txt").read_text())
                    self.assertIn("ENOSPC,5,3,4,1000017,17,1000000", (output / "enospc.csv").read_text())
            self.assertEqual(trigger.read_text(), "5 2\n")

    def test_preserves_chronology_and_partial_final_block(self):
        result = blocks.parse_blocks(CSV)
        self.assertEqual(result.baseline, 17)
        ordered = result.metrics["ttbr_switch"]
        self.assertEqual([item.median for item in ordered], [110, 11, 215])
        self.assertEqual([(item.first, item.last) for item in ordered], [(1, 2), (3, 4), (5, 5)])
        self.assertEqual(ordered[-1].count, 1)
        text = blocks.render_text(result, ["ttbr_switch"])
        self.assertLess(text.index("1-2"), text.index("3-4"))
        self.assertLess(text.index("3-4"), text.index("5-5"))
        self.assertIn("median", text)
        self.assertIn("average", text)

    def test_one_block_can_be_smaller_than_block_size(self):
        source = """# samples=2 block_size=1000 baseline=0
metric,first,last,count,min,max,median,average
ttbr_switch,1,2,2,10,20,15,15
"""
        result = blocks.parse_blocks(source)
        self.assertEqual(result.metrics["ttbr_switch"][0].count, 2)
        self.assertIn("unavailable", blocks.render_text(result, ["pts_call"]))

    def test_rejects_gaps_reordering_incomplete_groups_and_bad_statistics(self):
        first = "ttbr_switch,1,2,2,100,120,110,110\n"
        second = "ttbr_switch,3,4,2,10,12,11,11\n"
        malformed = (
            CSV.replace(" baseline=17", ""),
            CSV.replace(first + second, second + first),
            CSV.replace(second, ""),
            CSV.replace("ttbr_switch,5,5,1,215,215,215,215\n", ""),
            CSV.replace("ttbr_switch,1,2,2,100,120,110,110", "ttbr_switch,1,2,1,100,120,110,110"),
            CSV.replace("100,120,110,110", "100,120,130,110"),
            CSV.replace("100,120,110,110", "100,120,110,-1"),
            CSV.replace("ttbr_switch", "unknown_metric"),
        )
        for source in malformed:
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    blocks.parse_blocks(source)
        for settings in ((0, 1000), (78001, 1000), (65000, 78001), (65000, 0), (65000, 1)):
            with self.subTest(settings=settings):
                with self.assertRaises(ValueError):
                    blocks.validate_settings(*settings)

    def test_offline_full_csv_selected_text_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / "source.csv"
            raw = large_csv()
            self.assertGreater(len(raw), 4096)
            source.write_text(raw)
            output = directory / "rendered"
            arguments = ["--input", str(source), "--metric", "pt_list_add",
                         "--output-dir", str(output)]
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(blocks.main(arguments), 0)
            self.assertIn("PT list add (pt_list_add)", stdout.getvalue())
            self.assertNotIn("TTBR switch (ttbr_switch)", stdout.getvalue())
            self.assertIn("77,001-78,000", stdout.getvalue())
            self.assertEqual((output / "blocks.csv").read_text(), raw)
            self.assertTrue((output / "blocks.txt").is_file())
            self.assertFalse((output / "enospc.csv").exists())
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    blocks.main(arguments)
            self.assertEqual(raised.exception.code, 1)
            self.assertEqual((output / "blocks.csv").read_text(), raw)

    def test_live_default_request_uses_separate_trigger_and_csv_nodes(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            trigger, reader = directory / "trigger", directory / "reader"
            original_open, original_read = Path.open, Path.read_text
            written, reads = [], []
            raw = large_csv(65000)

            class SysfsWrite:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    pass

                def write(self, value):
                    written.append(value)

            def fake_open(path, *args, **kwargs):
                return SysfsWrite() if path == trigger else original_open(path, *args, **kwargs)

            def fake_read(path, *args, **kwargs):
                if path == reader:
                    reads.append(path)
                    return raw
                return original_read(path, *args, **kwargs)

            arguments = ["--sysfs", str(trigger), "--csv-sysfs", str(reader),
                         "--output-dir", str(directory / "capture")]
            with mock.patch.object(Path, "open", fake_open), mock.patch.object(Path, "read_text", fake_read):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(blocks.main(arguments), 0)
            self.assertEqual(written, ["65000 1000\n"])
            self.assertEqual(reads, [reader])
            self.assertEqual((directory / "capture" / "blocks.csv").read_text(), raw)
            arguments.extend(["--samples", "78000"])
            arguments[arguments.index("--output-dir") + 1] = str(directory / "mismatched")
            with mock.patch.object(Path, "open", fake_open), mock.patch.object(Path, "read_text", fake_read):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        blocks.main(arguments)
            self.assertEqual(raised.exception.code, 1)
            self.assertFalse((directory / "mismatched").exists())

    def test_changed_snapshot_has_actionable_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            trigger = Path(temporary) / "trigger"
            trigger.touch()
            stderr = io.StringIO()
            with mock.patch.object(Path, "read_text", side_effect=OSError(errno.EAGAIN, "retry")):
                with contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as raised:
                        blocks.main(["--sysfs", str(trigger)])
            self.assertEqual(raised.exception.code, 1)
            self.assertIn("measurement changed while reading", stderr.getvalue())

    def test_plot_preserves_order_and_uses_sample_index_axis(self):
        plt, figure, axis = mock.Mock(), mock.Mock(), mock.Mock()

        class Axes:
            flat = [axis]

        plt.subplots.return_value = (figure, Axes())
        blocks.render_plot(blocks.parse_blocks(CSV), ["ttbr_switch"], Path("blocks.png"), plt)
        median_line, average_line = axis.plot.call_args_list
        self.assertEqual(median_line.args[0], [1.5, 3.5, 5.0])
        self.assertEqual(median_line.args[1], [110, 11, 215])
        self.assertEqual(average_line.args[1], [110, 11, 215])
        band = axis.fill_between.call_args
        self.assertEqual(band.args[1], [100, 10, 215])
        self.assertEqual(band.args[2], [120, 12, 215])
        self.assertEqual(axis.vlines.call_args.args, band.args)
        axis.set_xlabel.assert_called_once_with("Measurement index (ordered, 1-based)")

    def test_optional_plot_dependency_error(self):
        with mock.patch.dict("sys.modules", {"matplotlib": None}):
            with self.assertRaisesRegex(ValueError, "requires matplotlib"):
                blocks.load_plotter()

    def test_enospc_failed_cost_is_excluded_from_plot_data(self):
        plt, figure, axis = mock.Mock(), mock.Mock(), mock.Mock()

        class Axes:
            flat = [axis]

        plt.subplots.return_value = (figure, Axes())
        blocks.render_plot(blocks.parse_blocks(enospc_csv()), ["pt_list_add"], Path("blocks.png"), plt)
        for call in axis.plot.call_args_list:
            self.assertEqual(call.args[0], [1.5, 3.0])
            self.assertEqual(call.args[1], [15, 15])
        self.assertIn("failed timing excluded", figure.suptitle.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
