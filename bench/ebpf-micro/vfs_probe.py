#!/usr/bin/env python3
"""Keep entry/exit VFS probes loaded until terminated."""
import argparse
from pathlib import Path
import signal
from bcc import BPF

PROGRAM = r"""
int vfs_do_entry(struct pt_regs *ctx) { return 0; }
int vfs_do_exit(struct pt_regs *ctx) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "program", nargs="?", type=Path, help="generated x86 VFS benchmark program"
    )
    args = parser.parse_args()
    text = args.program.read_text() if args.program else PROGRAM
    entry, ret = (("trace_func_entry", "trace_func_return") if args.program
                  else ("vfs_do_entry", "vfs_do_exit"))
    stop_signals = {signal.SIGINT, signal.SIGTERM}
    signal.pthread_sigmask(signal.SIG_BLOCK, stop_signals)
    bpf = BPF(text=text)
    try:
        bpf.attach_kprobe(event="vfs_read", fn_name=entry)
        bpf.attach_kretprobe(event="vfs_read", fn_name=ret)
        if args.program and bpf.num_open_kprobes() != 2:
            raise RuntimeError("expected both vfs_read entry and return probes")
        print("VFS_PROBES_READY", flush=True)
        signal.sigwait(stop_signals)
    finally:
        bpf.cleanup()


if __name__ == "__main__":
    main()
