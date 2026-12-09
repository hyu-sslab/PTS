#!/usr/bin/env python3
"""Capture ARM64 PTS gate evidence from two vmlinux ELF files; no target access."""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys


def command(argv):
    return subprocess.run(argv, check=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


class Kernel:
    def __init__(self, path, prefix):
        self.path = path.resolve()
        self.prefix = prefix
        self.nm_text = command([prefix + 'nm', '-n', '-S', str(self.path)])
        self.symbols = {}
        self.sizes = {}
        for line in self.nm_text.splitlines():
            match = re.fullmatch(r'([0-9a-fA-F]+) (?:([0-9a-fA-F]+) )?\w (\S+)', line)
            if match:
                address, size, name = match.groups()
                self.symbols[name] = int(address, 16)
                if size:
                    self.sizes[name] = int(size, 16)
        # Use ELF section addresses/offsets to retain exact linked instruction bytes.
        # Binutils supplies authoritative symbol bounds and human-readable disassembly.
        with self.path.open('rb') as stream:
            header = stream.read(64)
            if header[:6] != b'\x7fELF\x02\x01':
                raise ValueError(f'{path}: requires little-endian ELF64')
            if struct.unpack_from('<H', header, 18)[0] != 183:
                raise ValueError(f'{path}: requires AArch64 ELF')
            shoff = struct.unpack_from('<Q', header, 40)[0]
            shentsize, shnum = struct.unpack_from('<HH', header, 58)
            self.sections = []
            for index in range(shnum):
                stream.seek(shoff + index * shentsize)
                row = stream.read(shentsize)
                _, kind, _, address, offset, size = struct.unpack_from('<IIQQQQ', row)
                if kind != 8:  # SHT_NOBITS has no backing bytes.
                    self.sections.append((address, offset, size))
        self.start = self.symbols['_ttbr_write']
        self.end = self.start + self.sizes['_ttbr_write']
        self.abort_call = self.symbols.get('pts_retention_abort_call', self.end - 8)
        self.disassembly = self.disassemble(self.start, self.end)
        self.instructions = self.parse_instructions(self.disassembly)
        candidates = [address for address, _, mnemonic in self.instructions
                      if re.fullmatch(r'msr\s+ttbr1_el1,\s*x2', mnemonic)]
        if len(candidates) != 1:
            raise ValueError(f'{path}: expected exactly one TTBR1 write in _ttbr_write')
        self.a2 = candidates[0]
        self.guarded_entry = self.symbols.get('pts_retention_a2')
        self.write_label = self.symbols.get('pts_retention_ttbr_write')
        self.critical_end = self.symbols['_CRITICAL_SECTION_END']
        self.abort = self.symbols.get('pts_retention_abort', self.symbols.get('.error'))
        if not (self.start <= self.a2 < self.critical_end < self.abort < self.abort_call < self.end):
            raise ValueError(f'{path}: invalid gate bounds')
        call = self.read(self.abort_call, 4)
        if (int.from_bytes(call, 'little') & 0xfc000000) != 0x94000000:
            raise ValueError(f'{path}: terminal abort instruction must be BL')
        if self.write_label is None:
            if self.guarded_entry is not None and self.guarded_entry != self.a2:
                raise ValueError(f'{path}: pts_retention_a2 does not mark the TTBR1 write')
        elif self.write_label != self.a2 or not (self.start < self.guarded_entry < self.a2):
            raise ValueError(f'{path}: guarded A2 entry/write labels inconsistent with disassembly')
        for symbol, expected in [('pts_retention_post_write', self.a2 + 4),
                                 ('pts_retention_abort', self.abort),
                                 ('pts_retention_abort_call', self.abort_call)]:
            if symbol in self.symbols and self.symbols[symbol] != expected:
                raise ValueError(f'{path}: {symbol} inconsistent with disassembly')

    def read(self, address, count):
        for base, offset, size in self.sections:
            if base <= address and address + count <= base + size:
                with self.path.open('rb') as stream:
                    stream.seek(offset + address - base)
                    return stream.read(count)
        raise ValueError(f'{self.path}: range {address:#x}+{count:#x} has no ELF section')

    def disassemble(self, start, end):
        return command([self.prefix + 'objdump', '-d', str(self.path),
                        f'--start-address={start:#x}', f'--stop-address={end:#x}'])

    @staticmethod
    def parse_instructions(text):
        result = []
        for line in text.splitlines():
            match = re.match(r'\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(.+)', line)
            if match:
                address, word, mnemonic = match.groups()
                result.append((int(address, 16), word, mnemonic.strip()))
        return result

    def normalized(self):
        rows = []
        for address, _, instruction in self.instructions:
            if address >= self.abort_call:
                continue
            instruction = instruction.split('//')[0].strip()
            # Normalize only targets internal to this gate to their gate-relative
            # offset; remove symbol annotation aliases without dropping immediates.
            def branch(match):
                target = int(match.group(0), 16)
                if self.start <= target < self.end:
                    return f'gate+{target - self.start:#x}'
                return match.group(0)
            instruction = re.sub(r'\b[0-9a-f]{12,16}\b', branch, instruction)
            instruction = re.sub(r'\s*<[^>]*>', '', instruction)
            rows.append(f'{address - self.start:04x}: {instruction}')
        return rows

    def ttbr1_path(self):
        """Linked instructions actually reachable from TTBR1 write to validation/abort.

        Only known PC-relative operands are normalized, and their resolved
        targets are checked first. This deliberately excludes the new guard
        preamble and the success/recovery tail, which are audited separately.
        """
        insns = {address: re.sub(r'\s*<[^>]*>', '', mnemonic.split('//')[0]).strip()
                 for address, _, mnemonic in self.instructions}

        def target(mnemonic, opcode):
            match = re.fullmatch(rf'{re.escape(opcode)}\s+([0-9a-f]{{12,16}})', mnemonic)
            if not match:
                raise ValueError(f'{self.path}: cannot decode {opcode}: {mnemonic}')
            return int(match.group(1), 16)

        if not re.fullmatch(r'msr\s+ttbr1_el1,\s*x2', insns[self.a2]):
            raise ValueError(f'{self.path}: TTBR1 write changed')
        if insns[self.a2 + 4] != 'isb':
            raise ValueError(f'{self.path}: missing post-write ISB')
        validation = target(insns[self.a2 + 8], 'b')
        if not (self.a2 + 8 < validation < self.critical_end):
            raise ValueError(f'{self.path}: TTBR1 path misses validation')
        path = [self.a2, self.a2 + 4, self.a2 + 8]
        path += list(range(validation, self.critical_end, 4))
        path += list(range(self.abort, self.abort_call, 4))
        if any(address not in insns for address in path):
            raise ValueError(f'{self.path}: incomplete TTBR1 path')
        rows = []
        for address in path:
            mnemonic = insns[address]
            if address == self.a2 + 8:
                mnemonic = 'b <validation>'
            elif mnemonic.startswith('b.ne'):
                if target(mnemonic, 'b.ne') != self.abort:
                    raise ValueError(f'{self.path}: mismatch branch misses abort')
                mnemonic = 'b.ne <abort>'
            elif mnemonic.startswith('adr\tx17,') or mnemonic.startswith('adr x17,'):
                if target(mnemonic, 'adr\tx17,') != address + 8:
                    raise ValueError(f'{self.path}: slot return ADR changed')
                mnemonic = 'adr x17, <after-slot>'
            elif mnemonic.startswith('adrp\tx0,') or mnemonic.startswith('adrp x0,'):
                expected = (self.symbols['ttbr_exec_list'] if address < self.critical_end
                            else self.symbols['write_ttbr_panic_msg']) & ~0xfff
                if target(mnemonic, 'adrp\tx0,') != expected:
                    raise ValueError(f'{self.path}: ADRP target changed')
                mnemonic = ('adrp x0, <ttbr_exec_list>' if address < self.critical_end
                            else 'adrp x0, <panic_message>')
            elif mnemonic.startswith('add\tx0, x0, #') or mnemonic.startswith('add x0, x0, #'):
                if address == self.abort + 4:
                    expected = self.symbols['write_ttbr_panic_msg'] & 0xfff
                    if int(mnemonic.rsplit('#', 1)[1], 0) != expected:
                        raise ValueError(f'{self.path}: panic-message low address changed')
                    mnemonic = 'add x0, x0, <panic_message_lo12>'
            rows.append(re.sub(r'\s+', ' ', mnemonic))
        return rows

    def has_guarded_gate_pattern(self):
        if self.write_label is None or self.guarded_entry is None:
            return False
        insns = {address: re.sub(r'\s+', ' ', re.sub(r'\s*<[^>]*>', '',
                                            mnemonic.split('//')[0]).strip())
                 for address, _, mnemonic in self.instructions}
        # The ordinary entry must save/mask its original DAIF before branching
        # around the direct-A2 prologue. Otherwise the direct-entry mrs would
        # capture an already masked DAIF and leave ordinary callers masked.
        branch = re.fullmatch(r'b\s+([0-9a-f]{12,16})',
                              insns.get(self.start + 20, ''))
        ordinary_daif_ok = (
            insns.get(self.start) == 'mrs x4, daif' and
            insns.get(self.start + 4) == 'msr daifset, #0xf' and
            branch is not None and
            int(branch.group(1), 16) == self.guarded_entry + 8)
        pre = [mnemonic.split('//')[0].strip() for address, _, mnemonic in self.instructions
               if self.guarded_entry <= address < self.a2]
        tail = [mnemonic.split('//')[0].strip() for address, _, mnemonic in self.instructions
                if self.critical_end <= address < self.abort]
        return (ordinary_daif_ok and bool(pre) and
                re.fullmatch(r'mrs\s+x4,\s*daif', pre[0]) is not None and
                any(item.startswith('msr\tdaifset,') or item.startswith('msr daifset,') for item in pre) and
                any(item.startswith('ldaxr\tw7,') or item.startswith('ldaxr w7,') for item in pre) and
                any(item.startswith('stxr\tw9,') or item.startswith('stxr w9,') for item in pre) and
                pre[-1] == 'isb' and
                any(item.startswith('stlr\twzr,') or item.startswith('stlr wzr,') for item in tail))

    def capture(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'symbols.txt').write_text(self.nm_text)
        (directory / 'gate.disasm').write_text(self.disassembly)
        (directory / 'gate.bin').write_bytes(self.read(self.start, self.end - self.start))
        (directory / 'preserved.bin').write_bytes(self.read(self.start, self.abort_call - self.start))
        # Validation re-executes a 20-byte slot. The harness uses existing index 0;
        # slot bytes in ELF are initially zero and patched at boot, not runtime proof.
        slot = self.symbols['ttbr_exec_list']
        (directory / 'ptlist-slot0.linked.bin').write_bytes(self.read(slot, 20))
        symbols = ['_trp_start', '_trp_end', 'ttbr_exec_list', 'ttbr_exec_list_end',
                   '_ttbr_write', '_CRITICAL_SECTION_START', '_CRITICAL_SECTION_END',
                   'pts_retention_a2', 'pts_retention_ttbr_write', 'pts_retention_post_write',
                   'pts_retention_abort', 'pts_retention_abort_call']
        return {
            'path': str(self.path), 'sha256': digest(self.path),
            'symbols': {name: hex(self.symbols[name]) for name in symbols if name in self.symbols},
            'gate_bytes': self.end - self.start,
            'preserved_bytes': self.abort_call - self.start,
            'a2_address': hex(self.a2), 'abort_address': hex(self.abort) if self.abort is not None else None,
            'guarded_a2_entry_address': hex(self.guarded_entry) if self.write_label is not None else None,
            'ttbr1_write_address': hex(self.a2),
            'guarded_gate_pattern_present': self.has_guarded_gate_pattern(),
            'abort_call_address': hex(self.abort_call),
            'gate_offset_in_trp': self.start - self.symbols['_trp_start'],
            'a2_offset_in_gate': self.a2 - self.start,
            'abort_call_offset_in_gate': self.abort_call - self.start,
            'abort_call_disassembly': next(text for address, _, text in self.instructions
                                           if address == self.abort_call),
            'preserved_sha256': hashlib.sha256(self.read(self.start, self.abort_call - self.start)).hexdigest(),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before', type=Path, required=True)
    parser.add_argument('--after', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True,
                        help='new directory; existing evidence is never overwritten')
    parser.add_argument('--cross-prefix', default='aarch64-linux-gnu-')
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    kernels = [Kernel(args.before, args.cross_prefix), Kernel(args.after, args.cross_prefix)]
    before, after = kernels
    captured = [kernel.capture(args.out / name) for kernel, name in zip(kernels, ['before', 'after'])]
    same_bytes = before.read(before.start, before.abort_call - before.start) == after.read(after.start, after.abort_call - after.start)
    same_placement = captured[0]['gate_offset_in_trp'] == captured[1]['gate_offset_in_trp']
    same_footprint = all(captured[0][key] == captured[1][key] for key in
                         ['gate_bytes', 'preserved_bytes', 'a2_offset_in_gate', 'abort_call_offset_in_gate'])
    normalized_diff = list(difflib.unified_diff(before.normalized(), after.normalized(),
                                               fromfile='before', tofile='after', lineterm=''))
    (args.out / 'normalized.diff').write_text('\n'.join(normalized_diff) + ('\n' if normalized_diff else ''))
    before_path, after_path = before.ttbr1_path(), after.ttbr1_path()
    ttbr1_path_diff = list(difflib.unified_diff(before_path, after_path,
                                               fromfile='before TTBR1 path',
                                               tofile='after TTBR1 path', lineterm=''))
    (args.out / 'ttbr1-path.diff').write_text('\n'.join(ttbr1_path_diff) +
                                            ('\n' if ttbr1_path_diff else ''))
    guarded_variant = (before.write_label is None and after.write_label is not None and
                       after.has_guarded_gate_pattern() and
                       not ttbr1_path_diff and not (same_bytes and same_placement and same_footprint))
    scope = ('Linked gate bytes and TTBR1 write/validation/abort path only; '
             'excludes terminal abort BL and trailing RET. Runtime PTList '
             'contents, mappings, recovery, controls and remote TLBI safety '
             'require target evidence.')
    if after.write_label is not None:
        scope += (' Guarded variant changes the gate preamble and full placement; '
                  'full-gate bytes and placement are reported separately.')
    report = {
        'before': captured[0], 'after': captured[1],
        'byte_identical_before_terminal_abort_call': same_bytes,
        'normalized_disassembly_identical_before_terminal_abort_call': not normalized_diff,
        'same_gate_offset_in_trp': same_placement, 'same_instruction_footprint': same_footprint,
        'terminal_abort_call_identical': before.read(before.abort_call, 4) == after.read(after.abort_call, 4),
        'critical_sequence_preserved': same_bytes and same_placement and same_footprint,
        'ttbr1_write_validation_abort_path_identical': not ttbr1_path_diff,
        'guarded_variant_audit_pass': guarded_variant,
        'runtime_result': 'NOT_RUN',
        'scope': scope,
    }
    (args.out / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: value for key, value in report.items() if key not in ('before', 'after')}, indent=2))
    return 0 if report['critical_sequence_preserved'] or guarded_variant else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f'audit failed: {error}', file=sys.stderr)
        sys.exit(2)
