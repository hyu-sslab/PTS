#!/usr/bin/env python3
"""Compare original and diagnostic x86 TRP gates (ELF64, binutils only).

Relocatable-object evidence cannot certify the final booted image. Run again
on both linked vmlinux files before supplying this report to a long run.
"""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess


class Image:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.data = self.path.read_bytes()
        h = struct.unpack_from('<16sHHIQQQIHHHHHH', self.data)
        if h[0][:6] != b'\x7fELF\x02\x01' or h[2] != 62:
            raise ValueError('requires little-endian x86-64 ELF')
        self.kind = h[1]
        self.sections = [struct.unpack_from('<IIQQQQIIQQ', self.data, h[6] + i * h[11])
                         for i in range(h[12])]
        self.symbols = {}
        self.symbol_tables = {}
        for section_index, section in enumerate(self.sections):
            if section[1] != 2:
                continue
            strings = self.sections[section[6]]
            names = self.data[strings[4]:strings[4] + strings[5]]
            self.symbol_tables[section_index] = []
            for offset in range(section[4], section[4] + section[5], section[9]):
                name, _, _, shndx, value, size = struct.unpack_from('<IBBHQQ', self.data, offset)
                name = names[name:names.index(b'\0', name)].decode()
                self.symbol_tables[section_index].append(name)
                if not shndx or shndx >= len(self.sections):
                    continue
                self.symbols[name] = (value, size, shndx)
        self.gate = self.symbols['_cr3_write_by_index_with_fields']
        self.a2 = self.symbols['cr3_critical_start'][0]
        if 'pts_retention_abort_call' in self.symbols:
            self.abort_call = self.symbols['pts_retention_abort_call'][0]
        else:
            # Find the terminal mismatch call by following the CR3 validation branch.
            section = '.trp.text' if self.kind == 1 else '.trp'
            text = subprocess.check_output([
                'objdump', '-d', '-j', section, str(self.path),
                '--start-address=' + hex(self.a2),
                '--stop-address=' + hex(self.symbols['cr3_critical_end'][0]),
            ], text=True)
            branches = re.findall(r'\bjne\s+([0-9a-f]+)\s', text)
            if len(branches) != 1:
                raise ValueError('cannot identify the CR3 mismatch branch')
            mismatch = int(branches[0], 16)
            text = subprocess.check_output([
                'objdump', '-d', '-j', section, str(self.path),
                '--start-address=' + hex(mismatch),
                '--stop-address=' + hex(mismatch + 64),
            ], text=True)
            calls = re.findall(r'^\s*([0-9a-f]+):[^\n]*\bcall\s', text, re.M)
            if not calls:
                raise ValueError('cannot identify the mismatch panic call')
            self.abort_call = int(calls[0], 16)
        if self.read(self.abort_call, 1) != b'\xe8':
            raise ValueError('terminal mismatch abort is not a five-byte CALL')
        if self.read(self.a2, 4) != b'\x41\x0f\x22\xda':
            raise ValueError('A2 does not start at the original MOV r10 to CR3')
        if ('pts_retention_post_write' in self.symbols and
                self.symbols['pts_retention_post_write'][0] != self.a2 + 4):
            raise ValueError('post-write label changed the actual CR3 instruction size')

    def read(self, address, size):
        section = self.sections[self.gate[2]]
        offset = section[4] + address - section[3]
        return self.data[offset:offset + size]

    def relocations(self):
        rows = []
        for section in self.sections:
            if section[1] != 4 or section[7] != self.gate[2]:
                continue
            names = self.symbol_tables[section[6]]
            for offset in range(section[4], section[4] + section[5], section[9]):
                address, info, addend = struct.unpack_from('<QQq', self.data, offset)
                if self.a2 <= address < self.abort_call:
                    rows.append((address - self.a2, info & 0xffffffff,
                                 names[info >> 32], addend))
        return sorted(rows)

    def terminal_target(self):
        if self.kind == 1:
            for section in self.sections:
                if section[1] != 4 or section[7] != self.gate[2]:
                    continue
                for offset in range(section[4], section[4] + section[5], section[9]):
                    address, info, _ = struct.unpack_from('<QQq', self.data, offset)
                    if address == self.abort_call + 1:
                        return self.symbol_tables[section[6]][info >> 32]
            return None
        displacement = struct.unpack('<i', self.read(self.abort_call + 1, 4))[0]
        target = self.abort_call + 5 + displacement
        return next((name for name in ('panic', 'pts_retention_abort_dispatch')
                     if name in self.symbols and self.symbols[name][0] == target), None)

    def normalized(self):
        text = subprocess.check_output([
            'objdump', '-drw', '-j', '.trp.text' if self.kind == 1 else '.trp',
            '--start-address=' + hex(self.a2),
            '--stop-address=' + hex(self.abort_call), str(self.path),
        ], text=True)
        rows = []
        for line in text.splitlines():
            m = re.match(r'\s*([0-9a-f]+):\s+(?:(?:[0-9a-f]{2})\s+)+\s*(.+)', line)
            if not m:
                continue
            address = int(m[1], 16)
            if not self.a2 <= address < self.abort_call:
                continue
            insn = m[2].strip()
            # RIP-relative references may move when new .text precedes TRP.
            # Preserve their named targets; do not silently drop a changed one.
            target = re.search(r'#\s*([0-9a-f]+)\s+<([^>]+)>', insn)
            if target:
                address_value = int(target[1], 16)
                trp_base = self.symbols.get('_trp_start', self.symbols['_tlb_resident_start'])[0]
                if self.kind == 1:
                    canonical = 'section+' + hex(address_value)
                elif trp_base <= address_value < trp_base + 2097152:
                    canonical = 'trp+' + hex(address_value - trp_base)
                else:
                    canonical = target[2]
                insn = re.sub(r'-?0x[0-9a-f]+\(%rip\)', '<' + canonical + '>(%rip)', insn)
            insn = re.sub(r'\s*#.*', '', insn)
            def address_target(match):
                target_address = int(match[1], 16)
                if self.gate[0] <= target_address < self.abort_call + 7:
                    return 'gate+' + hex(target_address - self.gate[0])
                # Linked .text moves when the diagnostic is compiled in.
                # Preserve the external symbol and offset, not its address.
                return '<' + match[2] + '>'
            insn = re.sub(r'\b([0-9a-f]{3,16})\s+<([^>]+)>', address_target, insn)
            rows.append(f'{address - self.a2:04x}: {insn}')
        return rows

    def summary(self):
        base = self.symbols.get('_trp_start', self.symbols['_tlb_resident_start'])[0]
        return {'path': str(self.path), 'sha256': hashlib.sha256(self.data).hexdigest(),
                'linked_image': self.kind == 2, 'terminal_target': self.terminal_target(),
                'gate_bytes': self.gate[1],
                'a2_offset_in_trp': self.a2 - base,
                'preserved_bytes': self.abort_call - self.a2,
                'slot0_offset_in_trp': self.symbols['PT_imm_table'][0] - base}


def audit(before, after):
    a, b = Image(before), Image(after)
    sa, sb = a.summary(), b.summary()
    same_layout = all(sa[k] == sb[k] for k in ('gate_bytes', 'a2_offset_in_trp',
                                               'preserved_bytes', 'slot0_offset_in_trp'))
    same_bytes = a.read(a.a2, sa['preserved_bytes']) == b.read(b.a2, sb['preserved_bytes'])
    same_slot = a.read(a.symbols['PT_imm_table'][0], 20) == b.read(b.symbols['PT_imm_table'][0], 20)
    same_relocations = a.relocations() == b.relocations()
    same_insns = a.normalized() == b.normalized()
    # Empty/failed disassembly is never evidence of preservation.
    checked = bool(a.normalized()) and bool(b.normalized())
    terminal_redirect = sa['terminal_target'] == 'panic' and sb['terminal_target'] == 'pts_retention_abort_dispatch'
    passed = (same_layout and same_slot and checked and same_relocations and terminal_redirect
              and (same_bytes or same_insns))
    return {'schema': 1, 'architecture': 'x86_64', 'before': sa, 'after': sb,
            'same_layout': same_layout, 'same_slot0_bytes': same_slot,
            'expected_terminal_redirect': terminal_redirect,
            'same_relocations_before_terminal_call': same_relocations,
            'same_bytes_before_terminal_call': same_bytes,
            'same_instructions_before_terminal_call': same_insns,
            'object_sequence_preserved': passed,
            'critical_sequence_preserved': passed and sa['linked_image'] and sb['linked_image'],
            'scope': 'Terminal five-byte mismatch CALL may redirect; all earlier instructions/layout checked.',
            'normalized_diff': list(difflib.unified_diff(a.normalized(), b.normalized()))}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--before', type=Path, required=True)
    p.add_argument('--after', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    result = audit(args.before, args.after)
    (args.out / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    for label, path in [('before', args.before), ('after', args.after)]:
        with (args.out / (label + '.disasm')).open('w') as stream:
            image = Image(path)
            subprocess.run(['objdump', '-drw', str(path),
                            '--start-address=' + hex(image.a2),
                            '--stop-address=' + hex(image.abort_call + 7)],
                           stdout=stream, check=True)
    print(json.dumps(result, indent=2))
    return 0 if result['object_sequence_preserved'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
