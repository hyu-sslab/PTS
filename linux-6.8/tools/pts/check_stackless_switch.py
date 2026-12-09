#!/usr/bin/env python3
"""Check successful x86 PT validation and its getter slots for stack accesses.

PTS_call uses an inline Switch_PT, so the operation has no helper return.

Usage: python3 tools/pts/check_stackless_switch.py build_x86_pts/vmlinux
"""
import re
import struct
import subprocess
import sys


def read_virtual_bytes(image, address, size):
    """Read an allocated ELF64 section without loading all debug information."""
    with open(image, 'rb') as stream:
        header = stream.read(64)
        assert header[:6] == b'\x7fELF\x02\x01', 'requires little-endian ELF64'
        offset = struct.unpack_from('<Q', header, 40)[0]
        stride, count = struct.unpack_from('<HH', header, 58)
        assert stride == 64 and count, 'invalid section table'
        stream.seek(offset)
        sections = stream.read(stride * count)
        for index in range(count):
            section = struct.unpack_from('<IIQQQQIIQQ', sections, index * stride)
            _, kind, flags, base, file_offset, length, *_ = section
            if kind != 8 and flags & 2 and base <= address and address + size <= base + length:
                stream.seek(file_offset + address - base)
                data = stream.read(size)
                assert len(data) == size, 'truncated section'
                return data
    raise AssertionError('requested bytes are outside allocated ELF sections')


def check_getter_slots(data):
    """Every aligned getter must load its immediate and branch through r11."""
    assert data and len(data) % 20 == 0, 'invalid PT getter table size'
    for offset in range(0, len(data), 20):
        slot = data[offset:offset + 20]
        assert slot[:2] == b'\x49\xba', (offset // 20, 'expected movabs immediate to r10')
        assert slot[10:] == b'\x41\xff\xe3' + b'\x90' * 7, (
            offset // 20, 'expected jmp through r11 and padding; no stack return')
    return len(data) // 20


def check_success_interval(tag, insns, start, end):
    allowed = {'mov', 'movabs', 'shl', 'add', 'lea', 'and', 'not', 'cmp',
               'jmp', 'jne', 'endbr64', 'lfence'}
    assert insns and insns[0][0] == 'mov' and '%cr3' in insns[0][1], tag
    assert insns[-1][0] == 'lfence', tag
    getter_jumps = 0
    for index, (mnemonic, operands) in enumerate(insns):
        assert mnemonic in allowed, (tag, mnemonic)
        assert not re.search(r'%(?:rsp|esp|sp|spl|rbp|ebp|bp|bpl)\b', operands), (tag, operands)
        if mnemonic != 'jmp':
            continue
        # The getter return register must be replaced with a local constant
        # immediately before the branch; an incoming r11 is not sufficient.
        assert operands.strip() == '*%rax' and index, (tag, operands)
        previous, source = insns[index - 1]
        target = re.search(r'#\s*([0-9a-f]+)\b', source)
        assert previous == 'lea' and re.search(r'%rip\),%r11\s*#', source), (tag, source)
        assert target and start <= int(target[1], 16) < end, (tag, source)
        getter_jumps += 1
    assert getter_jumps == 1, (tag, 'expected one PT re-fetch')


def check(image):
    symbols = {}
    for line in subprocess.check_output(['nm', '-n', image], text=True).splitlines():
        fields = line.split()
        if len(fields) == 3:
            symbols[fields[2]] = int(fields[0], 16)
    assert '_cr3_write_by_index_with_fields_irqs_off' not in symbols
    tags = ('cr3_critical', '__pts_call_common_enter', '__pts_call_common_leave')
    for tag in tags:
        start, end = (symbols[tag + suffix] for suffix in ('_start', '_end'))
        text = subprocess.check_output([
            'objdump', '-d', '--no-show-raw-insn',
            '--start-address=' + str(start), '--stop-address=' + str(end), image
        ], text=True)
        insns = []
        for line in text.splitlines():
            match = re.match(r'^\s*[0-9a-f]+:\s+(\S+)(.*)$', line)
            if match:
                insns.append(match.groups())
        check_success_interval(tag, insns, start, end)
        # The successful successor is the next instruction, not a return.
        print(f'{tag}: {len(insns)} instructions, stackless validation + inline continuation: PASS')
    base, end = symbols['PT_imm_table'], symbols['PT_imm_table_end']
    count = check_getter_slots(read_virtual_bytes(image, base, end - base))
    print(f'PT getters: {count} immediate-load/register-jump slots, no stack return: PASS')
    assert symbols['_trp_end'] - symbols['_trp_start'] == 2 * 1024 * 1024
    assert symbols['_trp_data_end'] <= symbols['_trp_end']
    print('2 MiB TRP bounds: PASS')


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Run without -O so validation assertions are enabled.')
    if len(sys.argv) != 2:
        sys.exit('Usage: check_stackless_switch.py VMLINUX')
    check(sys.argv[1])
