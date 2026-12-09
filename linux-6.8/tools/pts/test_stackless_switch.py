"""Exercise the checker on linked ELF fixtures; never execute privileged code."""
import contextlib
import io
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import check_stackless_switch as checker


@unittest.skipUnless(shutil.which('as') and shutil.which('ld') and
                     shutil.which('nm') and shutil.which('objdump'), 'requires binutils')
class StacklessSwitchTests(unittest.TestCase):
    def check_image(self, extra='', getter='jmp *%r11', continuation='1f', padding=''):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = r'''
.section .trp,"ax",@progbits
.globl _trp_start
_trp_start:
.macro interval tag
.globl \tag\()_start, \tag\()_end
\tag\()_start:
    mov %r10, %cr3
EXTRA
    lea CONTINUATION(%rip), %r11
    jmp *%rax
1:
    cmp %rdx, %r10
    jne rejected
    lfence
\tag\()_end:
.endm
/* Ordinary ABI prologue/epilogue are deliberately outside Switch_PT. */
    pushfq
    interval cr3_critical
    popfq
    ret
    interval __pts_call_common_enter
    mov (%rsp), %rax
    interval __pts_call_common_leave
    ret
rejected:
    ud2
.balign 16
.globl PT_imm_table, PT_imm_table_end
PT_imm_table:
    movabs $0x12345678, %r10
    GETTER
    PADDING
    .fill 20 - (. - PT_imm_table), 1, 0x90
PT_imm_table_end:
    .space 2097152 - (. - _trp_start)
.globl _trp_end, _trp_data_end
_trp_data_end:
_trp_end:
'''.replace('EXTRA', extra).replace('CONTINUATION', continuation)
            source = source.replace('GETTER', getter).replace('PADDING', padding)
            (root / 'fixture.S').write_text(source)
            subprocess.run(['as', '--64', '-o', str(root / 'fixture.o'),
                            str(root / 'fixture.S')], check=True, capture_output=True)
            subprocess.run(['ld', '-m', 'elf_x86_64', '-e', '_trp_start',
                            '-o', str(root / 'fixture'), str(root / 'fixture.o')],
                           check=True, capture_output=True)
            with contextlib.redirect_stdout(io.StringIO()):
                checker.check(root / 'fixture')

    def test_stack_use_outside_switch_interval_is_permitted(self):
        self.check_image()

    def test_stack_access_inside_switch_is_rejected(self):
        for instruction in ('mov (%rsp), %rax', 'mov %rax, (%rsp)',
                            'push %rax', 'pop %rax', 'ret', 'call rejected'):
            with self.subTest(instruction=instruction), self.assertRaises(AssertionError):
                self.check_image(extra=instruction)

    def test_getter_stack_return_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.check_image(getter='ret')

    def test_getter_stack_read_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.check_image(getter='mov (%rsp), %r10; jmp *%r11')

    def test_getter_continuation_must_be_inside_validation(self):
        with self.assertRaises(AssertionError):
            self.check_image(continuation='rejected')

    def test_getter_padding_must_remain_nops(self):
        with self.assertRaises(AssertionError):
            self.check_image(padding='ret')


if __name__ == '__main__':
    unittest.main()
