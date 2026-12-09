"""Run the benchmark's actual x86 C scanner on non-executable test bytes."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class X86ScannerTests(unittest.TestCase):
    def test_scanner_boundaries_and_register_variants(self):
        compiler = shutil.which("cc")
        if not compiler:
            self.skipTest("C compiler unavailable")
        source = Path(__file__).resolve().parents[2] / "arch/x86_pts/pts_exec_scan.c"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "linux").mkdir()
            (root / "linux/types.h").write_text(
                "#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n"
                "typedef uint8_t u8;\ntypedef uint32_t u32;\n"
                "#define noinline __attribute__((noinline))\n#define notrace\n")
            (root / "linux/errno.h").write_text("#define EPERM 1\n#define EINVAL 22\n#define ENODATA 61\n")
            (root / "linux/export.h").write_text("#define EXPORT_SYMBOL_GPL(symbol)\n")
            (root / "linux/string.h").write_text("#include <string.h>\n")
            harness = root / "check.c"
            harness.write_text(r'''
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <asm/pts_exec_scan.h>

static void check(const unsigned char *code, size_t len)
{
    struct pts_x86_scan_result result;
    unsigned char *page = malloc(4096);
    size_t positions[] = {0, 1, 4096 - len};
    unsigned int i;
    memset(page, 0x90, 4096);
    for (i = 0; i < 3; i++) {
        memcpy(page + positions[i], code, len);
        assert(pts_x86_scan_instructions(page, 4096, &result) == -1);
        assert(result.offset == positions[i]);
        assert(result.length == len);
        memset(page + positions[i], 0x90, len);
    }
    assert(pts_x86_scan_instructions(page, 4096, &result) == 0);
    free(page);
}

static void compare_scanners(const u8 *bytes, size_t len)
{
    struct pts_x86_scan_result actual, expected;
    size_t offset;
    int ret = 0;

    pts_x86_clear_scan_result(&expected, len);
    for (offset = 0; offset < len; offset++) {
        ret = pts_x86_scan_one(bytes + offset, len - offset, &expected);
        if (ret) {
            expected.offset = offset;
            break;
        }
    }
    assert(pts_x86_scan_instructions(bytes, len, &actual) == ret);
    assert(pts_x86_scan_instructions(bytes, len, NULL) == ret);
    assert(actual.class == expected.class);
    assert(actual.instruction == expected.instruction);
    assert(actual.offset == expected.offset);
    assert(actual.length == expected.length);
    assert(actual.control_register == expected.control_register);
}

int main(void)
{
    static const unsigned char cases[][8] = {
        {0x0f,0x30}, {0x0f,0x01,0x18}, {0x0f,0x01,0x38},
        {0x66,0x0f,0x38,0x82,0x00}, {0xfa}, {0xfb}, {0xcf}, {0x9d},
        {0x0f,0x01,0xdd}, {0x0f,0x01,0xdc}, {0x0f,0x01,0xdf},
        {0x0f,0x01,0xfe}, {0x0f,0x01,0xff}, {0x0f,0x07}, {0x0f,0x35},
        {0x0f,0x06}, {0x0f,0x01,0xf0}, {0x0f,0x01,0x5c,0x24,0x08}
    };
    static const unsigned int lengths[] = {2,3,3,5,1,1,1,1,3,3,3,3,3,2,2,2,3,5};
    static const unsigned int crs[] = {0,3,4,8};
    unsigned int i, j, mod, cr, reg, dir;
    struct pts_x86_scan_result result;
    unsigned char safe[] = {0x90,0x0f,0x32,0x90,0x0f}; /* RDMSR and truncated escape */
    for (i = 0; i < sizeof(lengths)/sizeof(lengths[0]); i++)
        check(cases[i], lengths[i]);
    for (cr = 0; cr < 4; cr++)
        for (reg = 0; reg < 16; reg++)
            for (dir = 0; dir < 2; dir++)
                for (mod = 0; mod < 4; mod++) {
                    unsigned char code[] = {
                        0x66,
                        0x40 | (crs[cr] == 8 ? 4 : 0) | (reg >= 8 ? 1 : 0),
                        0x0f, dir ? 0x22 : 0x20,
                        (mod << 6) | ((crs[cr] & 7) << 3) | (reg & 7)
                    };
                    check(code + 1, sizeof(code) - 1);
                    assert(pts_x86_scan_instructions(code, sizeof(code), &result) == -1);
                    assert(result.class == PTS_X86_SCAN_CLASS_CONTROL_REGISTER);
                    assert(result.instruction == (dir ? PTS_X86_INSN_MOV_TO_CR :
                                                        PTS_X86_INSN_MOV_FROM_CR));
                    assert(result.offset == 0 && result.length == sizeof(code));
                    assert(result.control_register == crs[cr]);
                }
    for (i = 0; i < 256; i++) {
        for (j = 0; j < sizeof(lengths)/sizeof(lengths[0]); j++) {
            unsigned char window[18];
            size_t len;

            memset(window, 0x66, sizeof(window));
            window[2] = i;
            memcpy(window + sizeof(window) - lengths[j], cases[j], lengths[j]);
            for (len = 0; len <= sizeof(window); len++)
                compare_scanners(window, len);
        }
    }
    assert(pts_x86_scan_instructions(safe, sizeof(safe), &result) == 0);
    assert(pts_x86_scan_instructions(NULL, 0, &result) == 0);
    assert(pts_x86_scan_instructions(NULL, 1, &result) == -22);
    /* ASan checks the actual allocation boundary, including incomplete prefixes. */
    for (i = 1; i <= 16; i++) {
        unsigned char *short_buffer = malloc(i);
        memset(short_buffer, 0x66, i);
        short_buffer[i - 1] = 0x0f;
        assert(pts_x86_scan_instructions(short_buffer, i, &result) == 0);
        compare_scanners(short_buffer, i);
        free(short_buffer);
    }
    return 0;
}
''')
            executable = root / "check"
            subprocess.run([compiler, "-O2", "-g", "-fsanitize=address,undefined",
                            "-fno-omit-frame-pointer", "-I", str(root),
                            "-I", str(source.parent / "include"), str(source), str(harness),
                            "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)


if __name__ == "__main__":
    unittest.main()
