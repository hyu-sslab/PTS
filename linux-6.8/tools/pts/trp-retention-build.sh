#!/usr/bin/env bash
# Build/package the opt-in ARM64 experiment without publishing or rebooting.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="$SOURCE_DIR/build_arm_pts"
OUTPUT=""
MODULES=""
DTB=""
AUDIT=""
PACKAGE_ONLY=0
JOBS="${JOBS:-16}"

usage() {
  cat <<'EOF'
Usage: trp-retention-build.sh [options]
  --output DIR         New output directory (default: ~/arm_images/trp-retention-UTC-random)
  --package-only       Package an already completed build; do not build
  --build-dir DIR      Completed kernel output tree (package-only; default build_arm_pts)
  --modules FILE       Matching modules-<release>.tar.gz (required for package-only)
  --dtb FILE           Exact compiled ZCU106 DTB; required if the build has >1 matching DTB
  --audit FILE         Disassembly audit summary.json; required for guarded A2 builds
  --jobs N             Build jobs (default 16)

Default build uses PTS_RETENTION_TEST=1 ARM_BUILD_ARTIFACTS_ONLY=1.
For guarded A2: build first, audit the linked vmlinux, then use --package-only
with --modules and --audit from that same build.
No /srv files, existing boot images, running kernels, or board state are changed.
EOF
}

while (($#)); do
  case "$1" in
    --output|--build-dir|--modules|--dtb|--audit|--jobs)
      if (($# < 2)); then usage >&2; exit 2; fi
      case "$1" in
        --output) OUTPUT="$2" ;;
        --build-dir) BUILD_DIR="$2" ;;
        --modules) MODULES="$2" ;;
        --dtb) DTB="$2" ;;
        --audit) AUDIT="$2" ;;
        --jobs) JOBS="$2" ;;
      esac
      shift 2
      ;;
    --package-only) PACKAGE_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done
if [[ ! "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
  echo 'ERROR: jobs must be positive' >&2
  exit 2
fi
if [[ "$PACKAGE_ONLY" == 1 && -z "$MODULES" ]]; then
  echo 'ERROR: --package-only requires --modules from the same completed build' >&2
  exit 2
fi
if [[ "$PACKAGE_ONLY" == 0 && "$BUILD_DIR" != "$SOURCE_DIR/build_arm_pts" ]]; then
  echo 'ERROR: --build-dir is supported with --package-only; arm_build.sh owns its output directory' >&2
  exit 2
fi
if [[ -z "$OUTPUT" ]]; then
  mkdir -p "$HOME/arm_images"
  OUTPUT="$(mktemp -d "$HOME/arm_images/trp-retention-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")"
else
  mkdir -p -- "$(dirname -- "$OUTPUT")"
  mkdir -- "$OUTPUT"
fi
OUTPUT="$(cd -- "$OUTPUT" && pwd)"
printf '%s\n' "$OUTPUT" > "$OUTPUT/output-path.txt"
if [[ "$PACKAGE_ONLY" == 0 ]]; then
  (
    cd "$SOURCE_DIR"
    PTS_RETENTION_TEST=1 ARM_BUILD_ARTIFACTS_ONLY=1 DIST_DIR="$OUTPUT/dist" \
      JOBS="$JOBS" ./arm_build.sh pts
  ) 2>&1 | tee "$OUTPUT/build.log"
  MODULES="$OUTPUT/dist/modules-$(cat "$BUILD_DIR/include/config/kernel.release").tar.gz"
fi

python3 - "$SOURCE_DIR" "$BUILD_DIR" "$OUTPUT" "$MODULES" "$DTB" "$AUDIT" "$PACKAGE_ONLY" <<'PY'
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile

source, build, output, modules = [Path(arg).resolve() for arg in sys.argv[1:5]]
dtb_arg, audit_arg, package_only = sys.argv[5:8]

def sha(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()

def command(argv):
    process = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, check=False)
    return {'argv': argv, 'returncode': process.returncode, 'output': process.stdout}

def save(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')

config = (build / '.config').read_text()
for option in ['CONFIG_PTS=y', 'CONFIG_PTS_TEST=y', 'CONFIG_PTS_RETENTION_TEST=y',
               'CONFIG_ARM64_4K_PAGES=y', '# CONFIG_KVM is not set',
               'CONFIG_MACB=y', 'CONFIG_HAVE_ARCH_HUGE_VMALLOC=y',
               'CONFIG_TRANSPARENT_HUGEPAGE=y',
               'CONFIG_RODATA_FULL_DEFAULT_ENABLED=y',
               '# CONFIG_PTDUMP_DEBUGFS is not set']:
    if option not in config.splitlines():
        raise SystemExit('ERROR: completed build config lacks ' + option)
release = (build / 'include/config/kernel.release').read_text().strip()
image = build / 'arch/arm64/boot/Image'
with image.open('rb') as stream:
    header = stream.read(64)
if header[56:60] != b'ARM\x64':
    raise SystemExit('ERROR: Image has no ARM64 kernel magic')
if dtb_arg:
    dtb = Path(dtb_arg).resolve()
else:
    matches = list((build / 'arch/arm64/boot/dts').rglob('zynqmp-zcu106-*.dtb'))
    if len(matches) != 1:
        raise SystemExit('ERROR: choose exact --dtb; found %d ZCU106 DTBs' % len(matches))
    dtb = matches[0]
with dtb.open('rb') as stream:
    if stream.read(4) != bytes.fromhex('d00dfeed'):
        raise SystemExit('ERROR: invalid DTB magic')
with tarfile.open(modules, 'r:gz') as archive:
    members = archive.getnames()
    prefix = 'lib/modules/' + release
    if not members or any(name not in ['lib', 'lib/modules'] and name != prefix and
                          not name.startswith(prefix + '/') for name in members):
        raise SystemExit('ERROR: modules archive does not exclusively match ' + release)

runner = output / 'trp-retention'
runner.mkdir()
source_copy = runner / 'source'
source_copy.mkdir()
snapshots = ['arch/arm64_pts/Kconfig', 'arch/arm64_pts/pts_test.c',
             'arch/arm64_pts/arm_trp.S', 'arch/arm64_pts/mm/mmu.c',
             'arch/arm64_pts/pts.c', 'arch/arm64_pts/include/asm/tlbflush.h',
             'README.md', 'arm_build.sh',
             'tools/pts/trp-retention-build.sh', 'tools/pts/trp-retention.py',
             'tools/pts/trp-retention.sh', 'tools/pts/trp-retention-audit.py',
             'tools/pts/test_trp_retention.py',
             'tools/pts/trp-huge-far-branch.c']
source_hashes = {}
for relative in snapshots:
    original = source / relative
    destination = source_copy / relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(original, destination)
    source_hashes[relative] = sha(original)
for filename in ['trp-retention.py', 'trp-retention.sh', 'trp-retention-audit.py',
                 'trp-huge-far-branch.c']:
    shutil.copy2(source / 'tools/pts' / filename, runner / filename)
shutil.copy2(source / 'README.md', runner / 'README.md')
helper_cc = os.environ.get('CROSS_COMPILE', 'aarch64-linux-gnu-') + 'gcc'
helper_path = runner / 'trp-huge-far-branch'
helper_build = command([helper_cc, '-std=gnu11', '-O2', '-Wall', '-Wextra',
                        '-Werror', '-static', '-no-pie',
                        str(source / 'tools/pts/trp-huge-far-branch.c'),
                        '-o', str(helper_path)])
if helper_build['returncode']:
    raise SystemExit('ERROR: arm64 huge-far helper build failed: ' + helper_build['output'])
helper_elf = command([os.environ.get('CROSS_COMPILE', 'aarch64-linux-gnu-') + 'readelf',
                      '-h', str(helper_path)])
if helper_elf['returncode'] or not re.search(r'^\s*Machine:\s+AArch64\s*$', helper_elf['output'], re.M):
    raise SystemExit('ERROR: huge-far helper is not AArch64 ELF')
helper_program = command([os.environ.get('CROSS_COMPILE', 'aarch64-linux-gnu-') + 'readelf',
                          '-l', str(helper_path)])
if helper_program['returncode'] or 'INTERP' in helper_program['output']:
    raise SystemExit('ERROR: huge-far helper must be static')
shutil.copy2(build / '.config', runner / 'kernel.config')
shutil.copy2(build / '.config', output / 'kernel.config')
shutil.copy2(image, output / 'Image')
shutil.copy2(dtb, output / 'system.dtb')
shutil.copy2(build / 'System.map', output / 'System.map')
module_name = 'modules-' + release + '.tar.gz'
shutil.copy2(modules, output / module_name)
diff = command(['git', '-C', str(source), 'diff', '--binary', 'HEAD'])
if diff['returncode']:
    raise SystemExit('ERROR: git diff capture failed')
(runner / 'source.diff').write_text(diff['output'])
shutil.copy2(runner / 'source.diff', output / 'source.diff')
git_root_result = command(['git', '-C', str(source), 'rev-parse', '--show-toplevel'])
if git_root_result['returncode']:
    raise SystemExit('ERROR: git root lookup failed')
git_root = Path(git_root_result['output'].strip())
new_tools = command(['git', '-C', str(git_root), 'ls-files', '--others',
                     '--exclude-standard', '-z', '--',
                     str((source / 'tools/pts').relative_to(git_root))])
if new_tools['returncode']:
    raise SystemExit('ERROR: new tools source lookup failed')
new_paths = sorted(path for path in new_tools['output'].split('\0') if path)
patch_parts = [diff['output']]
for relative in new_paths:
    addition = command(['git', '-C', str(git_root), 'diff', '--binary',
                        '--no-index', '--', '/dev/null', relative])
    if addition['returncode'] not in (0, 1):
        raise SystemExit('ERROR: new source patch capture failed: ' + relative)
    patch_parts.append(addition['output'])
complete_patch = ''.join(patch_parts)
(runner / 'source.patch').write_text(complete_patch)
shutil.copy2(runner / 'source.patch', output / 'source.patch')
vmlinux_sha = sha(build / 'vmlinux')
guarded_binary = any(line.split()[-1] == 'pts_retention_ttbr_write'
                     for line in (build / 'System.map').read_text().splitlines()
                     if line.split())
if guarded_binary and not audit_arg:
    raise SystemExit('ERROR: guarded A2 build requires --audit')
audit = None
if audit_arg:
    audit_path = Path(audit_arg).resolve()
    audit = json.loads(audit_path.read_text())
    if audit.get('after', {}).get('sha256') != vmlinux_sha:
        raise SystemExit('ERROR: audit after.sha256 differs from the packaged build vmlinux')
    after_symbols = audit.get('after', {}).get('symbols', {})
    guarded = 'pts_retention_ttbr_write' in after_symbols
    if guarded != guarded_binary:
        raise SystemExit('ERROR: audit guarded-A2 symbol differs from the packaged build')
    if guarded:
        if (audit.get('critical_sequence_preserved') is not False or
                audit.get('guarded_variant_audit_pass') is not True):
            raise SystemExit('ERROR: guarded A2 build lacks a passing guarded-variant audit')
    elif audit.get('critical_sequence_preserved') is not True:
        raise SystemExit('ERROR: unknown or failed gate audit')
    shutil.copy2(audit_path, runner / 'critical-audit.json')
    shutil.copy2(audit_path, output / 'critical-audit.json')
artifacts = {}
for filename in ['Image', 'system.dtb', 'System.map', 'kernel.config', module_name]:
    path = output / filename
    artifacts[filename] = {'sha256': sha(path), 'bytes': path.stat().st_size}
compiler = next((line.split('=', 1)[1].strip('"') for line in config.splitlines()
                 if line.startswith('CONFIG_CC_VERSION_TEXT=')), 'unavailable')
notes = command([os.environ.get('CROSS_COMPILE', 'aarch64-linux-gnu-') + 'readelf', '-n', str(build / 'vmlinux')])
match = re.search(r'Build ID: ([0-9a-fA-F]+)', notes['output'])
manifest = {
    'schema': 1, 'kind': 'arm64_pts_retention_build',
    'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'kernel_release': release, 'kernel_compiler': compiler,
    'kernel_build_id': match.group(1).lower() if match else None,
    'source_directory': str(source), 'build_directory': str(build),
    'build_performed_by_this_command': package_only == '0',
    'build_command': 'PTS_RETENTION_TEST=1 ARM_BUILD_ARTIFACTS_ONLY=1 DIST_DIR=<new-output>/dist JOBS=<jobs> ./arm_build.sh pts',
    'git_commit': command(['git', '-C', str(source), 'rev-parse', 'HEAD']),
    'git_status': command(['git', '-C', str(source), 'status', '--porcelain']),
    'tracked_patch_sha256': hashlib.sha256(diff['output'].encode()).hexdigest(),
    'source_patch_sha256': hashlib.sha256(complete_patch.encode()).hexdigest(),
    'source_patch_scope': {'tracked': 'git diff --binary HEAD', 'new_tools_sources': new_paths,
                           'apply_from': 'Git repository root at git_commit'},
    'source_files_sha256': source_hashes,
    'kernel_config_sha256': sha(build / '.config'),
    'huge_far_helper': {'path_in_bundle': 'trp-retention/trp-huge-far-branch',
                        'sha256': sha(helper_path), 'bytes': helper_path.stat().st_size,
                        'compiler': helper_cc},
    'vmlinux': {'path': str(build / 'vmlinux'), 'sha256': vmlinux_sha,
                'included_in_bundle': False},
    'artifacts': artifacts, 'critical_audit': audit,
    'runtime_result': 'NOT_RUN',
}
save(output / 'build-manifest.json', manifest)
save(runner / 'build-manifest.json', manifest)
bundle_files = sorted(path for path in runner.rglob('*') if path.is_file())
(runner / 'SHA256SUMS').write_text(''.join(sha(path) + '  ' + str(path.relative_to(runner)) + '\n'
                                         for path in bundle_files))
with tarfile.open(output / 'trp-retention.tar.gz', 'w:gz') as archive:
    archive.add(runner, arcname='trp-retention')
checksums = sorted(list(artifacts) + ['build-manifest.json', 'source.diff', 'source.patch',
                                    'trp-retention.tar.gz'] + (['critical-audit.json'] if audit_arg else []))
(output / 'SHA256SUMS').write_text(''.join(sha(output / name) + '  ' + name + '\n' for name in checksums))
print('Artifacts: ' + str(output))
print('Board tools: ' + str(output / 'trp-retention.tar.gz'))
print('No deployment or board execution performed.')
PY
