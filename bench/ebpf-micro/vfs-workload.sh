#!/usr/bin/env bash
set -euo pipefail

# Replay the x86 VFS workload's repeated reads of the shell executable.
repeats="${1:-1500}"
[ "$repeats" = 1500 ] || { printf 'Expected 1500 reads of /bin/bash\n' >&2; exit 1; }
for ((i = 0; i < repeats; i++)); do
  dd if=/bin/bash of=/dev/null bs=4k status=none
done
