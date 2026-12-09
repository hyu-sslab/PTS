#!/usr/bin/env bash
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "sudo로 실행하세요." >&2; exit 1; }
: "${MODULE_NFS_EXPORT:?MODULE_NFS_EXPORT를 server:/export 형식으로 설정하세요.}"
krel="${KERNEL_RELEASE:-$(uname -r)}"
target="${MODULE_TARGET:-/lib/modules/$krel}"
mkdir -p "$target"
mountpoint -q "$target" || mount -t nfs4 -o vers=4,proto=tcp "$MODULE_NFS_EXPORT/$krel" "$target"
depmod -a "$krel"
printf 'module_tree=%s\n' "$target"
