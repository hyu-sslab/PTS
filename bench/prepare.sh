#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<EOF
Usage: $0

Install the Ubuntu/Debian packages, clone and build pinned third-party
benchmark dependencies, install the PTS Nginx profile, start rpcbind, and run
the artifact self-tests. Run this as the normal benchmark user, not with sudo.

SPEC CPU2017 is licensed and is not downloaded. If it is already installed at
SPEC_ROOT, this script also prepares config/\${SPEC_CONFIG}.cfg from the suite's
ARM GCC example without copying SPEC content into this repository.
EOF
}

case "${1:-}" in
  '') ;;
  -h|--help)
    usage
    exit 0
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac

[ "$(id -u)" -ne 0 ] || {
  printf 'ERROR: ./prepare.sh를 일반 benchmark 사용자로 실행하세요. 필요한 package 단계만 sudo를 사용합니다.\n' >&2
  exit 1
}

if [ ! -f "$root/config.local.env" ]; then
  cp "$root/config.local.env.example" "$root/config.local.env"
  printf '[prepare] local 설정 파일 생성: %s\n' "$root/config.local.env"
fi

printf '[prepare] package 설치와 pinned dependency build를 시작합니다.\n'
"$root/dependencies/install.sh" all

if command -v systemctl >/dev/null 2>&1; then
  sudo systemctl enable --now rpcbind.service
elif command -v service >/dev/null 2>&1; then
  sudo service rpcbind start
else
  printf 'ERROR: rpcbind를 시작할 systemctl/service 명령이 없습니다.\n' >&2
  exit 1
fi

# shellcheck source=lib/common.sh
source "$root/lib/common.sh"
if [ -f "$SPEC_ROOT/config/Example-gcc-linux-aarch64.cfg" ]; then
  "$root/spec2017/prepare-config.sh"
else
  printf '[prepare] SPEC CPU2017은 건너뜁니다(별도 라이선스 설치): %s\n' \
    "$SPEC_ROOT"
fi

"$root/tests/validate.sh"

printf '\n[prepare] 준비 완료: %s\n' "$root"
printf '[prepare] 현재 kernel 실행 예: sudo %s/run-kernel.sh <org|pts|pts_mod|pts_bpf>\n' \
  "$root"
