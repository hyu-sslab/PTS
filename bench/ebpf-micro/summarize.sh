#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/stat-parser.sh"
if [[ $# -lt 1 || $# -gt 2 ]]; then
  printf 'Usage: %s summary.csv [csv|text]\n' "$0" >&2
  exit 2
fi
write_micro_repetition_stats "$1" "${2:-text}"
