#!/usr/bin/env bash

x86_cpu_vendor() {
  awk '/^vendor_id[[:space:]]*:/ { print $3; exit }' /proc/cpuinfo
}

select_x86_bpftool() {
  local candidate
  local -a installed
  if [ -n "${BPFT:-}" ]; then
    candidate="$(type -P -- "$BPFT")" ||
      die "Cannot find the requested bpftool: $BPFT"
    "$candidate" version >/dev/null 2>&1 ||
      die "Cannot run the requested bpftool: $candidate"
    BPFT="$candidate"
  else
    mapfile -t installed < <(
      printf '%s\n' /usr/lib/linux-tools/*/bpftool /usr/lib/linux-tools-*/bpftool |
        sort -Vr
    )
    for candidate in "/usr/lib/linux-tools/$(uname -r)/bpftool" \
      "$(type -P bpftool || true)" "${installed[@]}"; do
      [ -x "$candidate" ] && "$candidate" version >/dev/null 2>&1 || continue
      BPFT="$candidate"
      break
    done
    [ -n "${BPFT:-}" ] || die "Install a working bpftool or set BPFT to its path."
  fi
  bpftool() { "$BPFT" "$@"; }
}
