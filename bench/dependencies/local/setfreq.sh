#!/usr/bin/env bash
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "sudo로 실행하세요." >&2; exit 1; }
mhz="${1:-}"
case "$mhz" in *[!0-9]*|'') echo "Usage: sudo $0 <MHz>" >&2; exit 1 ;; esac
khz=$((mhz * 1000))
found=0
target_khz=""

# 어떤 CPU도 변경하기 전에 요청 주파수가 모든 policy에서 정확히 지원되는지 확인한다.
for cpu_dir in /sys/devices/system/cpu/cpu[0-9]*; do
  cpufreq="$cpu_dir/cpufreq"
  [ -d "$cpufreq" ] || continue
  found=1
  available="$(cat "$cpufreq/scaling_available_frequencies" 2>/dev/null || true)"
  if [ -n "$available" ]; then
    nearest=""
    nearest_delta=""
    for freq in $available; do
      delta=$((freq > khz ? freq - khz : khz - freq))
      if [ -z "$nearest_delta" ] || [ "$delta" -lt "$nearest_delta" ]; then
        nearest="$freq"
        nearest_delta="$delta"
      fi
    done
    [ "$nearest_delta" -le $((khz / 100)) ] || {
      echo "$cpu_dir: ${mhz}MHz에 1% 이내인 OPP가 없습니다." >&2
      echo "available(kHz): $available" >&2
      exit 1
    }
  else
    min_allowed="$(cat "$cpufreq/cpuinfo_min_freq")"
    max_allowed="$(cat "$cpufreq/cpuinfo_max_freq")"
    [ "$khz" -ge "$min_allowed" ] && [ "$khz" -le "$max_allowed" ] || {
      echo "$cpu_dir: ${khz}kHz는 허용 범위 ${min_allowed}-${max_allowed} 밖입니다." >&2
      exit 1
    }
    nearest="$khz"
  fi
  if [ -z "$target_khz" ]; then
    target_khz="$nearest"
  elif [ "$target_khz" != "$nearest" ]; then
    echo "CPU별 target OPP가 다릅니다: $target_khz != $nearest" >&2
    exit 1
  fi
done
[ "$found" -eq 1 ] || { echo "CPU frequency 제어 sysfs를 찾지 못했습니다." >&2; exit 1; }

for cpu_dir in /sys/devices/system/cpu/cpu[0-9]*; do
  cpufreq="$cpu_dir/cpufreq"
  [ -d "$cpufreq" ] || continue
  min_allowed="$(cat "$cpufreq/cpuinfo_min_freq")"
  if grep -qw userspace "$cpufreq/scaling_available_governors" 2>/dev/null; then
    printf 'userspace\n' >"$cpufreq/scaling_governor"
  else
    printf 'performance\n' >"$cpufreq/scaling_governor"
  fi
  # Relax the lower bound first so both upward and downward changes are valid.
  printf '%s\n' "$min_allowed" >"$cpufreq/scaling_min_freq"
  printf '%s\n' "$target_khz" >"$cpufreq/scaling_max_freq"
  printf '%s\n' "$target_khz" >"$cpufreq/scaling_min_freq"
  [ ! -w "$cpufreq/scaling_setspeed" ] || printf '%s\n' "$target_khz" >"$cpufreq/scaling_setspeed"
done

printf 'requested_khz=%s\nresolved_khz=%s\n' "$khz" "$target_khz"

for field in scaling_governor scaling_min_freq scaling_max_freq scaling_cur_freq; do
  path="/sys/devices/system/cpu/cpu0/cpufreq/$field"
  [ -r "$path" ] && printf '%s=%s\n' "$field" "$(cat "$path")"
done
