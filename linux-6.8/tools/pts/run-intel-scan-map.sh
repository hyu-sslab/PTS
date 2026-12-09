#!/usr/bin/env bash
# Intel policy limits + PTS scan/map measurements. --check only reads settings.
set -euo pipefail

case "${1:-}" in
    -h|--help)
        printf 'Usage: %s [--check]\n' "$0"
        printf 'Environment: PTS_CPU, PTS_KHZ, PTS_SAMPLES, PTS_RUNS, PTS_OUTPUT_ROOT\n'
        exit 0
        ;;
    ''|--check) ;;
    *) echo "Usage: $0 [--check]" >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { echo "Usage: $0 [--check]" >&2; exit 2; }
pts_repo=$(cd "$(dirname "$0")/../../.." && pwd)
pts_cpu=${PTS_CPU:-0}
pts_khz=${PTS_KHZ:-2200000}
pts_samples=${PTS_SAMPLES:-10000}
pts_runs=${PTS_RUNS:-5}
pts_output_root="${PTS_OUTPUT_ROOT:-$pts_repo/bench/results-x86}"
pts_sysfs=/sys/kernel/pts_test
pts_turbo=/sys/devices/system/cpu/intel_pstate/no_turbo
for pts_number in "$pts_cpu" "$pts_khz" "$pts_samples" "$pts_runs"; do
    [[ $pts_number =~ ^(0|[1-9][0-9]*)$ ]] || { echo 'Invalid integer argument' >&2; exit 1; }
done
(( pts_samples >= 1 && pts_samples <= 100000 && pts_runs >= 1 ))
[[ -r $pts_turbo ]] || { echo "Intel pstate turbo control is unavailable." >&2; exit 1; }
for pts_node in pts_instruction_scan_overhead pts_page_map_overhead; do
    [[ -e $pts_sysfs/$pts_node ]] || { echo "Missing node: $pts_node" >&2; exit 1; }
done
if [[ ${1:-} != --check ]]; then
    [[ $EUID == 0 ]] || { echo 'Run with sudo, or use --check' >&2; exit 1; }
    exec 8>/run/lock/pts-bench-primitive.lock
    flock -n 8 || { echo 'Another x86 primitive or scan/map benchmark is running.' >&2; exit 1; }
fi

# SMT siblings share a core; a higher request on a sibling can affect CPU 0.
pts_siblings=$(python3 - "$pts_cpu" <<'PY'
from pathlib import Path
import sys
s = Path(f'/sys/devices/system/cpu/cpu{sys.argv[1]}/topology/thread_siblings_list').read_text().strip()
for part in s.split(','):
    bounds = [int(x) for x in part.split('-')]
    for cpu in range(bounds[0], bounds[-1] + 1):
        p = Path(f'/sys/devices/system/cpu/cpu{cpu}/cpufreq')
        if p.exists():
            print(p.resolve())
PY
)
mapfile -t pts_policies < <(printf '%s\n' "$pts_siblings" | sort -u)
[[ ${#pts_policies[@]} -gt 0 && -n ${pts_policies[0]} ]]
declare -a pts_old_min pts_old_max pts_old_governor pts_old_epp
for pts_i in "${!pts_policies[@]}"; do
    pts_policy=${pts_policies[$pts_i]}
    pts_driver=$(< "$pts_policy/scaling_driver")
    [[ $pts_driver == intel_pstate || $pts_driver == intel_cpufreq ]] || {
        echo "Not an Intel pstate policy: $pts_policy ($pts_driver)" >&2; exit 1;
    }
    pts_low=$(< "$pts_policy/cpuinfo_min_freq")
    pts_high=$(< "$pts_policy/cpuinfo_max_freq")
    (( pts_khz >= pts_low && pts_khz <= pts_high )) || {
        echo "Requested $pts_khz kHz outside $pts_low..$pts_high" >&2; exit 1;
    }
    if [[ $(< "$pts_turbo") == 1 ]]; then
        [[ -r $pts_policy/base_frequency ]] || {
            echo 'Cannot verify non-turbo range: base_frequency missing' >&2; exit 1;
        }
        pts_base=$(< "$pts_policy/base_frequency")
        (( pts_khz <= pts_base )) || {
            echo "Turbo disabled: $pts_khz kHz exceeds base $pts_base kHz" >&2; exit 1;
        }
    fi
    pts_old_min[$pts_i]=$(< "$pts_policy/scaling_min_freq")
    pts_old_max[$pts_i]=$(< "$pts_policy/scaling_max_freq")
    pts_old_governor[$pts_i]=$(< "$pts_policy/scaling_governor")
    pts_old_epp[$pts_i]=''
    if [[ -r $pts_policy/energy_performance_preference ]]; then
        pts_old_epp[$pts_i]=$(< "$pts_policy/energy_performance_preference")
    fi
    printf '%s: driver=%s old=%s..%s target=%s kHz\n' "$pts_policy" "$pts_driver" \
        "${pts_old_min[$pts_i]}" "${pts_old_max[$pts_i]}" "$pts_khz"
done
printf 'no_turbo=%s (left unchanged)\n' "$(< "$pts_turbo")"
if [[ ${1:-} == --check ]]; then
    echo 'Read-only check passed; no policy writes or experiments performed.'
    exit 0
fi
mkdir -p -- "$pts_output_root"
pts_out=$(mktemp -d "$pts_output_root/pts-scan-map-${pts_khz}kHz-XXXXXX")

pts_set_range() {
    local p=$1 low=$2 high=$3 current_max attempt actual_min actual_max
    current_max=$(< "$p/scaling_max_freq")
    if (( low > current_max )); then
        printf '%s\n' "$high" > "$p/scaling_max_freq" || return
        printf '%s\n' "$low" > "$p/scaling_min_freq" || return
    else
        printf '%s\n' "$low" > "$p/scaling_min_freq" || return
        printf '%s\n' "$high" > "$p/scaling_max_freq" || return
    fi
    # freq_qos updates schedule policy work; immediate readback can be stale.
    for ((attempt=0; attempt<100; attempt++)); do
        actual_min=$(< "$p/scaling_min_freq")
        actual_max=$(< "$p/scaling_max_freq")
        if [[ $actual_min == "$low" && $actual_max == "$high" ]]; then
            return 0
        fi
        sleep 0.02
    done
    printf 'Policy update timed out: %s requested=%s..%s actual=%s..%s\n' \
        "$p" "$low" "$high" "$actual_min" "$actual_max" >&2
    return 1
}
pts_restore() {
    local status=$? i p failed=0
    trap - EXIT
    set +e
    for i in "${!pts_policies[@]}"; do
        p=${pts_policies[$i]}
        pts_set_range "$p" "${pts_old_min[$i]}" "${pts_old_max[$i]}" || failed=1
        printf '%s\n' "${pts_old_governor[$i]}" > "$p/scaling_governor" || failed=1
        if [[ -n ${pts_old_epp[$i]} ]]; then
            printf '%s\n' "${pts_old_epp[$i]}" > "$p/energy_performance_preference" || failed=1
        fi
    done
    chmod -R a+rX "$pts_out"
    printf '\nResults: %s\n' "$pts_out"
    if (( failed )); then
        echo 'Policy restoration failed; inspect saved system-before.txt.' >&2
        (( status == 0 )) && status=1
    fi
    exit "$status"
}
pts_snapshot() {
    uname -a
    printf 'cpu=%s requested_khz=%s samples=%s runs=%s\n' "$pts_cpu" "$pts_khz" "$pts_samples" "$pts_runs"
    printf 'no_turbo=%s\n' "$(< "$pts_turbo")"
    local p name
    for p in "${pts_policies[@]}"; do
        printf 'policy=%s\n' "$p"
        for name in scaling_driver scaling_governor scaling_min_freq scaling_max_freq \
                    scaling_cur_freq base_frequency related_cpus energy_performance_preference; do
            if [[ -r $p/$name ]]; then
                printf '%s=%s\n' "$name" "$(< "$p/$name")"
            fi
        done
    done
}
trap pts_restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
pts_snapshot > "$pts_out/system-before.txt"
for pts_policy in "${pts_policies[@]}"; do
    printf 'performance\n' > "$pts_policy/scaling_governor"
    pts_set_range "$pts_policy" "$pts_khz" "$pts_khz"
    [[ $(< "$pts_policy/scaling_min_freq") == "$pts_khz" && \
       $(< "$pts_policy/scaling_max_freq") == "$pts_khz" ]] || {
        echo "Requested limits not accepted: $pts_policy" >&2; exit 1;
    }
done
pts_snapshot | tee "$pts_out/system.txt"
for ((pts_run=1; pts_run<=pts_runs; pts_run++)); do
    pts_snapshot > "$pts_out/frequency-before-$pts_run.txt"
    taskset -c "$pts_cpu" sh -c 'printf "%s\n" "$1" > "$2"' sh \
        "$pts_samples" "$pts_sysfs/pts_instruction_scan_overhead"
    cat "$pts_sysfs/pts_instruction_scan_overhead" > "$pts_out/scan-$pts_run.csv"
    taskset -c "$pts_cpu" sh -c 'printf "%s\n" "$1" > "$2"' sh \
        "$pts_samples" "$pts_sysfs/pts_page_map_overhead"
    cat "$pts_sysfs/pts_page_map_overhead" > "$pts_out/page-map-$pts_run.csv"
    pts_snapshot > "$pts_out/frequency-after-$pts_run.txt"
done
