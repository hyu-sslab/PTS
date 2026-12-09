#!/usr/bin/env bash
# Apply the x86 benchmark frequency policy. --check only reads the settings.
set -euo pipefail
source "$(dirname "$0")/lib/x86.sh"

CPUFREQ_PATH="${CPUFREQ_PATH:-/sys/devices/system/cpu}"
vendor="$(x86_cpu_vendor)"
default_frequency=2200
if [ "$vendor" = AuthenticAMD ]; then
    default_frequency=3700
fi
FREQ_MHZ="${1:-$default_frequency}"
mode="${2:-set}"
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
usage='Usage: setfreq.sh [MHz] [--check]'
if [[ "$FREQ_MHZ" = -h || "$FREQ_MHZ" = --help ]]; then
    printf '%s\n' "$usage"
    exit 0
fi
if [[ "$FREQ_MHZ" = --check && $# -eq 1 ]]; then
    FREQ_MHZ="$default_frequency"
    mode=--check
fi
[[ "$FREQ_MHZ" =~ ^[1-9][0-9]{0,4}$ ]] || fail 'Frequency must be a positive integer in MHz.'
[[ $# -le 2 && ( "$mode" = set || "$mode" = --check ) ]] ||
    fail "$usage"
FREQ_KHZ=$((FREQ_MHZ * 1000))

mapfile -t policies < <(
    for cpu_dir in "$CPUFREQ_PATH"/cpu[0-9]*; do
        [ -d "$cpu_dir/cpufreq" ] || continue
        if [ -r "$cpu_dir/online" ] && [ "$(<"$cpu_dir/online")" = 0 ]; then
            continue
        fi
        readlink -f "$cpu_dir/cpufreq"
    done | sort -u
)
[[ ${#policies[@]} -gt 0 ]] || fail 'No online cpufreq policies found.'

# Validate every policy before any writes. Do not silently round to another OPP.
for policy in "${policies[@]}"; do
    for field in cpuinfo_min_freq cpuinfo_max_freq scaling_min_freq scaling_max_freq \
        scaling_governor scaling_available_governors; do
        [[ -r "$policy/$field" ]] || fail "$policy/$field is unavailable"
    done
    for field in cpuinfo_min_freq cpuinfo_max_freq scaling_min_freq scaling_max_freq; do
        [[ $(<"$policy/$field") =~ ^[0-9]+$ ]] || fail "$policy/$field is not numeric"
    done
    low=$(<"$policy/cpuinfo_min_freq")
    high=$(<"$policy/cpuinfo_max_freq")
    (( FREQ_KHZ >= low && FREQ_KHZ <= high )) ||
        fail "$policy: $FREQ_KHZ kHz outside $low..$high"
    grep -qw performance "$policy/scaling_available_governors" ||
        fail "$policy: performance governor unavailable"
    if [[ "$vendor" = AuthenticAMD && -s "$policy/scaling_available_frequencies" ]]; then
        grep -qw "$FREQ_KHZ" "$policy/scaling_available_frequencies" ||
            fail "$policy: $FREQ_KHZ kHz is not an available frequency"
    fi
    if [[ -f "$CPUFREQ_PATH/intel_pstate/no_turbo" && -r "$policy/base_frequency" ]]; then
        (( FREQ_KHZ <= $(<"$policy/base_frequency") )) ||
            fail "$policy: requested clock exceeds base frequency with turbo disabled"
    fi
done

boost_controls=()
boost_values=()
if [[ -f "$CPUFREQ_PATH/cpufreq/boost" ]]; then
    boost_controls+=("$CPUFREQ_PATH/cpufreq/boost")
    boost_values+=(0)
fi
if [[ -f "$CPUFREQ_PATH/intel_pstate/no_turbo" ]]; then
    boost_controls+=("$CPUFREQ_PATH/intel_pstate/no_turbo")
    boost_values+=(1)
fi
for policy in "${policies[@]}"; do
    if [[ -f "$policy/boost" ]]; then
        boost_controls+=("$policy/boost")
        boost_values+=(0)
    fi
done
if [[ "$vendor" = AuthenticAMD && ${#boost_controls[@]} -eq 0 ]]; then
    fail 'No verifiable boost/turbo control found.'
fi

if [[ "$mode" = set ]]; then
    for i in "${!boost_controls[@]}"; do
        # Global boost=0 already updates all policies. Linux rejects writes to
        # policy/boost while global boost is off, even an idempotent zero write.
        [[ $(<"${boost_controls[$i]}") != "${boost_values[$i]}" ]] || continue
        printf '%s\n' "${boost_values[$i]}" >"${boost_controls[$i]}"
    done
    for policy in "${policies[@]}"; do
        printf 'performance\n' >"$policy/scaling_governor"
        # Raise max before min; lower min before max. Drivers may reject min>max.
        if (( FREQ_KHZ > $(<"$policy/scaling_max_freq") )); then
            printf '%s\n' "$FREQ_KHZ" >"$policy/scaling_max_freq"
            printf '%s\n' "$FREQ_KHZ" >"$policy/scaling_min_freq"
        else
            printf '%s\n' "$FREQ_KHZ" >"$policy/scaling_min_freq"
            printf '%s\n' "$FREQ_KHZ" >"$policy/scaling_max_freq"
        fi
        # Some cpufreq/freq_qos drivers apply limits asynchronously.
        for ((attempt=0; attempt<100; attempt++)); do
            [[ $(<"$policy/scaling_min_freq") = "$FREQ_KHZ" &&
               $(<"$policy/scaling_max_freq") = "$FREQ_KHZ" ]] && break
            sleep 0.02
        done
    done
fi

for policy in "${policies[@]}"; do
    [[ $(<"$policy/scaling_governor") = performance &&
       $(<"$policy/scaling_min_freq") = "$FREQ_KHZ" &&
       $(<"$policy/scaling_max_freq") = "$FREQ_KHZ" ]] ||
        fail "$policy: requested performance/$FREQ_KHZ kHz limits not accepted"
    printf '%s min=%s max=%s governor=performance\n' "$policy" "$FREQ_KHZ" "$FREQ_KHZ"
done
for i in "${!boost_controls[@]}"; do
    [[ $(<"${boost_controls[$i]}") = "${boost_values[$i]}" ]] ||
        fail "boost/turbo control changed: ${boost_controls[$i]}"
done
boost=disabled
if [[ ${#boost_controls[@]} -eq 0 ]]; then
    boost=unavailable
fi
printf 'frequency_policy_verified=%s_kHz boost=%s policies=%s\n' \
    "$FREQ_KHZ" "$boost" "${#policies[@]}"
