#!/usr/bin/env bash

# Parse the JSON emitted by:
#   bpftool -j prog show id <ID>
#
# bpftool may emit either one object or a one-element array.  When kernel BPF
# statistics are enabled but the program has never run, both accounting fields
# can be omitted; that state is the valid 0/0 baseline.  A partial, fractional,
# negative, or otherwise malformed pair must never be accepted.
parse_bpftool_program_stat() {
  [ "$#" -eq 1 ] || {
    printf 'parse_bpftool_program_stat: expected one JSON file\n' >&2
    return 2
  }
  jq -er '
    (if type == "array" and length == 1 then .[0]
     elif type == "object" then .
     else error("expected exactly one BPF program")
     end) |
    if (has("run_time_ns") or has("run_cnt")) then
      if ((.run_time_ns | type) == "number" and
          (.run_cnt | type) == "number" and
          .run_time_ns >= 0 and .run_cnt >= 0 and
          (.run_time_ns | floor) == .run_time_ns and
          (.run_cnt | floor) == .run_cnt)
      then [.run_time_ns, .run_cnt]
      else error("partial or invalid run_time_ns/run_cnt")
      end
    else
      [0, 0]
    end |
    @tsv
  ' "$1"
}

write_micro_summary_text() {
  [ "$#" -eq 1 ] || {
    printf 'write_micro_summary_text: expected one summary CSV\n' >&2
    return 2
  }
  printf '%s\n' \
    'eBPF Micro mean call cost (sum of workload deltas; ns_per_call=sum(run_time_ns)/sum(run_cnt), 3 decimals round-half-up)'
  printf '%-18s %7s %16s %16s %16s\n' \
    benchmark samples run_time_ns run_cnt ns_per_call
  awk -F, '
    NR == 1 { next }
    {
      if ($5 !~ /^[0-9]+$/ || $6 !~ /^[0-9]+$/ ||
          ($5 + 0) <= 0 || ($6 + 0) <= 0) {
        print "invalid non-positive micro counter row: " $0 > "/dev/stderr"
        bad = 1
        next
      }
      key = $1 SUBSEP $3
      if (!(key in seen)) {
        seen[key] = ++key_count
        ordered[key_count] = key
        benchmark[key] = ($1 == "vfs" ? $3 : $1)
      }
      samples[key]++
      total_ns[key] += $5
      total_calls[key] += $6
    }
    END {
      if (bad) exit 1
      for (order_index = 1; order_index <= key_count; order_index++) {
        key = ordered[order_index]
        ns = total_ns[key]
        calls = total_calls[key]
      whole = int(ns / calls)
      remainder = ns - (whole * calls)
      milli = int(((remainder * 1000) + int(calls / 2)) / calls)
      if (milli == 1000) {
        whole++
        milli = 0
      }
      if (whole == 0 && milli == 0) {
        print "ns_per_call rounds to a non-positive display value: " $0 \
          > "/dev/stderr"
          bad = 1
          continue
      }
      printf "%-18s %7s %16.0f %16.0f %12d.%03d\n",
          benchmark[key], samples[key], ns, calls, whole, milli
      }
      exit bad
    }
  ' "$1"
}

# Give each workload's unrounded ns/call ratio equal weight. Welford's
# recurrence keeps the sample variance stable for nearly identical ratios.
write_micro_repetition_stats() {
  local input="$1" format="${2:-text}"
  LC_ALL=C awk -F, -v format="$format" '
    NR == 1 { next }
    {
      sub(/\r$/, "")
      if ($5 !~ /^[1-9][0-9]*$/ || $6 !~ /^[1-9][0-9]*$/) {
        bad = 1
        next
      }
      key = $1 SUBSEP $3
      if (!(key in count)) {
        ordered[++keys] = key
        names[key] = ($1 == "vfs" ? $3 : $1)
      }
      value = $5 / $6
      delta = value - mean[key]
      mean[key] += delta / ++count[key]
      sum_squared[key] += delta * (value - mean[key])
    }
    END {
      if (bad || !keys || (format != "text" && format != "csv")) exit 1
      for (i = 1; i <= keys; i++)
        if (count[ordered[i]] < 2) exit 1
      if (format == "csv") {
        print "benchmark,samples,mean_ns_per_call,stddev_ns_per_call"
        row_format = "%s,%d,%.6f,%.6f\n"
      } else {
        print "eBPF Micro workload statistics (ns/call; sample stddev, n-1)"
        printf "%-18s %7s %18s %18s\n", "benchmark", "samples",
          "mean_ns_per_call", "stddev_ns_per_call"
        row_format = "%-18s %7d %18.6f %18.6f\n"
      }
      for (i = 1; i <= keys; i++) {
        key = ordered[i]
        stddev = sqrt(sum_squared[key] / (count[key] - 1))
        printf row_format, names[key], count[key], mean[key], stddev
      }
    }
  ' "$input"
}
