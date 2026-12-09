#!/usr/bin/env bash

memtier_check_workload_config() {
  local name value set_ratio get_ratio total_clients
  for name in RUNS MEMTIER_THREADS MEMTIER_CLIENTS MEMTIER_REQUESTS \
    MEMTIER_DATA_SIZE MEMCACHED_PORT MEMCACHED_MEMORY_MB; do
    value="${!name}"
    [[ "$value" =~ ^[0-9]+$ ]] && ((10#$value > 0)) ||
      die "$name 설정은 양의 정수여야 합니다: $value"
  done
  [ "$RUNS" = 3 ] ||
    die "논문 Memcached 반복 수는 정확히 RUNS=3이어야 합니다: $RUNS"
  [ "$MEMTIER_THREADS" = 4 ] &&
    [ "$MEMTIER_CLIENTS" = 50 ] &&
    [ "$MEMTIER_REQUESTS" = 10000 ] &&
    [ "$MEMTIER_RATIO" = 1:10 ] &&
    [ "$MEMTIER_DATA_SIZE" = 32 ] &&
    [ "$MEMCACHED_PORT" = 11211 ] &&
    [ "$MEMCACHED_MEMORY_MB" = 256 ] ||
    die "논문 Memcached 설정 불일치: threads=$MEMTIER_THREADS clients=$MEMTIER_CLIENTS requests=$MEMTIER_REQUESTS ratio=$MEMTIER_RATIO data_size=$MEMTIER_DATA_SIZE port=$MEMCACHED_PORT memory_mb=$MEMCACHED_MEMORY_MB"
  ((10#$MEMCACHED_PORT <= 65535)) ||
    die "MEMCACHED_PORT 범위가 잘못됐습니다: $MEMCACHED_PORT"
  total_clients=$((10#$MEMTIER_THREADS * 10#$MEMTIER_CLIENTS))
  [ "$total_clients" -le 1024 ] ||
    die "memtier 동시 client가 memcached -c 1024 한도를 넘습니다."
  [[ "$MEMTIER_RATIO" =~ ^[0-9]+:[0-9]+$ ]] ||
    die "MEMTIER_RATIO는 SET:GET 정수 형식이어야 합니다: $MEMTIER_RATIO"
  IFS=: read -r set_ratio get_ratio <<<"$MEMTIER_RATIO"
  [ $((10#$set_ratio + 10#$get_ratio)) -gt 0 ] ||
    die "MEMTIER_RATIO의 합은 1 이상이어야 합니다."
}

memtier_check_config() {
  memtier_check_workload_config
  [ -x "$MEMTIER_BIN" ] || die "memtier binary 없음: $MEMTIER_BIN"
  need jq
  need nc
}

memtier_expected_ops_per_run() {
  printf '%s\n' \
    "$((10#$MEMTIER_THREADS * 10#$MEMTIER_CLIENTS * 10#$MEMTIER_REQUESTS))"
}

memcached_wait_ready() {
  local host="$1" port="$2"
  for _ in $(seq 1 30); do
    nc -z -w 1 "$host" "$port" >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  die "memcached 연결 실패: $host:$port"
}

memcached_flush() {
  local host="$1" port="$2"
  printf 'flush_all\r\nquit\r\n' |
    nc -w 2 "$host" "$port" 2>/dev/null |
    grep -q '^OK'
}

memtier_json_to_csv() {
  local json="$1" run="$2" expected_ops="$3"
  local set_ratio get_ratio total_clients ratio_limit max_outstanding_x100
  IFS=: read -r set_ratio get_ratio <<<"$MEMTIER_RATIO"
  total_clients=$((10#$MEMTIER_THREADS * 10#$MEMTIER_CLIENTS))
  ratio_limit=$((total_clients * (10#$set_ratio + 10#$get_ratio)))
  # pipeline=1인 closed-loop workload에서 평균 outstanding request는 실제
  # client 수를 넘을 수 없다. 측정 경계/반올림 여유 25%를 허용한다.
  max_outstanding_x100=$((total_clients * 125))
  jq -e --arg run "$run" --argjson expected "$expected_ops" \
    --argjson set_ratio "$((10#$set_ratio))" \
    --argjson get_ratio "$((10#$get_ratio))" \
    --argjson ratio_limit "$ratio_limit" \
    --argjson max_outstanding_x100 "$max_outstanding_x100" '
    ."ALL STATS" as $all |
    $all.Sets as $sets_stats |
    $all.Gets as $gets_stats |
    $all.Totals as $t |
    ($all.Sets.Count // null) as $sets |
    ($all.Gets.Count // null) as $gets |
    ($t."Percentile Latencies"."p99.000" //
     $t."Percentile Latencies"."p99.00" // null) as $p99 |
    ($t."Average Latency" // null) as $total_avg_latency |
    ($t."Max Latency" // null) as $total_max_latency |
    ($t."Ops/sec" // null) as $total_ops_sec |
    ($all.Runtime."Total duration" // null) as $duration_ms |
    (($sets * $get_ratio) - ($gets * $set_ratio)) as $ratio_delta |
    (if $ratio_delta < 0 then -$ratio_delta else $ratio_delta end) as $ratio_abs |
    select(($t.Count // 0) == $expected and
           ($sets | type) == "number" and ($gets | type) == "number" and
           $sets >= 0 and $gets >= 0 and
           ($sets + $gets) == $expected and
           $ratio_abs <= $ratio_limit and
           ($sets_stats."Ops/sec" // 0) > 0 and
           ($sets_stats."Average Latency" // 0) > 0 and
           ($gets_stats."Ops/sec" // 0) > 0 and
           ($gets_stats."Average Latency" // 0) > 0 and
           ($total_avg_latency | type) == "number" and
           ($total_max_latency | type) == "number" and
           ($total_ops_sec | type) == "number" and
           ($duration_ms | type) == "number" and
           $total_avg_latency > 0 and $total_max_latency > 0 and
           $total_ops_sec > 0 and $duration_ms > 0 and
           $total_max_latency <= $duration_ms and
           (($total_ops_sec * $total_avg_latency * 100) <=
             ($max_outstanding_x100 * 1000)) and
           ($p99 | type) == "number" and $p99 > 0 and
           ($t."KB/sec" // 0) > 0 and
           ($t."Hits/sec" // -1) >= 0 and
           ($t."Misses/sec" // -1) >= 0 and
           ($t."Connection Errors" // 0) == 0 and
           ($sets_stats."Ops/sec" | isfinite) and
           ($sets_stats."Average Latency" | isfinite) and
           ($gets_stats."Ops/sec" | isfinite) and
           ($gets_stats."Average Latency" | isfinite) and
           ($p99 | isfinite) and
           ($t."KB/sec" | isfinite) and
           ($t."Hits/sec" | isfinite) and
           ($t."Misses/sec" | isfinite)) |
    [
      $run,
      $sets_stats."Ops/sec", $sets_stats."Average Latency",
      $gets_stats."Ops/sec", $gets_stats."Average Latency"
    ] | @csv
  ' "$json" -r
}

run_memtier_suite() {
  local host="$1" port="$2" out="$3" run json log expected_ops
  memtier_check_config
  memcached_wait_ready "$host" "$port"
  expected_ops="$(memtier_expected_ops_per_run)"
  printf 'run,set_ops_sec,set_latency_ms,get_ops_sec,get_latency_ms\n' \
    >"$out/summary.csv"

  for run in $(seq 1 "$RUNS"); do
    json="$out/run-$run.json"
    log="$out/run-$run.log"
    memcached_flush "$host" "$port" || die "run $run 전 flush_all 실패"
    printf '%q ' "$MEMTIER_BIN" \
      --server "$host" --port "$port" --protocol memcache_binary \
      --threads "$MEMTIER_THREADS" --clients "$MEMTIER_CLIENTS" \
      --requests "$MEMTIER_REQUESTS" --ratio "$MEMTIER_RATIO" \
      --data-size "$MEMTIER_DATA_SIZE" --run-count 1 \
      --json-out-file "$json" >"$out/run-$run.command"
    printf '\n' >>"$out/run-$run.command"
    "$MEMTIER_BIN" \
      --server "$host" --port "$port" --protocol memcache_binary \
      --threads "$MEMTIER_THREADS" --clients "$MEMTIER_CLIENTS" \
      --requests "$MEMTIER_REQUESTS" --ratio "$MEMTIER_RATIO" \
      --data-size "$MEMTIER_DATA_SIZE" --run-count 1 \
      --json-out-file "$json" >"$log" 2>&1
    memtier_json_to_csv "$json" "$run" "$expected_ops" >>"$out/summary.csv" ||
      die "run $run 결과의 완료 op 수, 처리량, connection error, p99 또는 latency/clock 일관성이 잘못됐습니다: $json"
  done

  {
    printf 'Memcached SET/GET latency (mean of %s runs; lower is better)\n' "$RUNS"
    printf '%-10s %16s\n' operation latency_ms
    awk -F, '
      NR == 1 { next }
      {
        for (i = 1; i <= NF; i++) gsub(/^"|"$/, "", $i)
        set_ops += $2
        set_latency += $3
        get_ops += $4
        get_latency += $5
        count++
      }
      END {
        printf "%-10s %16.3f\n", "SET", set_latency / count
        printf "%-10s %16.3f\n", "GET", get_latency / count
      }
    ' "$out/summary.csv"
  } >"$out/summary.txt"
}
