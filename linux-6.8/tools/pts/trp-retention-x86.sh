#!/bin/sh
# Thin copyable entry point. Keep trp-retention-x86.py beside this file.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PYTHON=${PYTHON:-python3}
ACTION=${1:-help}
if [ "$#" -gt 0 ]; then shift; fi
case "$ACTION" in
    local|multi|both|smt)
        # Short Intel invocation: sudo ./trp-retention-x86.sh multi 12hours
        SMT_SHORT=0
        if [ "$ACTION" = smt ]; then ACTION=both; SMT_SHORT=1; fi
        DURATION=${1:-12hours}
        if [ "$#" -gt 0 ]; then shift; fi
        for ARG in "$@"; do
            if [ "$ARG" = --smt-test ]; then SMT_SHORT=1; fi
        done
        case "$DURATION" in
            *hours) HOURS=${DURATION%hours} ;;
            *hour) HOURS=${DURATION%hour} ;;
            *h) HOURS=${DURATION%h} ;;
            *) HOURS=$DURATION ;;
        esac
        case "$HOURS" in
            ''|*[!0-9]*) printf '%s\n' 'Duration must be 1..168 hours (e.g. 12hours)' >&2; exit 1 ;;
        esac
        if [ "$HOURS" -lt 1 ] || [ "$HOURS" -gt 168 ]; then
            printf '%s\n' 'Duration must be 1..168 hours' >&2
            exit 1
        fi
        STAMP=$(date +%Y%m%d-%H%M%S-%N)
        UNIT="pts-trp-$ACTION-$STAMP"
        OUTPUT="${PTS_OUTPUT_ROOT:-$PWD}/pts-retention-$ACTION-$STAMP"
        PLATFORM=$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -n 1)
        # Use a 512 MiB VM load for multi, both, and SMT modes.
        if [ "$SMT_SHORT" = 1 ]; then
            UNIT="pts-trp-smt-$STAMP"
            OUTPUT="${PTS_OUTPUT_ROOT:-$PWD}/pts-retention-smt-$STAMP"
            set -- --smt-test --vm-mib 512 "$@"
        elif [ "$ACTION" != local ]; then
            set -- --vm-mib 512 "$@"
        fi
        if [ "$ACTION" = local ] || [ "$ACTION" = both ]; then
            set -- --pages-2m 16 "$@"
        fi
        printf 'Results: %s\nFollow: sudo journalctl -fu %s\n' "$OUTPUT" "$UNIT"
        exec systemd-run --collect --unit="$UNIT" --property=Type=exec \
            "$PYTHON" "$SCRIPT_DIR/trp-retention-x86.py" run \
            --option="$ACTION" --time="$HOURS" \
            --platform "$PLATFORM" --bare-metal --cpu 0 --pages 128 --seed 42 \
            --output "$OUTPUT" "$@"
        ;;
    controls|run|status|stop|report|collect)
        exec "$PYTHON" "$SCRIPT_DIR/trp-retention-x86.py" "$ACTION" "$@"
        ;;
    smoke)
        exec "$PYTHON" "$SCRIPT_DIR/trp-retention-x86.py" run --seconds 30 "$@"
        ;;
    help|-h|--help)
        exec "$PYTHON" "$SCRIPT_DIR/trp-retention-x86.py" --help
        ;;
    *)
        printf '%s\n' 'Usage: trp-retention-x86.sh {local|multi|both|smt} 6hours [options]' \
            '       trp-retention-x86.sh {controls|smoke|run|status|stop|report|collect} [options]' >&2
        exit 1
        ;;
esac
