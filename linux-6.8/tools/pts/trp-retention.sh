#!/bin/sh
# Thin copyable entry point. Keep trp-retention.py beside this file.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PYTHON=${PYTHON:-python3}
ACTION=${1:-help}
if [ "$#" -gt 0 ]; then shift; fi
case "$ACTION" in
    controls|run|status|stop|report|collect)
        exec "$PYTHON" "$SCRIPT_DIR/trp-retention.py" "$ACTION" "$@"
        ;;
    smoke)
        exec "$PYTHON" "$SCRIPT_DIR/trp-retention.py" run --seconds 30 "$@"
        ;;
    help|-h|--help)
        exec "$PYTHON" "$SCRIPT_DIR/trp-retention.py" --help
        ;;
    *)
        printf '%s\n' 'Usage: trp-retention.sh {controls|smoke|run|status|stop|report|collect} [options]' >&2
        exit 1
        ;;
esac
