#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  make-ekc-opp-dtb.sh SOURCE_EKC_SYSTEM_DTB OUTPUT_DTB

Create an offline EKC DTB copy whose four CPU opp-hz properties are exactly:
  1200000000 600000000 400000000 300000000 Hz

The source is never modified, and an existing output is never overwritten.
This script does not deploy the output DTB.
EOF
}

if [ "$#" -ne 2 ]; then
  usage >&2
  exit 2
fi

source_dtb="$1"
output_dtb="$2"

for command_name in cat cmp cp diff dirname dtc fdtget fdtput mktemp mv readlink rm rmdir sha256sum sort; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "ERROR: missing command: $command_name" >&2
    exit 1
  }
done

[ -f "$source_dtb" ] && [ -r "$source_dtb" ] || {
  echo "ERROR: source DTB is not a readable regular file: $source_dtb" >&2
  exit 1
}

[ ! -e "$output_dtb" ] || {
  echo "ERROR: refusing to overwrite existing output: $output_dtb" >&2
  exit 1
}

source_path="$(readlink -f -- "$source_dtb")"
output_path="$(readlink -m -- "$output_dtb")"
[ "$source_path" != "$output_path" ] || {
  echo "ERROR: source and output resolve to the same path: $source_path" >&2
  exit 1
}

output_dir="$(dirname -- "$output_path")"
[ -d "$output_dir" ] && [ -w "$output_dir" ] || {
  echo "ERROR: output directory is not writable: $output_dir" >&2
  exit 1
}

source_hash_line="$(sha256sum -- "$source_path")"
source_hash_before="${source_hash_line%% *}"

temporary_dir="$(mktemp -d -- "$output_dir/.ekc-opp-patch.XXXXXX")"
temporary_dtb="$temporary_dir/patched.dtb"
source_manifest="$temporary_dir/source.manifest"
patched_manifest="$temporary_dir/patched.manifest"

cleanup() {
  rm -f -- "$temporary_dtb" "$source_manifest" "$patched_manifest"
  rmdir -- "$temporary_dir" 2>/dev/null || true
}
trap cleanup EXIT

cp -- "$source_path" "$temporary_dtb"

# opp-hz is a 64-bit value encoded as two big-endian 32-bit cells.
# Exact, kHz-aligned values keep the ZynqMP ACPU divider at DIV1 for 1.2 GHz.
fdtput -t x "$temporary_dtb" /opp-table-cpu/opp00 opp-hz 0 47868c00
fdtput -t x "$temporary_dtb" /opp-table-cpu/opp01 opp-hz 0 23c34600
fdtput -t x "$temporary_dtb" /opp-table-cpu/opp02 opp-hz 0 17d78400
fdtput -t x "$temporary_dtb" /opp-table-cpu/opp03 opp-hz 0 11e1a300

# Both blobs must remain structurally valid.
dtc -q -I dtb -O dtb -o /dev/null "$source_path"
dtc -q -I dtb -O dtb -o /dev/null "$temporary_dtb"

is_target_property() {
  local node="$1" property="$2"

  [ "$property" = "opp-hz" ] || return 1
  case "$node" in
    /opp-table-cpu/opp00|/opp-table-cpu/opp01|/opp-table-cpu/opp02|/opp-table-cpu/opp03)
      return 0
      ;;
  esac
  return 1
}

# Emit every node and every property as raw bytes. Excluding only the four
# intended properties lets cmp prove that the rest of the semantic DT is
# unchanged even if fdtput rearranges the binary blob internally.
dump_node() {
  local dtb="$1" node="$2" property child value properties children child_path

  printf 'N\t%s\n' "$node"

  properties="$(fdtget -p "$dtb" "$node")"
  while IFS= read -r property; do
    [ -n "$property" ] || continue
    if is_target_property "$node" "$property"; then
      continue
    fi
    value="$(fdtget -t bx "$dtb" "$node" "$property")"
    printf 'P\t%s\t%s\t%s\n' "$node" "$property" "$value"
  done <<< "$properties"

  children="$(fdtget -l "$dtb" "$node")"
  while IFS= read -r child; do
    [ -n "$child" ] || continue
    if [ "$node" = "/" ]; then
      child_path="/$child"
    else
      child_path="$node/$child"
    fi
    dump_node "$dtb" "$child_path"
  done <<< "$children"
}

dump_node "$source_path" / | LC_ALL=C sort > "$source_manifest"
dump_node "$temporary_dtb" / | LC_ALL=C sort > "$patched_manifest"

if ! cmp -s -- "$source_manifest" "$patched_manifest"; then
  echo "ERROR: a node or property other than the four CPU opp-hz targets changed" >&2
  diff -u -- "$source_manifest" "$patched_manifest" >&2 || true
  exit 1
fi

printf '%-30s %-19s %-19s\n' "property" "source" "patched"
for pair in \
  '/opp-table-cpu/opp00:0 47868c00' \
  '/opp-table-cpu/opp01:0 23c34600' \
  '/opp-table-cpu/opp02:0 17d78400' \
  '/opp-table-cpu/opp03:0 11e1a300'; do
  node="${pair%%:*}"
  expected="${pair#*:}"
  before="$(fdtget -t x "$source_path" "$node" opp-hz)"
  after="$(fdtget -t x "$temporary_dtb" "$node" opp-hz)"
  [ "$after" = "$expected" ] || {
    echo "ERROR: patched value mismatch: $node/opp-hz=$after (expected $expected)" >&2
    exit 1
  }
  printf '%-30s %-19s %-19s\n' "$node/opp-hz" "$before" "$after"
done

source_hash_line="$(sha256sum -- "$source_path")"
source_hash_after="${source_hash_line%% *}"
[ "$source_hash_before" = "$source_hash_after" ] || {
  echo "ERROR: source DTB changed while the patched copy was being built" >&2
  exit 1
}

mv -- "$temporary_dtb" "$output_path"

echo
echo "Created offline patched copy: $output_path"
echo "Verified: only the four listed CPU opp-hz properties differ semantically."
echo "Verified: source SHA-256 is unchanged."
sha256sum -- "$source_path" "$output_path"
echo "Not deployed: no boot file, HTTP/TFTP root, or U-Boot setting was modified."
