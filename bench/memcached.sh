#!/usr/bin/env bash
# Serve the standalone x86 memcached workload on a local veth pair.
set -euo pipefail
if [[ ${1:-} = --help || ${1:-} = -h ]]; then
  printf 'Usage: %s [client CIDR] [server CIDR]\n' "$0"
  printf 'Default addresses: 192.0.2.1/24 and 192.0.2.2/24.\n'
  exit 0
fi
[[ $# -le 2 ]] || { printf 'Usage: %s [client CIDR] [server CIDR]\n' "$0" >&2; exit 2; }
[[ $(uname -m) = x86_64 ]] || { echo 'This workload requires x86-64.' >&2; exit 1; }
if (( EUID != 0 )); then
  exec sudo bash "$0" "$@"
fi
client_cidr="${1:-192.0.2.1/24}"
server_cidr="${2:-192.0.2.2/24}"
command -v memcached >/dev/null || { echo 'Install memcached.' >&2; exit 1; }

namespaces="$(ip netns list)"
while read -r namespace _; do
  [[ "$namespace" != memcached_ns ]] ||
    { echo 'The memcached_ns namespace already exists.' >&2; exit 1; }
done <<<"$namespaces"
for link in veth_client veth_server; do
  if ip link show dev "$link" >/dev/null 2>&1; then
    printf 'The interface %s already exists.\n' "$link" >&2
    exit 1
  fi
done

ip netns add memcached_ns
link_created=0
server_pid=
cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if (( link_created )); then
    ip link del veth_client 2>/dev/null || true
  fi
  ip netns del memcached_ns
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
ip link add veth_client type veth peer name veth_server
link_created=1
ip link set veth_server netns memcached_ns
ip addr add "$client_cidr" dev veth_client
ip link set veth_client up
ip -n memcached_ns addr add "$server_cidr" dev veth_server
ip -n memcached_ns link set veth_server up
ip -n memcached_ns link set lo up
ip netns exec memcached_ns memcached -u nobody -l "${server_cidr%/*}" -p 11211 -U 0 &
server_pid=$!
wait "$server_pid"
