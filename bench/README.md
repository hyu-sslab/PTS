# PTS benchmarks

This directory contains primitive and eBPF runners for x86-64 and the
workload suite for the ZCU106 ARM64 board. Build and boot the matching kernel
before each run. [Kernel build guide](../linux-6.8/README.md)

## x86-64

Run the commands below from `bench/`. Boot `pts`, `pts_mod`, or `pts_bpf` for
primitive measurements. The runner defaults to 10,000 samples in one block
on CPU 0. Set `PTS_TEST_CPU` to select another CPU and use a new output
directory for each collection.

```sh
sudo ./pts-primitive/run.sh 10000 --output-dir pts-blocks/run-1
```

For eBPF comparisons, run the same workload on `native` and `pts_bpf`. Use
`./dependencies/install.sh packages` for host tools and `xdp-tools` or
`libbpf-bootstrap` as install targets for the corresponding workloads. Set
local tool paths and experiment settings in `config.local.env`. XDP uses the
libxdp dispatcher and requires kernel BTF. `sockfilter` uses the
libbpf-bootstrap executable. `vfs` requires Python BCC, the BCC `funclatency`
script, and matching kernel headers. Set `VFS_FUNCLATENCY` if needed. Network
workloads use netperf on loopback.

```sh
# Use a frequency supported by the host. This example runs one repetition.
sudo env CPU_FREQ_MHZ=2200 RUNS=1 ./ebpf-micro/run.sh xdp-filter
```

The other workloads are `xdp-forward`, `sockfilter`, and `vfs`. The default is
1,000 repetitions and five seconds per network repetition. Set `CPU_FREQ_MHZ`
for Intel. The AMD default is 3,700 MHz and the AMD runner requires `bpftool`
with skeleton and bootstrap support disabled. Use `BPFT` to select the same
executable for both kernels. `./setfreq.sh <MHz> --check` verifies the current
CPU frequency policy in read-only mode.

The eBPF runner writes `summary.csv` under
`results/ebpf-micro/<kernel>/<workload>/<run-id>/` by default. Set `RESULT_ROOT`
to a separate directory when collecting both x86-64 and board results. Use
`./ebpf-micro/summarize.sh path/to/summary.csv csv` to summarize a saved run.
See the [kernel measurement guide](../linux-6.8/README.md#test-and-measure)
for instruction scan and page mapping.

## Set up the board

From this directory on Ubuntu or Debian, run `./prepare.sh` as your regular
user. It installs pinned dependencies, prepares the Nginx profile, starts
rpcbind, and runs the harness checks. It creates `config.local.env` from the
example if needed. Set board-specific values there, including `CPU_FREQ_MHZ`
(default 1200 MHz) and any optional kernel or U-Boot build labels.

Use the same kernel source and base configuration across the four variants,
with the intended PTS options for each build. Keep the board setup, workload
options, and external equipment consistent across comparisons. Check
`uname -r` after booting each image and use the matching module tree under
`/lib/modules/$(uname -r)`.

## Run the benchmarks

| Booted kernel | Workloads |
| --- | --- |
| `org` | Module and eBPF workloads, LMBench, SPEC CPU2017 |
| `pts` | LMBench, SPEC CPU2017, PTS primitive costs |
| `pts_mod` | Fio on dm-zero and null_blk, local veth memcached, wired MACB |
| `pts_bpf` | eBPF microbenchmarks and Nginx throughput |

Preview the sequence with `--dry-run`. Run only the command for the booted
variant. The runner applies the configured CPU frequency once before its
workloads, so prepare the board separately only when using an individual
workload script.

```sh
./run-kernel.sh --dry-run org
sudo ./run-kernel.sh org
# Boot the matching image before each of these commands.
sudo ./run-kernel.sh pts
sudo ./run-kernel.sh pts_mod
sudo ./run-kernel.sh pts_bpf
```

To check a subset, select `fio`, `veth`, `ebmi` (eBPF micro), `ebma` (eBPF
macro), or `prim`. Use `run=1` for one repetition of fio, local veth, or
eBPF. For `ebmi`, `run=100` and `run=1000` produce repetition statistics.

```sh
sudo ./run-kernel.sh --skip-spec --skip-macb org
sudo ./run-kernel.sh run=1 fio pts_mod
sudo ./run-kernel.sh run=1 ebmi pts_bpf
sudo ./run-kernel.sh prim pts
```

### SPEC CPU2017

Set `SPEC_ROOT` to the absolute path of a licensed installation in
`config.local.env`. Run `./spec2017/prepare-config.sh` to create the ARM GCC
configuration. The suite runs the default mixed input selection for the
19 integer workloads in the matrix. Use `--skip-spec` on `org` or `pts`
when the installation is unavailable, or `--only-spec --spec-size test` for
a short SPEC check.

### Wired MACB

Full `org` and `pts_mod` runs need a separate Linux client on the board's
wired link. Set `MACB_IFACE` in `config.local.env` (default `end0`) and give
both interfaces reachable IP addresses on the same subnet. Use the same
client and link for both kernel variants. Copy `bench_memclient/` to the client
and run `./setup.sh` there on Ubuntu or Debian.

Run `sudo ./run-kernel.sh --only-macb org` on the board, or start the full
run. When the board displays `MACB server READY`, run `./run.sh BOARD_IP` from
the client's copy of `bench_memclient/`. After the client finishes, press
Enter on the board to verify the server request count. Use `--skip-macb` to
omit this workload from a full run.

## Files and directories

| Path | Use |
| --- | --- |
| `prepare.sh`, `config.local.env.example` | Set up dependencies and local settings. |
| `run-kernel.sh` | Run the suite for one booted kernel. |
| `prepare-board.sh`, `preflight.sh` | Apply the CPU setting after boot or check the requirements of an individual workload. |
| `module/` | Run fio, veth, and wired MACB workloads individually. |
| `ebpf-micro/`, `ebpf-macro/` | Measure eBPF operation costs and Nginx throughput. |
| `lmbench/`, `spec2017/`, `pts-primitive/` | Run OS, CPU, and PTS primitive benchmarks. |
| `bench_memclient/` | Run the wired MACB client on a separate machine. |
| `ekc/run.sh` | Run optional comparison workloads with a separately provisioned EKC runtime. |
| `tests/validate.sh` | Run the harness checks. |

## Check and save results

Find each workload's `summary.txt`, raw outputs, and metadata under
`results/<benchmark>/<kernel>/<condition>/<run-id>/`. The suite also keeps a
terminal log in `results/summary/`. External MACB latency is stored separately
under `bench_memclient/results/macb-client/` on the client.

`./matrix-status.py` validates the workload settings, checksums, and build
provenance of 25 board result cells. This count excludes external MACB latency
and the optional EKC runs. Once workloads have stopped, `./archive-results.sh`
saves an incremental archive. Use `--require-complete` to require 25 passing
board cells. Generated results and archives stay in the ignored `results/`
and `archive/` directories.
