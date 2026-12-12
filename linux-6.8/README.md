# PTS kernel guide

This is the modified Linux 6.8 kernel tree for x86-64 and ARM64.

| Path | Use |
| --- | --- |
| `arch/x86_pts/`, `arch/arm64_pts/` | Architecture-specific PTS code. Start with `pts.c` and the corresponding `x86_trp.S` or `arm_trp.S`. |
| `arch/x86_native/`, `arch/arm64_org/` | Baseline architecture trees used for comparison. |
| `include/linux/pts.h` | Interfaces used by the kernel and its extensions. |
| `kernel/pts_entry.c`, `kernel/pts_ownership.c` | Shared entry registry and physical-page ownership tracking. |
| `x86_build.sh`, `arm_build.sh` | Build and install or stage kernels for the target platform. |
| `x86_config_base`, `arm_config_base` | Base kernel configurations. |
| `tools/pts/` | Primitive, instruction scan, page mapping, and ARM64/Intel x86 retention tools. |

## Build and boot

Run these commands from `linux-6.8/`. On Ubuntu, install the build dependencies.

```sh
sudo apt install build-essential gcc-aarch64-linux-gnu bc bison flex \
  libssl-dev libelf-dev dwarves rsync cpio xz-utils openssl zstd kmod
```

Choose a mode before building. The mode sets the target architecture tree,
kernel configuration and release suffix.

| Mode | Target | Configuration |
| --- | --- | --- |
| `native` | x86-64 | Baseline kernel using `arch/x86_native/` |
| `org` | ARM64 | Baseline kernel using `arch/arm64_org/` |
| `pts` | Both | Core PTS and batched page-table updates |
| `pts_mod` | Both | `pts` plus loadable-module support |
| `pts_bpf` | Both | `pts_mod` plus BPF support |

The scripts manage the `arch/x86` and `arch/arm64` symlinks. Set `JOBS`
to override the build job count. ARM64 uses the `aarch64-linux-gnu-` cross
toolchain by default and accepts a `CROSS_COMPILE` override.

### x86-64

Intel and AMD hosts use the same script and base configuration.

```sh
BUILD_ONLY=1 ./x86_build.sh pts_bpf  # Build the image and modules locally.
./x86_build.sh pts_bpf               # Build and install on the host.
```

| Mode | Default build directory | Release suffix |
| --- | --- | --- |
| `native` | `build_x86_native/` | `-native` |
| `pts` (default) | `build_x86_pts/` | `-pts` |
| `pts_mod` | `build_x86_pts_mod/` | `-pts_mod` |
| `pts_bpf` | `build_x86_bpf/` | `-pts_bpf` |

The script prints the kernel release and image path. The image is at
`arch/x86/boot/bzImage` inside the selected build directory. Set
`X86_BUILD_DIR` to choose another directory. The script reuses an existing
`.config` and reapplies the mode settings before `olddefconfig`. For a new
build directory, it starts from `x86_config_base` or a saved configuration
specified with `X86_CONFIG_SEED`. Both module modes select `CONFIG_PTS_LKM_PGD`.
The default x86 module-isolation profile includes `veth`, `dm_zero`, and
`null_blk`. To include `igb` and `r8169` for the physical NIC workloads, set
`CONFIG_PTS_LKM_NIC_ISOLATION=y` in the saved config before building.

Installation copies the image, configuration, and `System.map` to `/boot`
and installs the matching modules. The script uses supported initramfs and
GRUB tools when they are installed. Select the printed release at boot and
check the PTS options on the running system.

```sh
uname -r
grep '^CONFIG_PTS' "/boot/config-$(uname -r)"
```

### ARM64 on ZCU106

```sh
ARM_BUILD_ARTIFACTS_ONLY=1 ./arm_build.sh pts  # Build and stage modules.
./arm_build.sh all                            # Collect all four builds locally.
./arm_build.sh pts                            # Build and deploy one variant.
```

Each mode prepares `build_arm_<mode>/.config` from `arm_config_base` and
builds `arch/arm64/boot/Image` and the DTBs under its build directory.
Artifact-only mode stages `modules-<release>.tar.gz` under `DIST_DIR`
(default `dist_arm/`). The `all` command collects `image_<mode>`, matching
module archives and `modules-SHA256SUMS` under `ARM_IMAGES_DIR` (default
`~/arm_images`). Check the archives with `sha256sum -c modules-SHA256SUMS`
from that directory.

Set `TFTP_DIR` and `NFS_ROOT` to match your board setup. A regular
deployment places `Image` and `system.dtb` in the TFTP directory and
installs the matching modules in the NFS root. Choose a specific DTB with
`DTB_GLOB` when needed. Configure U-Boot for the TFTP files and NFS root.
After booting, verify that the release matches the installed modules.

```sh
uname -r
zcat /proc/config.gz | grep '^CONFIG_PTS'
test -d "/lib/modules/$(uname -r)"
```

For end-to-end workloads, see the [benchmark guide](../bench/README.md).

## Test and measure

Both x86-64 and ARM64 PTS kernels provide primitive cycle and instruction
scan measurements. ARM64 enables the nodes through `CONFIG_PTS_TEST`.
On a booted ARM64 PTS kernel, run the test interface and a primitive
measurement as root, then inspect the kernel log.

```sh
printf '1\n' | sudo tee /sys/kernel/pts_test/pts_run_test
printf '1000\n' | sudo tee /sys/kernel/pts_test/pts_overhead
sudo dmesg | tail -n 60
```

| Path | Use |
| --- | --- |
| `/sys/kernel/pts_test/pts_overhead` | Write the sample count to measure primitive costs in the kernel log. |
| `tools/pts/overhead-blocks.py` | Collect consecutive blocks of samples and save their statistics. |
| `tools/pts/ptbr-add-samples.py` | Summarize ARM64 PTBR add and free samples from CSV. Read the raw samples from `pts_ptbr_add_samples_csv` and `pts_ptbr_free_samples_csv` after a block run. |
| `/sys/kernel/pts_test/pts_instruction_scan_overhead` | Write the sample count and read the resulting instruction scan CSV. |
| `/sys/kernel/pts_test/pts_page_map_overhead` | Write the sample count and read the page-mapping CSV on x86-64 or ARM64. |
| `tools/pts/ptbr-occupancy-x86.py` | Collect and summarize x86-64 PTBR allocation and release samples by occupancy. Use `--help` for options. |

Run these measurements from this directory on the booted target. On x86-64,
the measurements use a hardware CPU cycle event from the PMU. Use a fresh
output directory for each block collection.

```sh
sudo python3 tools/pts/overhead-blocks.py --samples 1000 --block-size 100 \
  --output-dir pts-blocks
printf '1000\n' | sudo tee /sys/kernel/pts_test/pts_instruction_scan_overhead
sudo cat /sys/kernel/pts_test/pts_instruction_scan_overhead > scan.csv
printf '1000\n' | sudo tee /sys/kernel/pts_test/pts_page_map_overhead
sudo cat /sys/kernel/pts_test/pts_page_map_overhead > page-map.csv
```

On an Intel host with Intel pstate, pass `--check` to
`tools/pts/run-intel-scan-map.sh` to check the CPU frequency settings and
measurement interfaces. Run it with `sudo` and no arguments to collect the
scan and page-mapping samples. For Intel CR3 switch measurements, boot `pts`.
See `tools/pts/retest-cr3-intel.sh --help` for options.

### Optional Intel x86 retention diagnostic

`CONFIG_PTS_RETENTION_TEST` enables the diagnostic only when kernel IBT is off.
Use `trp-retention-x86.py` / `trp-retention-x86.sh`; the original unsuffixed
tools remain ARM64-specific.

### Optional ARM64 retention diagnostic

Use a dedicated ZCU106 board and an existing build with
`CONFIG_PTS_RETENTION_TEST=y`. Compare its linked `vmlinux` with the retained
baseline using `tools/pts/trp-retention-audit.py`. The audit covers the linked
gate code. For a guarded variant, package the same build's module archive
and audit summary with `tools/pts/trp-retention-build.sh --package-only`.
Use `--help` on either tool for paths and options. On the board, boot the
matching diagnostic kernel, verify the package with `sha256sum -c SHA256SUMS`
and run `sh ./trp-retention.sh --help` for the runtime checks.

## Upstream Linux documentation

See the [administrator guide](Documentation/admin-guide/README.rst)
and the [kernel build requirements](Documentation/process/changes.rst).
Build the upstream manuals with `make htmldocs` or `make pdfdocs`.
