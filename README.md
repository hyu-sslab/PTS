# PTS Artifact

PTS is a page-table-based kernel-extension isolation mechanism for Linux 6.8.
The artifact includes kernel changes and build scripts for x86-64 and ARM64,
x86-64 primitive and eBPF runners, and a workload suite for the Xilinx
ZCU106 ARM64 board.

## Repository layout

```text
.
├── linux-6.8/            # Modified Linux kernel and build tools
│   ├── arch/x86_pts/     # x86-64 PTS implementation
│   ├── arch/arm64_pts/   # ARM64 PTS implementation
│   ├── arch/x86_native/  # x86-64 baseline
│   ├── arch/arm64_org/   # ARM64 baseline
│   ├── x86_build.sh      # Build and install x86-64 kernels
│   ├── arm_build.sh      # Cross-build and deploy ZCU106 kernels
│   ├── x86_config_base   # Starting configuration for x86-64
│   ├── arm_config_base   # Starting configuration for ARM64
│   └── tools/pts/        # Kernel tests and measurement tools
├── bench/                # x86-64 and ZCU106 runners, checks, and archive tools
└── LICENSES.md           # Licensing and external material
```

## Basic workflow

1. Build and boot the variant for your target. Use `x86_build.sh` on Intel or
   AMD x86-64 hosts or `arm_build.sh` for the ZCU106 board. Check the booted
   release with `uname -r`. [Kernel build and boot guide](linux-6.8/README.md)
2. Choose the measurements for your target.
   - **x86-64.** Use a PTS kernel for primitive measurements. Boot `native`
     and `pts_bpf` in turn for eBPF comparisons. [x86-64 benchmark guide](bench/README.md#x86-64)
   - **ZCU106 board.** Run `./prepare.sh` from `bench/`. Boot each matching
     kernel and run `sudo ./run-kernel.sh <variant>`. Use `--dry-run` to
     preview the workloads. [Board benchmark guide](bench/README.md#set-up-the-board)
3. For the ZCU106 suite, check results with `./matrix-status.py` and save them
   with `./archive-results.sh` from `bench/`. [Results and archiving](bench/README.md#check-and-save-results)

## Licensing and external material

See [LICENSES.md](LICENSES.md) for the Linux kernel, benchmark tools,
third-party dependencies, and SPEC CPU2017 terms.
