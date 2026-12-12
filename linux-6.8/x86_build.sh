#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

BUILD_ONLY="${BUILD_ONLY:-0}"
case "$BUILD_ONLY" in
    0|1) ;;
    *)
        echo "ERROR: BUILD_ONLY must be 0 or 1"
        exit 1
        ;;
esac

# =======================
# Mode: native / pts / pts_mod / pts_bpf
# =======================
usage() {
    cat <<EOF
Usage: $0 [native|pts|pts_mod|pts_bpf]
  BUILD_ONLY=1                 Build without installing.
  X86_BUILD_DIR=DIR             Override the mode's output directory.
  X86_CONFIG_SEED=FILE          Seed a new build directory with a saved config.
  JOBS=N                        Set the number of parallel build jobs.
  PTS_RETENTION_TEST=1           Build the opt-in Intel retention diagnostic.
                                Requires X86_KERNEL_IBT disabled in the config.
Existing .config files in the output directory are reused.
EOF
}

MODE="${1:-pts}"

if [[ "$MODE" == "-h" || "$MODE" == "--help" ]]; then
    usage
    exit 0
elif [[ "$MODE" == "native" ]]; then
    BUILD_DIR="$SCRIPT_DIR/build_x86_native"
    LOCALVERSION="-native"
    TARGET_DIR="x86_native"
elif [[ "$MODE" == "pts" ]]; then
    BUILD_DIR="$SCRIPT_DIR/build_x86_pts"
    LOCALVERSION="-pts"
    TARGET_DIR="x86_pts"
elif [[ "$MODE" == "pts_mod" ]]; then
    BUILD_DIR="$SCRIPT_DIR/build_x86_pts_mod"
    LOCALVERSION="-pts_mod"
    TARGET_DIR="x86_pts"  # Uses the PTS source code
elif [[ "$MODE" == "pts_bpf" ]]; then
    BUILD_DIR="$SCRIPT_DIR/build_x86_bpf"
    LOCALVERSION="-pts_bpf"
    TARGET_DIR="x86_pts"  # Uses the PTS source code
else
    usage >&2
    exit 1
fi
BUILD_DIR="${X86_BUILD_DIR:-$BUILD_DIR}"
X86_SEED_FILE="${X86_CONFIG_SEED:-$SCRIPT_DIR/x86_config_base}"

# Every mode changes the shared arch/x86 symlink, so serialize the complete
# source preparation and build even when distinct output directories are used.
X86_LOCK_DIR="${X86_BUILD_LOCK_DIR:-/tmp/pts-x86-build-${UID}}"
if [[ -e "$X86_LOCK_DIR" && ! -d "$X86_LOCK_DIR" ]]; then
    echo "ERROR: x86 build lock path is not a directory: $X86_LOCK_DIR"
    exit 1
fi
if [[ ! -d "$X86_LOCK_DIR" ]] &&
   ! mkdir -m 0700 -- "$X86_LOCK_DIR" 2>/dev/null &&
   [[ ! -d "$X86_LOCK_DIR" ]]; then
    echo "ERROR: cannot create x86 build lock directory: $X86_LOCK_DIR"
    exit 1
fi
if [[ "$(stat -c '%u' -- "$X86_LOCK_DIR")" != "$UID" ]]; then
    echo "ERROR: x86 build lock directory is not owned by uid $UID: $X86_LOCK_DIR"
    exit 1
fi
chmod 0700 -- "$X86_LOCK_DIR"
exec 8>"$X86_LOCK_DIR/linux-6.8.lock"
if ! flock -n 8; then
    echo "==== Waiting for another x86 build to finish ===="
    flock 8
fi

# =======================
# Switch arch/x86 (SAFE)
# =======================
ARCH_DIR="$SCRIPT_DIR/arch/x86"
ARCH_NATIVE_DIR="$SCRIPT_DIR/arch/x86_native"
ARCH_PTS_DIR="$SCRIPT_DIR/arch/x86_pts"

# Verification
if [[ ! -d "$ARCH_NATIVE_DIR" ]]; then
    echo "ERROR: arch/x86_native does not exist"
    exit 1
fi
if [[ ! -d "$ARCH_PTS_DIR" ]]; then
    echo "ERROR: arch/x86_pts does not exist"
    exit 1
fi

echo "Switching arch/x86 -> $TARGET_DIR (Mode: $MODE)"
rm -f "$ARCH_DIR"
ln -s "$TARGET_DIR" "$ARCH_DIR"

# hard sanity check
if [[ ! -f "$SCRIPT_DIR/arch/x86/Makefile" ]]; then
    echo "FATAL: arch/x86/Makefile not found after switching"
    exit 1
fi

# =======================
# Setup build directory
# =======================
echo "==== Building kernel for x86_64 (mode=$MODE) ===="
mkdir -p "$BUILD_DIR"

# Override with JOBS=<n> when desired.
JOBS="${JOBS:-$(nproc)}"

X86_CONFIG_FILE="$BUILD_DIR/.config"
if [[ -f "$X86_CONFIG_FILE" ]]; then
    echo "Reusing kernel config: $X86_CONFIG_FILE"
else
    if [[ ! -f "$X86_SEED_FILE" || ! -r "$X86_SEED_FILE" ]]; then
        echo "ERROR: x86 config seed is not readable: $X86_SEED_FILE" >&2
        exit 1
    fi
    echo "Seeding kernel config from: $X86_SEED_FILE"
    cp -- "$X86_SEED_FILE" "$X86_CONFIG_FILE"
fi
# =======================
# Config logic per mode
# =======================
enabled=(PREEMPT_NONE PREEMPT_NONE_BUILD)
disabled=(PREEMPT_VOLUNTARY PREEMPT PREEMPT_DYNAMIC)
case "$MODE" in
    native)
        disabled+=(PTS PTS_BATCH PTS_LKM PTS_LKM_PGD PTS_BPF)
        ;;
    pts)
        enabled+=(PTS PTS_BATCH)
        disabled+=(PTS_LKM PTS_LKM_PGD PTS_BPF)
        ;;
    pts_mod)
        enabled+=(PTS PTS_BATCH MODULES PTS_LKM PTS_LKM_PGD)
        disabled+=(PTS_BPF)
        ;;
    pts_bpf)
        enabled+=(PTS PTS_BATCH MODULES PTS_LKM PTS_LKM_PGD BPF_SYSCALL PTS_BPF)
        ;;
esac

config_args=()
for symbol in "${enabled[@]}"; do
    config_args+=(--enable "$symbol")
done
for symbol in "${disabled[@]}"; do
    config_args+=(--disable "$symbol")
done
"$SCRIPT_DIR/scripts/config" --file "$X86_CONFIG_FILE" "${config_args[@]}"

export ARCH=x86_64

# =======================
# Config finalize
# =======================
RETENTION_REQUESTED=0
if [[ "${PTS_RETENTION_TEST:-0}" == 1 ]] ||
   grep -Fxq 'CONFIG_PTS_RETENTION_TEST=y' "$X86_CONFIG_FILE"; then
    RETENTION_REQUESTED=1
    scripts/config --file "$X86_CONFIG_FILE" --enable PTS_RETENTION_TEST
fi
make O="$BUILD_DIR" LOCALVERSION="$LOCALVERSION" olddefconfig
if [[ "$RETENTION_REQUESTED" == 1 ]]; then
    if ! grep -Fxq 'CONFIG_PTS_RETENTION_TEST=y' "$X86_CONFIG_FILE" ||
       grep -Fxq 'CONFIG_X86_KERNEL_IBT=y' "$X86_CONFIG_FILE"; then
        echo "ERROR: retention requires CONFIG_PTS_RETENTION_TEST=y and kernel IBT disabled after olddefconfig" >&2
        exit 1
    fi
fi
for symbol in "${enabled[@]}"; do
    if ! grep -Fxq "CONFIG_${symbol}=y" "$X86_CONFIG_FILE"; then
        echo "ERROR: CONFIG_${symbol} did not enable in mode $MODE" >&2
        exit 1
    fi
done
for symbol in "${disabled[@]}"; do
    if grep -Eq "^CONFIG_${symbol}=[ym]$" "$X86_CONFIG_FILE"; then
        echo "ERROR: CONFIG_${symbol} is enabled in mode $MODE" >&2
        exit 1
    fi
done

# =======================
# Build
# =======================
echo "Building kernel image and modules..."
make -j"$JOBS" \
     O="$BUILD_DIR" \
     LOCALVERSION="$LOCALVERSION" \
     bzImage modules

# =======================
# Resolve outputs
# =======================
if [[ "$RETENTION_REQUESTED" == 1 ]]; then
    "${HOSTCC:-cc}" -O2 -Wall -Wextra -Werror \
        tools/pts/trp-huge-far-branch-x86.c -o "$BUILD_DIR/trp-huge-far-branch-x86"
fi
KREL="$(make -s O="$BUILD_DIR" LOCALVERSION="$LOCALVERSION" kernelrelease)"
KIMG_SRC="$BUILD_DIR/arch/x86/boot/bzImage"

if [[ ! -f "$KIMG_SRC" ]]; then
  echo "ERROR: bzImage not found: $KIMG_SRC"
  exit 1
fi

echo "KREL=$KREL"
echo "Image=$KIMG_SRC"

if [[ "$BUILD_ONLY" == 1 ]]; then
  echo "==== BUILD COMPLETE (installation skipped) ===="
  echo "Kernel image: $KIMG_SRC"
  echo "Modules were built in: $BUILD_DIR"
  exit 0
fi

# =======================
# Install kernel
# =======================
echo "Installing kernel to /boot..."
sudo install -m 0644 "$KIMG_SRC" "/boot/vmlinuz-${KREL}"
sudo install -m 0644 "$BUILD_DIR/System.map" "/boot/System.map-${KREL}"
sudo install -m 0644 "$BUILD_DIR/.config" "/boot/config-${KREL}"

# =======================
# Install modules
# =======================
echo "Installing modules..."
sudo make O="$BUILD_DIR" LOCALVERSION="$LOCALVERSION" modules_install
sudo depmod "$KREL"

# =======================
# Initramfs
# =======================
echo "Generating initramfs..."
if command -v update-initramfs &> /dev/null; then
  sudo update-initramfs -c -k "$KREL"
elif command -v dracut &> /dev/null; then
  sudo dracut --force "/boot/initramfs-${KREL}.img" "$KREL"
elif command -v mkinitcpio &> /dev/null; then
  sudo mkinitcpio -k "$KREL" -g "/boot/initramfs-${KREL}.img"
else
  echo "WARNING: No initramfs generator found"
fi

# =======================
# Bootloader
# =======================
echo "Updating bootloader..."
if command -v update-grub &> /dev/null; then
  sudo update-grub
elif command -v grub2-mkconfig &> /dev/null; then
  sudo grub2-mkconfig -o /boot/grub2/grub.cfg
elif command -v grub-mkconfig &> /dev/null; then
  sudo grub-mkconfig -o /boot/grub/grub.cfg
else
  echo "WARNING: Bootloader not updated automatically"
fi

sync

echo "==== DONE ===="
echo "Kernel installed:"
echo "  /boot/vmlinuz-${KREL}"
echo "  /boot/System.map-${KREL}"
echo "  /boot/config-${KREL}"
echo "Modules:"
echo "  /lib/modules/${KREL}/"
echo ""
echo "Reboot and select '${KREL}' from GRUB menu" 
