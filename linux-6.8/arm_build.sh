#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# =======================
# Paths (override with environment variables if needed)
# =======================
DIST_DIR="${DIST_DIR:-$SCRIPT_DIR/dist_arm}"
ARM_EMUL_DIR="${ARM_EMUL_DIR:-${HOME}/arm_emul}"
ARM_IMAGES_DIR="${ARM_IMAGES_DIR:-${HOME}/arm_images}"

TFTP_DIR="${TFTP_DIR:-/srv/tftp/zcu106}"
NFS_ROOT="${NFS_ROOT:-/srv/nfs/zcu106-rootfs}"
TFTP_MODULE_DIR_NAME="${TFTP_MODULE_DIR_NAME:-modules}"

# DTB selection
DTB_GLOB="${DTB_GLOB:-zynqmp-zcu106-*.dtb}"
JOBS="${JOBS:-$(($(nproc) * 2))}"
# =======================

# =======================
# Modes and config helpers
# =======================
BUILD_MODES=(org pts pts_mod pts_bpf)
SD_KERNEL_BASE_RELEASE="6.8.0"

usage() {
  cat <<EOF
Usage: $0 [org|pts|pts_mod|pts_bpf|all]
       $0 clean [org|pts|pts_mod|pts_bpf|all]

Modes:
  org          baseline arm64 tree, all PTS options disabled
  pts          PTS core + batch support
  pts_mod      pts + loadable-module isolation
  pts_bpf      pts_mod + BPF-program isolation
               single-mode builds also publish that mode's Image and module
               archive under ~/arm_images before TFTP/NFS deployment
  all          build all four modes, then publish kernels and module archives
               under ~/arm_images (without QEMU/TFTP/NFS deployment)
EOF
}

valid_config() {
  local config_path="$1"

  [[ -s "$config_path" ]] && grep -q '^CONFIG_' "$config_path"
}

valid_mode() {
  case "$1" in
    org|pts|pts_mod|pts_bpf)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

clean_build_dir() {
  local clean_mode="$1"
  local clean_build_dir="$SCRIPT_DIR/build_arm_${clean_mode}"

  echo "==== Cleaning build directory: $clean_build_dir ===="
  rm -rf -- "$clean_build_dir"
}

acquire_arm_build_lock() {
  local lock_dir
  local lock_file
  local lock_owner

  # The parent `all` process keeps this lock while its child mode builds run.
  if [[ "${ARM_BUILD_LOCK_HELD:-0}" == 1 ]]; then
    return
  fi
  if ! command -v flock >/dev/null 2>&1; then
    echo "ERROR: flock is required to serialize ARM builds"
    exit 1
  fi

  lock_dir="${ARM_BUILD_LOCK_DIR:-/tmp/pts-arm-build-${UID}}"
  if [[ -e "$lock_dir" && ! -d "$lock_dir" ]]; then
    echo "ERROR: ARM build lock path is not a directory: $lock_dir"
    exit 1
  fi
  if [[ ! -d "$lock_dir" ]] &&
     ! mkdir -m 0700 -- "$lock_dir" 2>/dev/null &&
     [[ ! -d "$lock_dir" ]]; then
    echo "ERROR: cannot create ARM build lock directory: $lock_dir"
    exit 1
  fi
  lock_owner="$(stat -c '%u' -- "$lock_dir")"
  if [[ "$lock_owner" != "$UID" ]]; then
    echo "ERROR: ARM build lock directory is not owned by uid $UID: $lock_dir"
    exit 1
  fi
  chmod 0700 -- "$lock_dir"

  lock_file="${ARM_BUILD_LOCK_FILE:-$lock_dir/linux-6.8.lock}"
  exec {ARM_BUILD_LOCK_FD}> "$lock_file"
  if ! flock -n "$ARM_BUILD_LOCK_FD"; then
    echo "==== Waiting for another ARM build to finish ===="
    flock "$ARM_BUILD_LOCK_FD"
  fi
  export ARM_BUILD_LOCK_HELD=1
}

build_all_modes() {
  local build_mode
  local stage_dir
  local mode_dist_dir
  local kernel_release
  local expected_kernel_release
  local image_source
  local image_destination
  local image_temporary
  local module_name
  local module_source
  local module_destination
  local module_temporary
  local module_sha256
  local manifest_destination
  local manifest_temporary
  local artifact_index
  local -a temporary_artifacts=()
  local -a artifact_destinations=()

  stage_dir="$(mktemp -d /tmp/pts-arm-build-all.XXXXXX)"

  cleanup_all_mode_artifacts() {
    if ((${#temporary_artifacts[@]})); then
      rm -f -- "${temporary_artifacts[@]}" 2>/dev/null || true
    fi
    if [[ -n "${manifest_temporary:-}" ]]; then
      rm -f -- "$manifest_temporary" 2>/dev/null || true
    fi
    case "$stage_dir" in
      /tmp/pts-arm-build-all.*)
        rm -rf -- "$stage_dir" 2>/dev/null || true
        ;;
    esac
  }
  trap cleanup_all_mode_artifacts EXIT

  echo "==== Building all arm64 kernel modes: ${BUILD_MODES[*]} ===="
  for build_mode in "${BUILD_MODES[@]}"; do
    mode_dist_dir="$stage_dir/dist_${build_mode}"
    ARM_BUILD_ARTIFACTS_ONLY=1 DIST_DIR="$mode_dist_dir" \
      "$SCRIPT_DIR/arm_build.sh" "$build_mode"
  done

  if [[ -e "$ARM_IMAGES_DIR" && ! -d "$ARM_IMAGES_DIR" ]]; then
    echo "ERROR: ARM_IMAGES_DIR exists and is not a directory: $ARM_IMAGES_DIR"
    exit 1
  fi
  mkdir -p "$ARM_IMAGES_DIR"

  manifest_destination="$ARM_IMAGES_DIR/modules-SHA256SUMS"
  manifest_temporary="$(
    mktemp "$ARM_IMAGES_DIR/.modules-SHA256SUMS.tmp.XXXXXX"
  )"
  chmod 0644 -- "$manifest_temporary"
  : > "$manifest_temporary"

  # Stage every output before publishing any of them. This prevents a failed
  # build or missing artifact from leaving a partially refreshed SD file set.
  for build_mode in "${BUILD_MODES[@]}"; do
    kernel_release="$(
      ARCH=arm64 make -s O="$SCRIPT_DIR/build_arm_${build_mode}" \
        LOCALVERSION="-${build_mode}" kernelrelease
    )"
    expected_kernel_release="${SD_KERNEL_BASE_RELEASE}-${build_mode}"
    if [[ "$kernel_release" != "$expected_kernel_release" ]]; then
      echo "ERROR: mode '$build_mode' produced kernel release '$kernel_release'"
      echo "       SD boot/install files currently require '$expected_kernel_release'"
      exit 1
    fi

    image_source="$SCRIPT_DIR/build_arm_${build_mode}/arch/arm64/boot/Image"
    image_destination="$ARM_IMAGES_DIR/image_${build_mode}"
    module_name="modules-${kernel_release}.tar.gz"
    module_source="$stage_dir/dist_${build_mode}/${module_name}"
    module_destination="$ARM_IMAGES_DIR/${module_name}"

    if [[ ! -f "$image_source" ]]; then
      echo "ERROR: built Image not found for mode '$build_mode': $image_source"
      exit 1
    fi
    if [[ ! -f "$module_source" ]]; then
      echo "ERROR: module archive not found for mode '$build_mode': $module_source"
      exit 1
    fi

    image_temporary="$(
      mktemp "$ARM_IMAGES_DIR/.image_${build_mode}.tmp.XXXXXX"
    )"
    module_temporary="$(
      mktemp "$ARM_IMAGES_DIR/.${module_name}.tmp.XXXXXX"
    )"
    temporary_artifacts+=("$image_temporary" "$module_temporary")
    artifact_destinations+=("$image_destination" "$module_destination")
    install -m 0644 -- "$image_source" "$image_temporary"
    cmp -- "$image_source" "$image_temporary"
    install -m 0644 -- "$module_source" "$module_temporary"
    cmp -- "$module_source" "$module_temporary"

    module_sha256="$(sha256sum -- "$module_source")"
    module_sha256="${module_sha256%% *}"
    printf '%s  %s\n' "$module_sha256" "$module_name" \
      >> "$manifest_temporary"
  done

  # Publish the checksum manifest last so it never validates a partially
  # updated set of module archives.
  temporary_artifacts+=("$manifest_temporary")
  artifact_destinations+=("$manifest_destination")
  for artifact_index in "${!artifact_destinations[@]}"; do
    mv -fT -- "${temporary_artifacts[$artifact_index]}" \
      "${artifact_destinations[$artifact_index]}"
  done

  temporary_artifacts=()
  trap - EXIT
  rm -rf -- "$stage_dir"

  echo "==== ALL BUILDS DONE ===="
  echo "Published SD kernel/module artifacts:"
  for image_destination in "${artifact_destinations[@]}"; do
    echo "  $image_destination"
  done
}

publish_single_mode_artifacts() (
  local publish_mode="$1"
  local kernel_release="$2"
  local image_source="$3"
  local module_source="$4"
  local image_destination
  local image_temporary
  local module_name
  local module_destination
  local module_temporary
  local manifest_destination
  local manifest_temporary
  local candidate_mode
  local candidate_release
  local candidate_name
  local candidate_path
  local candidate_sha256

  if [[ -e "$ARM_IMAGES_DIR" && ! -d "$ARM_IMAGES_DIR" ]]; then
    echo "ERROR: ARM_IMAGES_DIR exists and is not a directory: $ARM_IMAGES_DIR"
    exit 1
  fi
  mkdir -p "$ARM_IMAGES_DIR"

  image_destination="$ARM_IMAGES_DIR/image_${publish_mode}"
  module_name="modules-${kernel_release}.tar.gz"
  module_destination="$ARM_IMAGES_DIR/${module_name}"
  manifest_destination="$ARM_IMAGES_DIR/modules-SHA256SUMS"
  image_temporary="$(
    mktemp "$ARM_IMAGES_DIR/.image_${publish_mode}.tmp.XXXXXX"
  )"
  module_temporary="$(
    mktemp "$ARM_IMAGES_DIR/.${module_name}.tmp.XXXXXX"
  )"
  manifest_temporary="$(
    mktemp "$ARM_IMAGES_DIR/.modules-SHA256SUMS.tmp.XXXXXX"
  )"

  cleanup_single_mode_artifacts() {
    rm -f -- "$image_temporary" "$module_temporary" \
      "$manifest_temporary" 2>/dev/null || true
  }
  trap cleanup_single_mode_artifacts EXIT

  install -m 0644 -- "$image_source" "$image_temporary"
  cmp -- "$image_source" "$image_temporary"
  install -m 0644 -- "$module_source" "$module_temporary"
  cmp -- "$module_source" "$module_temporary"

  : > "$manifest_temporary"
  chmod 0644 -- "$manifest_temporary"
  for candidate_mode in "${BUILD_MODES[@]}"; do
    candidate_release="${SD_KERNEL_BASE_RELEASE}-${candidate_mode}"
    candidate_name="modules-${candidate_release}.tar.gz"
    if [[ "$candidate_mode" == "$publish_mode" ]]; then
      candidate_path="$module_temporary"
    else
      candidate_path="$ARM_IMAGES_DIR/$candidate_name"
    fi
    if [[ ! -f "$candidate_path" ]]; then
      continue
    fi
    candidate_sha256="$(sha256sum -- "$candidate_path")"
    candidate_sha256="${candidate_sha256%% *}"
    printf '%s  %s\n' "$candidate_sha256" "$candidate_name" \
      >> "$manifest_temporary"
  done

  mv -fT -- "$image_temporary" "$image_destination"
  mv -fT -- "$module_temporary" "$module_destination"
  mv -fT -- "$manifest_temporary" "$manifest_destination"
  trap - EXIT

  echo "Published selected SD kernel/module artifacts:"
  echo "  $image_destination"
  echo "  $module_destination"
  echo "  $manifest_destination"
)

config_state() {
  "$CONFIG_TOOL" --file "$BUILD_DIR/.config" --state "$1"
}

require_config_state() {
  local symbol="$1"
  local expected="$2"
  local actual

  actual="$(config_state "$symbol")"
  if [[ "$actual" != "$expected" ]]; then
    echo "ERROR: CONFIG_${symbol} resolved to '$actual' (expected '$expected')"
    exit 1
  fi
}

require_config_disabled() {
  local symbol="$1"
  local actual

  actual="$(config_state "$symbol")"
  if [[ "$actual" != "n" && "$actual" != "undef" ]]; then
    echo "ERROR: CONFIG_${symbol} resolved to '$actual' (expected disabled)"
    exit 1
  fi
}

apply_managed_config() {
  # Start from a known PTS state so settings cannot leak between modes.
  "$CONFIG_TOOL" --file "$BUILD_DIR/.config" \
    --disable PTS \
    --disable PTS_BATCH \
    --disable PTS_LKM \
    --disable PTS_BPF \
    --disable PTS_TEST \
    --disable PTS_DMA_PROTECTION \
    --disable PTS_RETENTION_TEST

  case "$MODE" in
    org)
      ;;
    pts)
      "$CONFIG_TOOL" --file "$BUILD_DIR/.config" \
        --enable PTS \
        --enable PTS_BATCH \
        --enable PTS_TEST \
        --enable PTS_DMA_PROTECTION
      ;;
    pts_mod)
      "$CONFIG_TOOL" --file "$BUILD_DIR/.config" \
        --enable PTS \
        --enable PTS_BATCH \
        --enable PTS_LKM \
        --enable PTS_TEST \
        --enable PTS_DMA_PROTECTION
      ;;
    pts_bpf)
      "$CONFIG_TOOL" --file "$BUILD_DIR/.config" \
        --enable PTS \
        --enable PTS_BATCH \
        --enable PTS_LKM \
        --enable PTS_BPF \
        --enable PTS_TEST \
        --enable PTS_DMA_PROTECTION \
        --enable BPF_SYSCALL \
        --enable BPF_JIT
      ;;
  esac

  if [[ "${PTS_RETENTION_TEST:-0}" == 1 && "$MODE" != org ]]; then
    # EL2 KVM invalidations are outside the host EL1 broadcast-TLBI guard.
    # The default HTTP boot loads Image/DTB without installing matching modules;
    # keep the ZCU106 Ethernet controller available before userspace setup.
    "$CONFIG_TOOL" --file "$BUILD_DIR/.config" \
      --enable PTS_RETENTION_TEST \
      --disable KVM \
      --disable PTDUMP_DEBUGFS \
      --enable MACB
  fi

  # Keep benchmark kernels comparable with x86_build.sh.
  "$CONFIG_TOOL" --file "$BUILD_DIR/.config" \
    --enable PREEMPT_NONE_BUILD \
    --enable PREEMPT_NONE \
    --disable PREEMPT_VOLUNTARY \
    --disable PREEMPT \
    --disable PREEMPT_RT \
    --disable PREEMPT_DYNAMIC

  # The mode suffix is supplied on the make command line; clear any suffix
  # inherited from the base config so releases cannot collide.
  "$CONFIG_TOOL" --file "$BUILD_DIR/.config" \
    --set-str LOCALVERSION "" \
    --disable LOCALVERSION_AUTO
}

verify_managed_config() {
  require_config_state ARM64 y
  if [[ "${PTS_RETENTION_TEST:-0}" == 1 && "$MODE" != org ]]; then
    require_config_state PTS_RETENTION_TEST y
    require_config_disabled KVM
    require_config_disabled PTDUMP_DEBUGFS
    require_config_state MACB y
  else
    require_config_disabled PTS_RETENTION_TEST
  fi
  require_config_state PREEMPT_NONE y
  require_config_state PREEMPT_NONE_BUILD y
  # All modes inherit these module settings from the ARM base config.
  require_config_state MODULES y
  require_config_state MODULE_UNLOAD y
  require_config_state BLK_DEV_NULL_BLK m
  require_config_state BLK_DEV_DM y
  require_config_state DM_ZERO m
  require_config_state VETH m
  if [[ "${PTS_RETENTION_TEST:-0}" == 1 && "$MODE" != org ]]; then
    require_config_state PHYLINK y
  else
    require_config_state MACB m
    require_config_state PHYLINK m
  fi

  case "$MODE" in
    org)
      require_config_disabled PTS
      require_config_disabled PTS_BATCH
      require_config_disabled PTS_LKM
      require_config_disabled PTS_BPF
      require_config_disabled PTS_DMA_PROTECTION
      ;;
    pts)
      require_config_state PTS y
      require_config_state PTS_BATCH y
      require_config_disabled PTS_LKM
      require_config_disabled PTS_BPF
      require_config_state PTS_TEST y
      require_config_state ARCH_HAS_PTS_DMA_MONITOR y
      require_config_state ARM_SMMU y
      require_config_state IOMMU_DMA y
      require_config_state PTS_DMA_PROTECTION y
      ;;
    pts_mod)
      require_config_state PTS y
      require_config_state PTS_BATCH y
      require_config_state PTS_LKM y
      require_config_disabled PTS_BPF
      require_config_state PTS_TEST y
      require_config_state ARCH_HAS_PTS_DMA_MONITOR y
      require_config_state ARM_SMMU y
      require_config_state IOMMU_DMA y
      require_config_state PTS_DMA_PROTECTION y
      ;;
    pts_bpf)
      require_config_state PTS y
      require_config_state PTS_BATCH y
      require_config_state PTS_LKM y
      require_config_state PTS_BPF y
      require_config_state PTS_TEST y
      require_config_state ARCH_HAS_PTS_DMA_MONITOR y
      require_config_state ARM_SMMU y
      require_config_state IOMMU_DMA y
      require_config_state PTS_DMA_PROTECTION y
      require_config_state BPF_SYSCALL y
      require_config_state BPF_JIT y
      ;;
  esac
}

MODE_INPUT="${1:-pts}"
ARCH_LINK="$SCRIPT_DIR/arch/arm64"
acquire_arm_build_lock

if [[ "$MODE_INPUT" == "clean" ]]; then
  CLEAN_TARGET="${2:-pts}"

  case "$CLEAN_TARGET" in
    org|pts|pts_mod|pts_bpf)
      clean_build_dir "$CLEAN_TARGET"
      ;;
    all)
      for clean_mode in "${BUILD_MODES[@]}"; do
        clean_build_dir "$clean_mode"
      done
      ;;
    *)
      usage
      exit 2
      ;;
  esac

  echo "==== CLEAN DONE ===="
  exit 0
fi

if [[ "$MODE_INPUT" == "all" ]]; then
  build_all_modes
  exit 0
fi

if ! valid_mode "$MODE_INPUT"; then
  usage
  exit 2
fi

MODE="$MODE_INPUT"
BUILD_DIR="$SCRIPT_DIR/build_arm_${MODE}"
LOCALVERSION="-${MODE}"
ARM_BUILD_ARTIFACTS_ONLY="${ARM_BUILD_ARTIFACTS_ONLY:-0}"
case "$ARM_BUILD_ARTIFACTS_ONLY" in
  0|1)
    ;;
  *)
    echo "ERROR: ARM_BUILD_ARTIFACTS_ONLY must be 0 or 1"
    exit 2
    ;;
esac

if [[ "$MODE" == "org" ]]; then
  ARCH_BASENAME="arm64_org"
else
  ARCH_BASENAME="arm64_pts"
fi

CUR_BASENAME=""
if [[ -e "$ARCH_LINK" || -L "$ARCH_LINK" ]]; then
  CUR_BASENAME="$(basename "$(readlink -f "$ARCH_LINK")" || true)"
fi

if [[ "$CUR_BASENAME" != "$ARCH_BASENAME" ]]; then
  echo "Switching arch/arm64 -> $ARCH_BASENAME (was: ${CUR_BASENAME:-none})"
  if [[ -e "$ARCH_LINK" && ! -L "$ARCH_LINK" ]]; then
    echo "ERROR: $ARCH_LINK exists and is not a symlink"
    exit 1
  fi
  ln -sfn "$ARCH_BASENAME" "$ARCH_LINK"
fi
# =======================

# =======================
# Seed and finalize config
# =======================
echo "==== Building arm64 kernel (mode=$MODE, LOCALVERSION=$LOCALVERSION) ===="
mkdir -p "$BUILD_DIR" "$DIST_DIR"
if [[ "$ARM_BUILD_ARTIFACTS_ONLY" == 0 ]]; then
  mkdir -p "$ARM_EMUL_DIR"
fi

export ARCH=arm64
export CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}"

CONFIG_SEED="$SCRIPT_DIR/arm_config_base"
CONFIG_TOOL="$SCRIPT_DIR/scripts/config"

if ! valid_config "$CONFIG_SEED"; then
  echo "ERROR: no valid ARM base config found at $CONFIG_SEED"
  exit 1
fi

echo "Using common base config: $CONFIG_SEED"
cp -a "$CONFIG_SEED" "$BUILD_DIR/.config"

apply_managed_config
make -s O="$BUILD_DIR" LOCALVERSION="$LOCALVERSION" olddefconfig
verify_managed_config

# =======================
# 1) Build
# =======================
make -j"$JOBS" O="$BUILD_DIR" LOCALVERSION="$LOCALVERSION" Image modules dtbs

for required_module in \
  "$BUILD_DIR/drivers/block/null_blk/null_blk.ko" \
  "$BUILD_DIR/drivers/md/dm-zero.ko" \
  "$BUILD_DIR/drivers/net/veth.ko" \
  "$BUILD_DIR/drivers/net/phy/phylink.ko" \
  "$BUILD_DIR/drivers/net/ethernet/cadence/macb.ko"; do
  if [[ ! -f "$required_module" ]]; then
    echo "ERROR: required ARM module was not built: $required_module"
    exit 1
  fi
done

# =======================
# 2) Resolve outputs
# =======================
KREL="$(make -s O="$BUILD_DIR" LOCALVERSION="$LOCALVERSION" kernelrelease)"
KIMG_SRC="$BUILD_DIR/arch/arm64/boot/Image"
DTB_DIR="$BUILD_DIR/arch/arm64/boot/dts"
DTB_SRC="$(find "$DTB_DIR" -type f -name "$DTB_GLOB" | head -n 1 || true)"

if [[ ! -f "$KIMG_SRC" ]]; then
  echo "ERROR: Image not found: $KIMG_SRC"
  exit 1
fi
if [[ -z "$DTB_SRC" || ! -f "$DTB_SRC" ]]; then
  echo "ERROR: DTB not found. Tried glob '$DTB_GLOB' under $DTB_DIR"
  echo "Hint: set DTB_GLOB to exact file name, e.g."
  echo "  DTB_GLOB=zynqmp-zcu106-revA.dtb $0 $MODE"
  exit 1
fi

echo "KREL=$KREL"
echo "Image=$KIMG_SRC"
echo "DTB=$DTB_SRC"

# =======================
# 3) Build & stage modules tarball
# =======================
MODROOT="$BUILD_DIR/modroot"
rm -rf "$MODROOT"
mkdir -p "$MODROOT"

make O="$BUILD_DIR" LOCALVERSION="$LOCALVERSION" INSTALL_MOD_PATH="$MODROOT" modules_install
MODULES_TARBALL="$DIST_DIR/modules-${KREL}.tar.gz"
LATEST_MODULES_TARBALL="$DIST_DIR/modules-latest.tar.gz"
rm -f "$MODULES_TARBALL" "$LATEST_MODULES_TARBALL"
tar --exclude="lib/modules/${KREL}/build" \
  -C "$MODROOT" -czf "$MODULES_TARBALL" "lib/modules/${KREL}"
cp -f "$MODULES_TARBALL" "$LATEST_MODULES_TARBALL"

# Re-check the effective ARM64 mediation condition immediately before
# artifacts leave BUILD_DIR.
if [[ "$MODE" == "pts_mod" || "$MODE" == "pts_bpf" ]]; then
  require_config_state ARM64 y
  require_config_state PTS_LKM y
fi

if [[ "$ARM_BUILD_ARTIFACTS_ONLY" == 1 ]]; then
  echo "==== BUILD ARTIFACTS READY (deployment skipped) ===="
  echo "  $KIMG_SRC"
  echo "  $MODULES_TARBALL"
  exit 0
fi

# A direct single-mode build is also a publish operation for that mode.  The
# all-mode children use ARM_BUILD_ARTIFACTS_ONLY=1 and remain unpublished until
# every mode has built successfully in build_all_modes().
publish_single_mode_artifacts "$MODE" "$KREL" "$KIMG_SRC" \
  "$MODULES_TARBALL"

# =======================
# 4) QEMU artifacts (arm_emul_dir)
# =======================
ARM_EMUL_IMAGE="$ARM_EMUL_DIR/Image"
MODE_IMAGE="$ARM_EMUL_DIR/Image_${MODE}"

cp "$KIMG_SRC" "$ARM_EMUL_IMAGE"
cp "$KIMG_SRC" "$MODE_IMAGE"
cp "$DTB_SRC" "$ARM_EMUL_DIR/zcu106.dtb"
cp "$BUILD_DIR/System.map" "$ARM_EMUL_DIR/System.map" 2>/dev/null || true
cp "$BUILD_DIR/.config" "$ARM_EMUL_DIR/config-${MODE}" 2>/dev/null || true

# =======================
# 5) Deploy to TFTP (board netboot)
# =======================
sudo mkdir -p "$TFTP_DIR"
sudo mkdir -p "$TFTP_DIR/$TFTP_MODULE_DIR_NAME"

# Install each public file under a same-directory temporary name, then rename
# it into place so readers never observe a partially copied artifact.
TFTP_TMP_FILES=()
cleanup_tftp_tmp_files() {
  if ((${#TFTP_TMP_FILES[@]})); then
    sudo rm -f -- "${TFTP_TMP_FILES[@]}" 2>/dev/null || true
  fi
}
atomic_tftp_install() {
  local source="$1"
  local destination="$2"
  local temporary="${destination}.tmp.${MODE}.$$"

  TFTP_TMP_FILES+=("$temporary")
  sudo install -m 0644 -- "$source" "$temporary"
  sudo mv -fT -- "$temporary" "$destination"
}
trap cleanup_tftp_tmp_files EXIT

atomic_tftp_install "$KIMG_SRC" "${TFTP_DIR}/Image-${KREL}"
atomic_tftp_install "$DTB_SRC" "${TFTP_DIR}/system-${KREL}.dtb"
atomic_tftp_install "$KIMG_SRC" "${TFTP_DIR}/Image"
atomic_tftp_install "$DTB_SRC" "${TFTP_DIR}/system.dtb"
atomic_tftp_install "$MODULES_TARBALL" "${TFTP_DIR}/modules-${KREL}.tar.gz"
atomic_tftp_install "$LATEST_MODULES_TARBALL" "${TFTP_DIR}/modules-latest.tar.gz"
sudo rm -rf "${TFTP_DIR}/${TFTP_MODULE_DIR_NAME}/${KREL}" "${TFTP_DIR}/${TFTP_MODULE_DIR_NAME}/latest"
sudo mkdir -p "${TFTP_DIR}/${TFTP_MODULE_DIR_NAME}/${KREL}" "${TFTP_DIR}/${TFTP_MODULE_DIR_NAME}/latest"
sudo cp -a "$MODROOT/lib/modules/${KREL}/." "${TFTP_DIR}/${TFTP_MODULE_DIR_NAME}/${KREL}/"
sudo cp -a "$MODROOT/lib/modules/${KREL}/." "${TFTP_DIR}/${TFTP_MODULE_DIR_NAME}/latest/"

# =======================
# 6) Install modules into NFS rootfs
# =======================
sudo mkdir -p "$NFS_ROOT"
sudo rm -rf "$NFS_ROOT/lib/modules/${KREL}"
sudo tar -C "$NFS_ROOT" -xzf "$MODULES_TARBALL" "lib/modules/${KREL}"

# Ensure modprobe works: generate modules.dep/etc inside that root
sudo depmod -b "$NFS_ROOT" "$KREL"

sync
TFTP_TMP_FILES=()
trap - EXIT

echo "==== DONE ===="
echo "QEMU:"
echo "  $ARM_EMUL_IMAGE"
echo "  $ARM_EMUL_DIR/zcu106.dtb"
echo "Board (TFTP):"
echo "  $TFTP_DIR/Image -> Image-${KREL}"
echo "  $TFTP_DIR/system.dtb -> system-${KREL}.dtb"
echo "  $TFTP_DIR/modules-latest.tar.gz -> modules-${KREL}.tar.gz"
echo "  $TFTP_DIR/$TFTP_MODULE_DIR_NAME/latest/ -> $TFTP_MODULE_DIR_NAME/${KREL}/"
echo "Board (NFS rootfs modules):"
echo "  $NFS_ROOT/lib/modules/${KREL}/"
echo "Modules tarball:"
echo "  $MODULES_TARBALL"
