#!/usr/bin/env bash
# Copy proprietary blobs from KL8/work/ into the device tree.
# Verifies against manifests/*.sha256. Does not execute any stock binary.
#
# Usage: KL8_WORK_DIR=/path/to/KL8/work ./scripts/copy-blobs.sh
#        ./scripts/copy-blobs.sh /path/to/KL8/work
#   KL8_WORK_DIR must be supplied by the environment or as the first argument.

set -euo pipefail

KL8_WORK_DIR="${KL8_WORK_DIR:-${1:-}}"
if [[ -z "${KL8_WORK_DIR}" ]]; then
    echo "ERROR: set KL8_WORK_DIR or pass the KL8 work directory as the first argument" >&2
    exit 1
fi
if [[ ! -d "${KL8_WORK_DIR}" ]]; then
    echo "ERROR: KL8_WORK_DIR is not a directory: ${KL8_WORK_DIR}" >&2
    exit 1
fi
DEVICE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "=== KL8 blob copy ==="
echo "Source: ${KL8_WORK_DIR}"
echo "Dest:   ${DEVICE_DIR}"

# --- Kernel modules ---
echo "--- Copying kernel modules (213 .ko) ---"
MODULE_SRC="${KL8_WORK_DIR}/vendor_boot_0/lib/modules"
MODULE_DST="${DEVICE_DIR}/recovery/root/lib/modules"
mkdir -p "${MODULE_DST}"

copied=0
while read -r sha256 size fname; do
    src="${MODULE_SRC}/${fname}"
    dst="${MODULE_DST}/${fname}"
    if [[ ! -f "${src}" ]]; then
        echo "ERROR: missing source ${src}" >&2
        exit 1
    fi
    # Verify size
    actual_size=$(stat -c%s "${src}")
    if [[ "${actual_size}" -ne "${size}" ]]; then
        echo "ERROR: size mismatch ${fname}: expected ${size}, got ${actual_size}" >&2
        exit 1
    fi
    # Verify sha256
    actual_sha=$(sha256sum "${src}" | awk '{print $1}')
    if [[ "${actual_sha}" != "${sha256}" ]]; then
        echo "ERROR: sha256 mismatch ${fname}: expected ${sha256}, got ${actual_sha}" >&2
        exit 1
    fi
    cp "${src}" "${dst}"
    copied=$((copied + 1))
done < "${DEVICE_DIR}/manifests/modules.sha256"
echo "Copied ${copied} kernel modules."

# Verify vermagic matches stock KL8 (5.15.189-android13-8-g8681fab10d16-dirty)
echo "--- Verifying vermagic ---"
for f in "${MODULE_DST}"/*.ko; do
    vm=$(modinfo -F vermagic "${f}" 2>/dev/null || echo "ERROR")
    if [[ "${vm}" != "5.15.189-android13-8-g8681fab10d16-dirty SMP preempt mod_unload modversions aarch64" ]]; then
        echo "WARNING: $(basename "${f}") vermagic = ${vm}" >&2
    fi
done

# --- Vendor firmware ---
echo "--- Copying vendor firmware (70 files) ---"
FW_SRC="${KL8_WORK_DIR}/vendor_a_x/firmware"
FW_DST="${DEVICE_DIR}/recovery/root/vendor/firmware"
mkdir -p "${FW_DST}"

copied=0
while read -r sha256 size fname; do
    src="${FW_SRC}/${fname}"
    dst="${FW_DST}/${fname}"
    if [[ ! -f "${src}" ]]; then
        echo "ERROR: missing source ${src}" >&2
        exit 1
    fi
    actual_size=$(stat -c%s "${src}")
    if [[ "${actual_size}" -ne "${size}" ]]; then
        echo "ERROR: size mismatch ${fname}: expected ${size}, got ${actual_size}" >&2
        exit 1
    fi
    actual_sha=$(sha256sum "${src}" | awk '{print $1}')
    if [[ "${actual_sha}" != "${sha256}" ]]; then
        echo "ERROR: sha256 mismatch ${fname}: expected ${sha256}, got ${actual_sha}" >&2
        exit 1
    fi
    cp "${src}" "${dst}"
    copied=$((copied + 1))
done < "${DEVICE_DIR}/manifests/firmware.sha256"
echo "Copied ${copied} firmware files."

echo "=== Done ==="