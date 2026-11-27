#!/usr/bin/env python3
"""
Static verification script for KL8 recovery device tree.
Run after scripts/copy-blobs.sh to verify tree integrity.
"""
import argparse
import hashlib
import os
import re
import struct
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def sha256_file(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()

def check_module_manifests(strict_blobs):
    print("=== Module & Firmware Manifest Checks ===")
    # modules.load.recovery vs analysis/vendor_boot/modules.load.recovery
    tree_load_rec = [l.strip() for l in open(os.path.join(REPO_ROOT, "recovery/root/lib/modules/modules.load.recovery")) if l.strip()]
    stock_load_rec = [l.strip() for l in open("/home/prakhark/Development/KL8/analysis/vendor_boot/modules.load.recovery") if l.strip()]
    if tree_load_rec != stock_load_rec:
        print(f"FAIL: modules.load.recovery differs from stock (tree={len(tree_load_rec)}, stock={len(stock_load_rec)})")
        for i, (t, s) in enumerate(zip(tree_load_rec, stock_load_rec)):
            if t != s:
                print(f"  Line {i+1}: tree='{t}' vs stock='{s}'")
        return False
    print(f"OK: modules.load.recovery matches stock ({len(tree_load_rec)} modules)")

    # modules.load.recovery entries all present in manifests/modules.sha256
    mod_manifest = {}
    for line in open(os.path.join(REPO_ROOT, "manifests/modules.sha256")):
        parts = line.strip().split()
        if len(parts) >= 3:
            mod_manifest[parts[2]] = (parts[0], int(parts[1]))

    missing = [m for m in tree_load_rec if m not in mod_manifest]
    if missing:
        print(f"FAIL: {len(missing)} modules in load.recovery missing from manifest: {missing[:5]}")
        return False
    print(f"OK: all {len(tree_load_rec)} recovery modules present in manifest")

    # Dependency closure check
    deps = {}
    for line in open(os.path.join(REPO_ROOT, "recovery/root/lib/modules/modules.dep")):
        line = line.strip()
        if not line or ':' not in line:
            continue
        k, v = line.split(':', 1)
        k = os.path.basename(k)
        deps[k] = [os.path.basename(x) for x in v.split() if x]

    missing_deps = set()
    for m in tree_load_rec:
        for d in deps.get(m, []):
            if d not in mod_manifest:
                missing_deps.add((m, d))
    if missing_deps:
        print(f"WARNING: {len(missing_deps)} recovery modules have deps not in manifest:")
        for m, d in sorted(missing_deps):
            print(f"  {m} -> {d}")
    else:
        print("OK: dependency closure satisfied")

    # Firmware manifest count
    fw_count = sum(1 for _ in open(os.path.join(REPO_ROOT, "manifests/firmware.sha256")))
    if fw_count != 70:
        print(f"FAIL: firmware manifest has {fw_count} entries, expected 70")
        return False
    print(f"OK: firmware manifest has {fw_count} entries")

    if strict_blobs:
        # Verify .ko files on disk
        print("--- Verifying .ko blobs on disk ---")
        for fname, (exp_sha, exp_size) in mod_manifest.items():
            path = os.path.join(REPO_ROOT, "recovery/root/lib/modules", fname)
            if not os.path.exists(path):
                print(f"FAIL: missing {fname}")
                return False
            actual_size = os.path.getsize(path)
            if actual_size != exp_size:
                print(f"FAIL: {fname} size mismatch: expected {exp_size}, got {actual_size}")
                return False
            actual_sha = sha256_file(path)
            if actual_sha != exp_sha:
                print(f"FAIL: {fname} sha256 mismatch")
                return False
            # Verify vermagic
            try:
                vm = subprocess.check_output(["modinfo", "-F", "vermagic", path], text=True).strip()
                if vm != "5.15.189-android13-8-g8681fab10d16-dirty SMP preempt mod_unload modversions aarch64":
                    print(f"WARNING: {fname} vermagic = {vm}")
            except Exception as e:
                print(f"WARNING: could not read vermagic for {fname}: {e}")
        print("OK: all .ko blobs verified")

        # Verify firmware blobs
        print("--- Verifying firmware blobs on disk ---")
        for line in open(os.path.join(REPO_ROOT, "manifests/firmware.sha256")):
            parts = line.strip().split()
            if len(parts) < 3:
                continue
            exp_sha, exp_size, fname = parts[0], int(parts[1]), parts[2]
            path = os.path.join(REPO_ROOT, "recovery/root/vendor/firmware", fname)
            if not os.path.exists(path):
                print(f"FAIL: missing firmware {fname}")
                return False
            actual_size = os.path.getsize(path)
            if actual_size != exp_size:
                print(f"FAIL: firmware {fname} size mismatch: expected {exp_size}, got {actual_size}")
                return False
            actual_sha = sha256_file(path)
            if actual_sha != exp_sha:
                print(f"FAIL: firmware {fname} sha256 mismatch")
                return False
        print("OK: all firmware blobs verified")

        # Git hygiene: no .ko, firmware, mcRegistry tracked
        print("--- Git hygiene check ---")
        result = subprocess.run(["git", "ls-files"], cwd=REPO_ROOT, capture_output=True, text=True)
        tracked = result.stdout.splitlines()
        bad = [f for f in tracked if f.endswith(".ko") or f.startswith("recovery/root/vendor/firmware/") or f.startswith("recovery/root/vendor/app/mcRegistry/")]
        if bad:
            print(f"FAIL: proprietary blobs tracked by git: {bad}")
            return False
        print("OK: no proprietary blobs tracked by git")

    return True

def check_dtb():
    print("=== DTB Validity Check ===")
    dtb_path = os.path.join(REPO_ROOT, "prebuilt/dtb.img")
    if not os.path.exists(dtb_path):
        print("FAIL: prebuilt/dtb.img not found")
        return False

    data = open(dtb_path, "rb").read()
    if len(data) != 181494:
        print(f"FAIL: dtb.img size = {len(data)}, expected 181494")
        return False

    # Check dt_table header magic (0xd7b7ab1e)
    magic = struct.unpack(">I", data[0:4])[0]
    if magic != 0xd7b7ab1e:
        print(f"FAIL: dtb.img magic = 0x{magic:08x}, expected 0xd7b7ab1e")
        return False

    # Check embedded FDT
    total_size = struct.unpack(">I", data[4:8])[0]
    if total_size != 181494:
        print(f"FAIL: dt_table total_size = {total_size}, expected 181494")
        return False

    dt_entry_size = struct.unpack(">I", data[12:16])[0]
    dt_entry_count = struct.unpack(">I", data[16:20])[0]
    dt_entries_off = struct.unpack(">I", data[20:24])[0]
    if dt_entry_count != 1:
        print(f"FAIL: dt_entry_count = {dt_entry_count}, expected 1")
        return False

    dt_size = struct.unpack(">I", data[dt_entries_off:dt_entries_off+4])[0]
    dt_offset = struct.unpack(">I", data[dt_entries_off+4:dt_entries_off+8])[0]

    if dt_size != 181430 or dt_offset != 64:
        print(f"FAIL: FDT entry size={dt_size} offset={dt_offset}, expected 181430/64")
        return False

    fdt = data[64:64+181430]
    fdt_magic = struct.unpack(">I", fdt[0:4])[0]
    if fdt_magic != 0xd00dfeed:
        print(f"FAIL: embedded FDT magic = 0x{fdt_magic:08x}, expected 0xd00dfeed")
        return False

    fdt_totalsize = struct.unpack(">I", fdt[4:8])[0]
    fdt_version = struct.unpack(">I", fdt[20:24])[0]
    if fdt_totalsize != 181430 or fdt_version != 17:
        print(f"FAIL: FDT totalsize={fdt_totalsize} version={fdt_version}, expected 181430/17")
        return False

    # Verify embedded FDT sha256
    fdt_sha = hashlib.sha256(fdt).hexdigest()
    expected_fdt_sha = "fd909db8f2a21be735e61248344903faf9df939d670fa584b71435eee48855dc"
    if fdt_sha != expected_fdt_sha:
        print(f"FAIL: embedded FDT sha256 = {fdt_sha}, expected {expected_fdt_sha}")
        return False

    # Verify whole dtb.img sha256
    whole_sha = hashlib.sha256(data).hexdigest()
    expected_whole_sha = "a83ee9254445a36d059012de3d8c585cd785b3b1dfadf0abf6219254c7740076"
    if whole_sha != expected_whole_sha:
        print(f"FAIL: whole dtb.img sha256 = {whole_sha}, expected {expected_whole_sha}")
        return False

    # Optional: dtc/fdtget checks
    try:
        import subprocess
        model = subprocess.check_output(["fdtget", "-", "/model"], input=fdt, text=True).strip()
        compat = subprocess.check_output(["fdtget", "-", "/compatible"], input=fdt, text=True).strip()
        if model != "MT6835" or "mediatek,MT6835" not in compat:
            print(f"WARNING: FDT model='{model}' compatible='{compat}'")
    except Exception:
        pass

    print(f"OK: dtb.img = 181494 bytes, dt_table magic 0xd7b7ab1e, 1 entry, embedded FDT v17 sha256={fdt_sha[:12]}...")
    return True

def check_fstab(by_name_path, allow_missing_byname):
    print("=== Fstab vs lpdump/by-name Checks ===")
    # Parse recovery.fstab
    fstab_path = os.path.join(REPO_ROOT, "recovery/root/system/etc/recovery.fstab")
    if not os.path.exists(fstab_path):
        print("FAIL: recovery.fstab not found")
        return False

    logical_parts = set()
    byname_parts = set()
    with open(fstab_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            src, mnt, fstype = parts[0], parts[1], parts[2]
            if "logical" in parts[4]:
                logical_parts.add(src)
            elif src.startswith("/dev/block/by-name/"):
                byname_parts.add(src.split("/")[-1])

    print(f"Found {len(logical_parts)} logical partitions: {sorted(logical_parts)}")
    expected_logical = {"system", "system_ext", "vendor", "product", "vendor_dlkm", "odm_dlkm", "system_dlkm",
                        "tr_mi", "tr_theme", "tr_region", "tr_company", "tr_carrier", "tr_product", "tr_preload"}
    if logical_parts != expected_logical:
        print(f"FAIL: logical partitions mismatch")
        print(f"  Expected: {sorted(expected_logical)}")
        print(f"  Got:      {sorted(logical_parts)}")
        print(f"  Missing:  {sorted(expected_logical - logical_parts)}")
        print(f"  Extra:    {sorted(logical_parts - expected_logical)}")
        return False
    print("OK: logical partitions match expected 14")

    # Check all logical entries use erofs (no ext4 duplicates for same src)
    erofs_seen = set()
    ext4_seen = set()
    with open(fstab_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            src, fstype = parts[0], parts[2]
            if fstype == "erofs":
                erofs_seen.add(src)
            elif fstype == "ext4":
                ext4_seen.add(src)
    # ext4 entries are allowed as fallback but warn
    if ext4_seen:
        print(f"INFO: ext4 fallback entries present for: {sorted(ext4_seen)}")

    # Parse by-name entries
    print(f"Found {len(byname_parts)} by-name entries: {sorted(byname_parts)}")
    expected_byname = {"metadata", "userdata", "misc", "tranfs",
                       "protect1", "protect2", "nvdata", "nvcfg", "persist",
                       "frp", "nvram", "proinfo", "lk1", "bootloader2", "para",
                       "vbmeta_vendor", "vbmeta_system", "logo", "expdb", "seccfg",
                       "tee1", "tee2", "scp1", "scp2", "sspm1", "sspm2",
                       "dpm1", "dpm2", "mcupm1", "mcupm2", "md1img", "md1dsp",
                       "md1arm7", "md3img", "gz1", "gz2", "ccu", "vcp", "gpueb",
                       "mcf_ota", "vendor_boot", "mvpu_algo1", "mvpu_algo2",
                       "apusys1", "apusys2", "spmfw", "pi_img", "boot_para",
                       "odmdtbo", "dtbo", "connsys_wifi", "connsys_bt", "otp",
                       "vbmeta", "tkv"}
    missing_byname = expected_byname - byname_parts
    if missing_byname:
        print(f"WARNING: {len(missing_byname)} expected by-name entries not in fstab: {sorted(missing_byname)}")

    # Verify against by-name.txt if provided
    if by_name_path and os.path.exists(by_name_path):
        with open(by_name_path) as f:
            byname_content = f.read()
        missing_in_byname = []
        for part in byname_parts:
            if part not in byname_content:
                missing_in_byname.append(part)
        if missing_in_byname:
            print(f"WARNING: {len(missing_in_byname)} fstab by-name entries not in {by_name_path} (may be unmounted): {missing_in_byname[:10]}")
        else:
            print(f"OK: all by-name entries verified against {by_name_path}")
    elif not allow_missing_byname:
        print(f"WARNING: by-name.txt not provided (--by-name) and --allow-missing-byname not set")
    else:
        print("OK: by-name.txt check skipped (--allow-missing-byname)")

    # Also verify against scatter-table.txt UFS section
    scatter_path = "/home/prakhark/Development/KL8/analysis/raw/scatter-table.txt"
    if os.path.exists(scatter_path):
        with open(scatter_path) as f:
            scatter = f.read()
        # Check key partitions
        for part in ["metadata", "userdata", "misc", "tranfs", "vendor_boot", "boot", "dtbo", "super"]:
            if part not in scatter:
                print(f"WARNING: {part} not found in scatter-table.txt")
        print("OK: scatter-table.txt cross-check done")

    return True

def check_boardconfig():
    print("=== BoardConfig Consistency vs bootparams.md ===")
    # We check the effective values by parsing BoardConfig.mk and BoardConfigCommon.mk
    # This is a simplified check; full evaluation would require make.
    bc_path = os.path.join(REPO_ROOT, "BoardConfig.mk")
    content = open(bc_path).read()

    checks = [
        ("TARGET_RECOVERY_FSTAB", "recovery/root/system/etc/recovery.fstab"),
        ("TARGET_RECOVERY_PIXEL_FORMAT", "BGRA_8888"),
        ("TW_MAX_BRIGHTNESS", "4095"),
        ("BOARD_SUPER_PARTITION_SIZE", "10598588416"),
        ("BOARD_MAIN_SIZE", "10596491264"),
        ("system_dlkm", "system_dlkm"),  # in BOARD_MAIN_PARTITION_LIST
        ("tr_carrier", "tr_carrier"),
        ("tr_company", "tr_company"),
        ("tr_mi", "tr_mi"),
        ("tr_preload", "tr_preload"),
        ("tr_product", "tr_product"),
        ("tr_region", "tr_region"),
        ("tr_theme", "tr_theme"),
    ]

    for key, expected in checks:
        if key not in content:
            print(f"FAIL: {key} not found in BoardConfig.mk")
            return False
        if expected not in content:
            print(f"FAIL: {key} missing expected value '{expected}'")
            return False

    # Check TARGET_OTA_ASSERT_DEVICE
    if "TARGET_OTA_ASSERT_DEVICE := TECNO-KL8,KL8" not in content:
        print("FAIL: TARGET_OTA_ASSERT_DEVICE not set to TECNO-KL8,KL8")
        return False

    # Check TARGET_INIT_VENDOR_LIB
    if "TARGET_INIT_VENDOR_LIB := libinit_KL8" not in content:
        print("FAIL: TARGET_INIT_VENDOR_LIB not set to libinit_KL8")
        return False

    print("OK: BoardConfig.mk key values present")
    return True

def check_hygiene():
    print("=== Hygiene & Identity Checks ===")
    forbidden = [
        ("KL8h", "KL8h template identifier"),
        ("devayu", "KL8h author"),
        ("Fusion", "KL8h market name"),
        ("Spark 30C", "KL8h device name"),
        ("Ayu Kashyap", "KL8h maintainer"),
        ("Infinix", "Infinix device"),
        ("mmcblk0boot", "eMMC boot region reference (UFS-only device)"),
        ("preloader_emmc", "eMMC preloader reference (UFS-only device)"),
    ]
    for root, dirs, files in os.walk(REPO_ROOT):
        if "/.git" in root:
            continue
        for f in files:
            path = os.path.join(root, f)
            # Skip this verification script itself (contains forbidden terms in its own forbidden list)
            if path.endswith("scripts/check-tree.py"):
                continue
            if f.endswith((".mk", ".bp", ".cpp", ".h", ".rc", ".txt", ".md", ".sh", ".py")):
                try:
                    content = open(path).read()
                    for line in content.splitlines():
                        stripped = line.strip()
                        if stripped.startswith("#"):
                            continue
                        for term, desc in forbidden:
                            if term in line:
                                print(f"DEBUG: forbidden term '{term}' in {path} line={line[:80]}")
                                print(f"FAIL: forbidden term '{term}' ({desc}) found in {path}")
                                return False
                except Exception:
                    pass

    # Verify init_KL8.cpp values
    init_path = os.path.join(REPO_ROOT, "init/init_KL8.cpp")
    content = open(init_path).read()
    required = {
        "TECNO": "brand",
        "KL8": "name (proposed)",
        "TECNO-KL8": "device",
        "TECNO KL8": "model",
        "TECNO POVA 6 Neo 5G": "marketname",
    }
    for val, desc in required.items():
        if val not in content:
            print(f"FAIL: init_KL8.cpp missing {desc} '{val}'")
            return False

    # Verify 112b0000.ufshci in init.recovery.mt6835.rc
    rc_path = os.path.join(REPO_ROOT, "recovery/root/init.recovery.mt6835.rc")
    content = open(rc_path).read()
    if "112b0000.ufshci" not in content:
        print("FAIL: 112b0000.ufshci not referenced in init.recovery.mt6835.rc")
        return False

    print("OK: hygiene checks passed")
    return True

def main():
    parser = argparse.ArgumentParser(description="KL8 recovery device tree static verification")
    parser.add_argument("--strict-blobs", action="store_true", help="Verify .ko and firmware blobs on disk")
    parser.add_argument("--by-name", help="Path to by-name.txt for fstab validation")
    parser.add_argument("--allow-missing-byname", action="store_true", help="Allow missing by-name.txt")
    args = parser.parse_args()

    all_ok = True
    all_ok &= check_module_manifests(args.strict_blobs)
    all_ok &= check_dtb()
    all_ok &= check_fstab(args.by_name, args.allow_missing_byname)
    all_ok &= check_boardconfig()
    all_ok &= check_hygiene()

    if all_ok:
        print("\n=== ALL CHECKS PASSED ===")
        return 0
    else:
        print("\n=== SOME CHECKS FAILED ===")
        return 1

if __name__ == "__main__":
    sys.exit(main())