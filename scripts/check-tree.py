#!/usr/bin/env python3
"""
Static verification script for the KL8 recovery device tree.

Paths outside this repository are never hard-coded. Supply them with
arguments or environment variables:

  KL8_ANALYSIS_DIR   analysis directory containing device/, vendor_boot/, raw/
  KL8_COMMON_TREE    common tree checkout (refs/twrp-device_transsion_mt6835-common)

Example:
  KL8_ANALYSIS_DIR=$HOME/Development/KL8/analysis \
  KL8_COMMON_TREE=$HOME/Development/refs/twrp-device_transsion_mt6835-common \
  python3 scripts/check-tree.py --strict-blobs
"""
import argparse
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXPECTED_LOGICAL = {
    "system", "system_ext", "vendor", "product", "vendor_dlkm",
    "odm_dlkm", "system_dlkm", "tr_mi", "tr_theme", "tr_region",
    "tr_company", "tr_carrier", "tr_product", "tr_preload",
}
EXPECTED_BYNAME = {"metadata", "userdata", "misc", "tranfs"}
EXPECTED_MODULE_COUNT = 213
EXPECTED_RECOVERY_MODULE_COUNT = 208
EXPECTED_FIRMWARE_COUNT = 70
EXPECTED_VERMAGIC = (
    "5.15.189-android13-8-g8681fab10d16-dirty "
    "SMP preempt mod_unload modversions aarch64"
)
EXPECTED_DTB_SIZE = 181494
EXPECTED_FDT_SIZE = 181430
EXPECTED_FDT_SHA = "fd909db8f2a21be735e61248344903faf9df939d670fa584b71435eee48855dc"
EXPECTED_DTB_SHA = "a83ee9254445a36d059012de3d8c585cd785b3b1dfadf0abf6219254c7740076"
EXPECTED_COMMON_COMMIT = "79379df5b0c962734cb9c2a4ed0e875c4175cd6e"
AUDITED_COMMON_URL = (
    "https://github.com/RamaBP-Recovery-Project/"
    "twrp-device_transsion_mt6835-common"
)

# Case-insensitive forbidden terms. The regular expressions use a character
# class so this script does not contain the literal terms and can scan itself
# without a self-skip.
FORBIDDEN = [
    ("template_id", re.compile(r"kl8[h]", re.I), "template identifier"),
    ("template_author", re.compile(r"deva[y]u", re.I), "template author"),
    ("template_market", re.compile(r"fus[i]on", re.I), "template market name"),
    ("template_device", re.compile(r"spark[ ]30c", re.I), "template device name"),
    ("template_maintainer", re.compile(r"ayu[ ]kashyap", re.I), "template maintainer"),
    ("other_device", re.compile(r"in[f]inix", re.I), "other device"),
    ("emmc_boot", re.compile(r"mmcblk0bo[o]t", re.I), "eMMC boot-region reference"),
    ("emmc_preloader", re.compile(r"preloader_em[m]c", re.I), "eMMC preloader reference"),
]

# A tracked file is treated as text unless its first bytes contain a NUL.
# Deciding from the content instead of from a file-name list keeps the scan
# open to every text file type in the tree (manifests/*.sha256 included) and
# keeps it free of a hard-coded list of names.
BINARY_SNIFF_BYTES = 8192


def is_binary_file(path):
    """Return True when the file looks like a binary blob."""
    try:
        with open(path, "rb") as f:
            chunk = f.read(BINARY_SNIFF_BYTES)
    except OSError:
        return False
    return b"\x00" in chunk


def tracked_files():
    """Return the tracked files of the repository, relative to REPO_ROOT.

    Only files listed by `git ls-files` are scanned: untracked files in the
    working tree are not part of the tree under review and are ignored.
    """
    proc = subprocess.run(
        ["git", "-C", REPO_ROOT, "ls-files", "-z"],
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "git ls-files failed in {}: {}".format(
                REPO_ROOT, proc.stderr.decode(errors="replace").strip()))
    return [rel for rel in proc.stdout.decode(errors="replace").split("\0") if rel]


class Paths:
    def __init__(self, args):
        self.analysis = os.path.abspath(args.analysis_dir) if args.analysis_dir else None
        self.common = os.path.abspath(args.common_tree) if args.common_tree else None

        def a(*parts):
            return os.path.join(self.analysis, *parts) if self.analysis else None

        self.by_name = args.by_name or a("device/by-name.txt")
        self.mounts = args.mounts or a("device/mounts.txt")
        self.getprop = args.getprop or a("device/getprop.redacted.txt")
        self.kernel_config = args.kernel_config or a("device/kernel.config")
        self.stock_load_recovery = args.stock_load_recovery or a("vendor_boot/modules.load.recovery")
        self.stock_fstab = args.stock_fstab or a("vendor_boot/fstab.mt6835")
        self.stock_recovery_rc = a("vendor_boot/init.recovery.mt6835.rc")
        self.scatter = args.scatter or a("raw/scatter-table.txt")
        self.empty_partitions = a("device/partitions.txt")
        self.empty_cmdline = a("device/cmdline.redacted.txt")


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def read_lines(path):
    with open(path, errors="replace") as f:
        return [line.rstrip("\n") for line in f]


def find_simple_cycles(statements_by_dst):
    """Return every distinct simple cycle of the symlink graph.

    statements_by_dst maps a destination to the list of (lineno, source)
    statements that create it. A cycle is returned as a list of nodes rotated
    so that its smallest node comes first, which makes each cycle appear
    exactly once. Self-loops are reported as a one-node cycle.
    """
    adjacency = {dst: [src for _lineno, src in stmts]
                 for dst, stmts in statements_by_dst.items()}
    cycles = []
    seen = set()

    def walk(node, path, visited):
        for nxt in adjacency.get(node, ()):
            if nxt == path[0]:
                cycle = list(path)
                if cycle[0] == min(cycle):
                    key = tuple(cycle)
                    if key not in seen:
                        seen.add(key)
                        cycles.append(cycle)
            elif nxt not in visited and nxt >= path[0]:
                visited.add(nxt)
                path.append(nxt)
                walk(nxt, path, visited)
                path.pop()
                visited.discard(nxt)

    for node in sorted(adjacency):
        walk(node, [node], {node})
    return cycles


def provenance_allowed(key, path, line):
    """Allow the two provenance terms only in an explicitly marked README note."""
    if os.path.basename(path) != "README.md":
        return False
    low = line.lower()
    if key == "template_id":
        return "template" in low
    if key == "template_author":
        return "not audited" in low
    return False


EMMC_BOOT0 = "/dev/block/" + "mmcblk0" + "boot0"
EMMC_BOOT1 = "/dev/block/" + "mmcblk0" + "boot1"
PRE_EM_A = "/dev/block/by-name/preloader_em" + "mc_a"
PRE_EM_B = "/dev/block/by-name/preloader_em" + "mc_b"
RC_PATH = os.path.join(REPO_ROOT, "recovery/root/init.recovery.mt6835.rc")
ALLOWED_EMMC_RC_LINES = {
    "symlink /dev/block/sda " + EMMC_BOOT0,
    "symlink /dev/block/sdb " + EMMC_BOOT1,
    "symlink " + EMMC_BOOT0 + " /dev/block/by-name/preloader_a",
    "symlink " + EMMC_BOOT1 + " /dev/block/by-name/preloader_b",
    "symlink /dev/block/by-name/preloader_a " + PRE_EM_A,
    "symlink /dev/block/by-name/preloader_b " + PRE_EM_B,
}

# A comment in the rc file may mention the eMMC names only when it cites the
# stock file and the line range it is talking about, for example
# "analysis/vendor_boot/init.recovery.mt6835.rc:13-16". Any other comment
# that mentions them fails.
STOCK_CITATION_RE = re.compile(
    r"analysis/vendor_boot/init\.recovery\.mt6835\.rc:([0-9]{1,9})"
    r"(?:-([0-9]{1,9}))?(?![\w-])")


def emmc_name_allowed(key, pattern, path, line, stock_rc_lines):
    """Allow the eMMC names only on the six stock link statements.

    Recovery rc comments may also cite stock lines containing the exact names
    they mention.
    """
    if key not in ("emmc_boot", "emmc_preloader"):
        return False
    if os.path.abspath(path) != RC_PATH:
        return False
    stripped = line.strip()
    if not stripped.startswith("#"):
        return stripped in ALLOWED_EMMC_RC_LINES

    name_pattern = re.compile(pattern.pattern + r"\w*", pattern.flags)
    mentioned = {name.lower() for name in name_pattern.findall(stripped)}
    cited = set()
    for match in STOCK_CITATION_RE.finditer(stripped):
        start = int(match[1])
        end = int(match[2] or match[1])
        if 1 <= start <= end <= len(stock_rc_lines):
            for stock_line in stock_rc_lines[start - 1:end]:
                cited.update(name.lower() for name in name_pattern.findall(stock_line))
    return mentioned <= cited


def parse_fstab(path):
    entries = []
    for lineno, raw in enumerate(read_lines(path), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 5:
            entries.append({"lineno": lineno, "raw": raw, "malformed": True})
            continue
        entries.append({
            "lineno": lineno,
            "src": parts[0],
            "mnt": parts[1],
            "fstype": parts[2],
            "opts": parts[3],
            "flags": parts[4],
            "raw": raw,
        })
    return entries


def parse_mounts(path):
    mounts = {}
    for line in read_lines(path):
        parts = line.split()
        if len(parts) >= 4:
            mounts.setdefault(parts[1], []).append(parts)
    return mounts


def parse_kernel_config(path):
    config = {}
    for line in read_lines(path):
        line = line.strip()
        m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(.*)$", line)
        if m:
            config[m.group(1)] = m.group(2)
            continue
        m = re.match(r"^# (CONFIG_[A-Z0-9_]+) is not set$", line)
        if m:
            config[m.group(1)] = "n"
    return config


def parse_by_name(path):
    names = set()
    for line in read_lines(path):
        if " -> " not in line:
            continue
        left = line.split(" -> ", 1)[0]
        fields = left.split()
        if fields:
            names.add(fields[-1])
    return names


def check_inputs(paths):
    print("=== Analysis Inputs ===")
    ok = True
    if not paths.analysis:
        print("FAIL: --analysis-dir or KL8_ANALYSIS_DIR is required")
        return False

    required = [
        ("by-name.txt", paths.by_name),
        ("mounts.txt", paths.mounts),
        ("getprop.redacted.txt", paths.getprop),
        ("kernel.config", paths.kernel_config),
        ("modules.load.recovery (stock)", paths.stock_load_recovery),
        ("fstab.mt6835 (stock)", paths.stock_fstab),
        ("scatter-table.txt", paths.scatter),
    ]
    for label, path in required:
        if not path or not os.path.exists(path):
            print(f"FAIL: missing {label}: {path}")
            ok = False
        elif os.path.getsize(path) == 0:
            print(f"FAIL: empty {label}: {path}")
            ok = False
        else:
            print(f"OK: {label}: {path}")

    for label, path in [
        ("partitions.txt", paths.empty_partitions),
        ("cmdline.redacted.txt", paths.empty_cmdline),
    ]:
        if path and os.path.exists(path):
            size = os.path.getsize(path)
            if size == 0:
                print(f"NOTE: {label} is empty (A7 correction: permission denied on phone); not used as evidence")
            else:
                print(f"NOTE: {label} is non-empty but is not used (A7 correction)")
        else:
            print(f"NOTE: {label} not present; not used (A7 correction)")

    if not paths.common:
        print("FAIL: --common-tree or KL8_COMMON_TREE is required to verify imported rc files")
        ok = False
    elif not os.path.isdir(paths.common):
        print(f"FAIL: common tree not found: {paths.common}")
        ok = False
    else:
        print(f"OK: common tree: {paths.common}")
    return ok


def check_modules(paths, strict_blobs):
    print("=== Module & Firmware Manifest Checks ===")
    ok = True

    tree_load_path = os.path.join(
        REPO_ROOT, "recovery/root/lib/modules/modules.load.recovery")
    if not os.path.exists(tree_load_path):
        print(f"FAIL: missing {tree_load_path}")
        return False
    tree_load = [l.strip() for l in read_lines(tree_load_path) if l.strip()]
    stock_load = [l.strip() for l in read_lines(paths.stock_load_recovery) if l.strip()]

    if tree_load != stock_load:
        print(f"FAIL: modules.load.recovery differs from stock "
              f"(tree={len(tree_load)}, stock={len(stock_load)})")
        for i, (t, s) in enumerate(zip(tree_load, stock_load), 1):
            if t != s:
                print(f"  Line {i}: tree='{t}' vs stock='{s}'")
        ok = False
    else:
        print(f"OK: modules.load.recovery matches stock ({len(tree_load)} modules)")

    if len(tree_load) != EXPECTED_RECOVERY_MODULE_COUNT:
        print(f"FAIL: modules.load.recovery has {len(tree_load)} entries, "
              f"expected {EXPECTED_RECOVERY_MODULE_COUNT}")
        ok = False

    manifest_path = os.path.join(REPO_ROOT, "manifests/modules.sha256")
    manifest = {}
    for lineno, line in enumerate(read_lines(manifest_path), 1):
        parts = line.split()
        if not parts:
            continue
        if len(parts) < 3:
            print(f"FAIL: manifests/modules.sha256:{lineno}: malformed line")
            ok = False
            continue
        manifest[parts[2]] = (parts[0], int(parts[1]))

    if len(manifest) != EXPECTED_MODULE_COUNT:
        print(f"FAIL: manifests/modules.sha256 has {len(manifest)} entries, "
              f"expected {EXPECTED_MODULE_COUNT}")
        ok = False
    else:
        print(f"OK: manifests/modules.sha256 has {len(manifest)} entries")

    missing = [m for m in tree_load if m not in manifest]
    if missing:
        print(f"FAIL: {len(missing)} modules in load.recovery missing from manifest: {missing[:5]}")
        ok = False
    else:
        print(f"OK: all {len(tree_load)} recovery modules present in manifest")

    deps = {}
    dep_path = os.path.join(REPO_ROOT, "recovery/root/lib/modules/modules.dep")
    for line in read_lines(dep_path):
        line = line.strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        deps[os.path.basename(key)] = [os.path.basename(x) for x in value.split() if x]

    if set(deps) != set(manifest):
        print(f"FAIL: modules.dep module set differs from manifest "
              f"(dep={len(deps)}, manifest={len(manifest)})")
        print(f"  Only in dep: {sorted(set(deps) - set(manifest))[:10]}")
        print(f"  Only in manifest: {sorted(set(manifest) - set(deps))[:10]}")
        ok = False

    missing_deps = set()
    for m in tree_load:
        for d in deps.get(m, []):
            if d not in manifest:
                missing_deps.add((m, d))
    if missing_deps:
        print(f"FAIL: {len(missing_deps)} recovery modules have dependencies "
              f"not present in the manifest:")
        for m, d in sorted(missing_deps):
            print(f"  {m} -> {d}")
        ok = False
    else:
        print("OK: dependency closure satisfied")

    fw_path = os.path.join(REPO_ROOT, "manifests/firmware.sha256")
    fw_lines = [l for l in read_lines(fw_path) if l.strip()]
    if len(fw_lines) != EXPECTED_FIRMWARE_COUNT:
        print(f"FAIL: firmware manifest has {len(fw_lines)} entries, "
              f"expected {EXPECTED_FIRMWARE_COUNT}")
        ok = False
    else:
        print(f"OK: firmware manifest has {len(fw_lines)} entries")

    if strict_blobs:
        print("--- Verifying .ko blobs on disk ---")
        for fname, (exp_sha, exp_size) in manifest.items():
            path = os.path.join(REPO_ROOT, "recovery/root/lib/modules", fname)
            if not os.path.exists(path):
                print(f"FAIL: missing {fname}")
                ok = False
                continue
            actual_size = os.path.getsize(path)
            if actual_size != exp_size:
                print(f"FAIL: {fname} size mismatch: expected {exp_size}, got {actual_size}")
                ok = False
                continue
            actual_sha = sha256_file(path)
            if actual_sha != exp_sha:
                print(f"FAIL: {fname} sha256 mismatch")
                ok = False
                continue
            try:
                vm = subprocess.check_output(
                    ["modinfo", "-F", "vermagic", path], text=True).strip()
            except Exception as e:
                print(f"FAIL: could not read vermagic for {fname}: {e}")
                ok = False
                continue
            if vm != EXPECTED_VERMAGIC:
                print(f"FAIL: {fname} vermagic = {vm!r}")
                ok = False
        if ok:
            print(f"OK: all {len(manifest)} .ko blobs verified")

        print("--- Verifying firmware blobs on disk ---")
        for line in read_lines(fw_path):
            parts = line.split()
            if len(parts) < 3:
                continue
            exp_sha, exp_size, fname = parts[0], int(parts[1]), parts[2]
            path = os.path.join(REPO_ROOT, "recovery/root/vendor/firmware", fname)
            if not os.path.exists(path):
                print(f"FAIL: missing firmware {fname}")
                ok = False
                continue
            actual_size = os.path.getsize(path)
            if actual_size != exp_size:
                print(f"FAIL: firmware {fname} size mismatch: expected {exp_size}, got {actual_size}")
                ok = False
                continue
            actual_sha = sha256_file(path)
            if actual_sha != exp_sha:
                print(f"FAIL: firmware {fname} sha256 mismatch")
                ok = False
        if ok:
            print(f"OK: all {len(fw_lines)} firmware blobs verified")

    print("--- Git hygiene check ---")
    result = subprocess.run(["git", "ls-files"], cwd=REPO_ROOT,
                            capture_output=True, text=True)
    if result.returncode != 0:
        print(f"FAIL: git ls-files failed: {result.stderr.strip()}")
        ok = False
    else:
        tracked = result.stdout.splitlines()
        bad = [
            f for f in tracked
            if f.endswith(".ko")
            or f.startswith("recovery/root/vendor/firmware/")
            or f.startswith("recovery/root/vendor/app/mcRegistry/")
        ]
        if bad:
            print(f"FAIL: proprietary blobs tracked by git: {bad}")
            ok = False
        else:
            print("OK: no proprietary blobs tracked by git")
    return ok


def check_dtb():
    print("=== DTB Validity Check ===")
    ok = True
    dtb_path = os.path.join(REPO_ROOT, "prebuilt/dtb.img")
    if not os.path.exists(dtb_path):
        print("FAIL: prebuilt/dtb.img not found")
        return False

    data = open(dtb_path, "rb").read()
    if len(data) != EXPECTED_DTB_SIZE:
        print(f"FAIL: dtb.img size = {len(data)}, expected {EXPECTED_DTB_SIZE}")
        return False

    magic = struct.unpack(">I", data[0:4])[0]
    if magic != 0xd7b7ab1e:
        print(f"FAIL: dtb.img magic = 0x{magic:08x}, expected 0xd7b7ab1e")
        return False

    total_size = struct.unpack(">I", data[4:8])[0]
    if total_size != EXPECTED_DTB_SIZE:
        print(f"FAIL: dt_table total_size = {total_size}, expected {EXPECTED_DTB_SIZE}")
        return False

    dt_entry_count = struct.unpack(">I", data[16:20])[0]
    dt_entries_off = struct.unpack(">I", data[20:24])[0]
    if dt_entry_count != 1:
        print(f"FAIL: dt_entry_count = {dt_entry_count}, expected 1")
        return False

    dt_size = struct.unpack(">I", data[dt_entries_off:dt_entries_off + 4])[0]
    dt_offset = struct.unpack(">I", data[dt_entries_off + 4:dt_entries_off + 8])[0]
    if dt_size != EXPECTED_FDT_SIZE or dt_offset != 64:
        print(f"FAIL: FDT entry size={dt_size} offset={dt_offset}, "
              f"expected {EXPECTED_FDT_SIZE}/64")
        return False

    fdt = data[64:64 + EXPECTED_FDT_SIZE]
    fdt_magic = struct.unpack(">I", fdt[0:4])[0]
    if fdt_magic != 0xd00dfeed:
        print(f"FAIL: embedded FDT magic = 0x{fdt_magic:08x}, expected 0xd00dfeed")
        return False

    fdt_totalsize = struct.unpack(">I", fdt[4:8])[0]
    fdt_version = struct.unpack(">I", fdt[20:24])[0]
    if fdt_totalsize != EXPECTED_FDT_SIZE or fdt_version != 17:
        print(f"FAIL: FDT totalsize={fdt_totalsize} version={fdt_version}, "
              f"expected {EXPECTED_FDT_SIZE}/17")
        return False

    fdt_sha = hashlib.sha256(fdt).hexdigest()
    if fdt_sha != EXPECTED_FDT_SHA:
        print(f"FAIL: embedded FDT sha256 = {fdt_sha}, expected {EXPECTED_FDT_SHA}")
        return False

    whole_sha = hashlib.sha256(data).hexdigest()
    if whole_sha != EXPECTED_DTB_SHA:
        print(f"FAIL: whole dtb.img sha256 = {whole_sha}, expected {EXPECTED_DTB_SHA}")
        return False

    try:
        with tempfile.NamedTemporaryFile(suffix=".dtb") as tmp:
            tmp.write(fdt)
            tmp.flush()
            model = subprocess.check_output(
                ["fdtget", tmp.name, "/", "model"], text=True).strip()
            compat = subprocess.check_output(
                ["fdtget", tmp.name, "/", "compatible"], text=True).strip()
        if model != "MT6835" or "mediatek,MT6835" not in compat:
            print(f"FAIL: FDT model={model!r} compatible={compat!r}")
            ok = False
        else:
            print(f"OK: FDT model={model!r} compatible={compat!r}")
    except FileNotFoundError:
        print("NOTE: fdtget not installed; model/compatible check skipped")
    except Exception as e:
        print(f"FAIL: fdtget check failed: {e}")
        ok = False

    if ok:
        print(f"OK: dtb.img = {EXPECTED_DTB_SIZE} bytes, dt_table magic 0xd7b7ab1e, "
              f"1 entry, embedded FDT v17 sha256={fdt_sha[:12]}...")
    return ok


def check_fstab(paths):
    print("=== Fstab vs by-name/mounts/kernel Checks ===")
    ok = True

    fstab_path = os.path.join(REPO_ROOT, "recovery/root/system/etc/recovery.fstab")
    if not os.path.exists(fstab_path):
        print(f"FAIL: {fstab_path} not found")
        return False
    entries = parse_fstab(fstab_path)

    malformed = [e for e in entries if e.get("malformed")]
    for e in malformed:
        print(f"FAIL: recovery.fstab:{e['lineno']}: expected 5 fields: {e['raw']}")
        ok = False

    logical = [e for e in entries if "logical" in e["flags"].split(",")]
    logical_names = {e["src"] for e in logical}
    if logical_names != EXPECTED_LOGICAL:
        print("FAIL: logical partitions mismatch")
        print(f"  Expected: {sorted(EXPECTED_LOGICAL)}")
        print(f"  Got:      {sorted(logical_names)}")
        print(f"  Missing:  {sorted(EXPECTED_LOGICAL - logical_names)}")
        print(f"  Extra:    {sorted(logical_names - EXPECTED_LOGICAL)}")
        ok = False
    else:
        print(f"OK: logical partitions match expected {len(EXPECTED_LOGICAL)}")

    for e in logical:
        if e["fstype"] != "erofs":
            print(f"FAIL: recovery.fstab:{e['lineno']}: logical partition "
                  f"{e['src']} uses {e['fstype']}, expected erofs")
            ok = False
    if not any(e["fstype"] != "erofs" for e in logical):
        print("OK: every logical partition is erofs-only")

    mount_points = {}
    for e in entries:
        mount_points.setdefault(e["mnt"], []).append(e)
    for mnt, es in mount_points.items():
        if len(es) > 1:
            lines = ", ".join(str(e["lineno"]) for e in es)
            print(f"FAIL: duplicate mount point {mnt} at recovery.fstab lines {lines}")
            ok = False

    forbidden_flags = []
    for e in entries:
        for token in [t.strip() for t in e["flags"].split(",") if t.strip()]:
            if (token == "avb"
                    or token.startswith("avb=")
                    or token.startswith("avb_keys=")
                    or token == "first_stage_mount"
                    or token == "latemount"
                    or token.startswith("checkpoint=")
                    or token.startswith("sysfs_path=")
                    or token.startswith("voldmanaged=")):
                forbidden_flags.append((e["lineno"], token))
    for lineno, token in forbidden_flags:
        print(f"FAIL: recovery.fstab:{lineno}: forbidden TWRP flag {token!r}")
    if forbidden_flags:
        ok = False
    else:
        print("OK: no avb/avb_keys/first_stage_mount/latemount/checkpoint/"
              "sysfs_path/voldmanaged flags in recovery.fstab")

    byname_entries = [
        e for e in entries if e["src"].startswith("/dev/block/by-name/")
    ]
    byname_names = {e["src"].rsplit("/", 1)[1] for e in byname_entries}
    if byname_names != EXPECTED_BYNAME:
        print(f"FAIL: by-name source set is {sorted(byname_names)}, "
              f"expected {sorted(EXPECTED_BYNAME)}")
        ok = False

    if not os.path.exists(paths.by_name):
        print(f"FAIL: by-name.txt not found: {paths.by_name}")
        ok = False
    else:
        known = parse_by_name(paths.by_name)
        print(f"OK: by-name.txt contains {len(known)} names")
        for e in byname_entries:
            name = e["src"].rsplit("/", 1)[1]
            candidates = [name]
            if "slotselect" in e["flags"].split(","):
                candidates = [name + "_a", name + "_b"]
            missing = [c for c in candidates if c not in known]
            if missing:
                print(f"FAIL: recovery.fstab:{e['lineno']}: by-name source "
                      f"{e['src']} not in by-name.txt (missing {missing})")
                ok = False
            else:
                print(f"OK: recovery.fstab:{e['lineno']}: {e['src']} exists in by-name.txt")

    data_entry = next((e for e in entries if e["mnt"] == "/data"), None)
    if data_entry is None:
        print("FAIL: no /data entry in recovery.fstab")
        ok = False
    else:
        if data_entry["fstype"] != "f2fs":
            print(f"FAIL: /data uses {data_entry['fstype']}, expected f2fs")
            ok = False
        opts = set(data_entry["opts"].split(","))
        for token in ["inlinecrypt", "reserve_root=134217", "resgid=1065",
                      "fsync_mode=nobarrier"]:
            if token not in opts:
                print(f"FAIL: /data options missing {token}")
                ok = False
        flags = set(data_entry["flags"].split(","))
        if not any(f.startswith("fileencryption=") for f in flags):
            print("FAIL: /data is missing fileencryption=")
            ok = False
        if "keydirectory=/metadata/vold/metadata_encryption" not in flags:
            print("FAIL: /data is missing keydirectory=/metadata/vold/metadata_encryption")
            ok = False
        if ok:
            print("OK: /data f2fs options and fileencryption/keydirectory flags present")

    metadata_entry = next((e for e in entries if e["mnt"] == "/metadata"), None)
    if metadata_entry is None:
        print("FAIL: no /metadata entry in recovery.fstab")
        ok = False
    elif metadata_entry["fstype"] != "f2fs":
        print(f"FAIL: /metadata uses {metadata_entry['fstype']}, expected f2fs")
        ok = False
    else:
        print("OK: /metadata is f2fs")

    tranfs_entry = next((e for e in entries if e["mnt"] == "/tranfs"), None)
    if tranfs_entry is None:
        print("FAIL: no /tranfs entry in recovery.fstab (A5)")
        ok = False
    elif tranfs_entry["fstype"] != "ext4":
        print(f"FAIL: /tranfs uses {tranfs_entry['fstype']}, expected ext4")
        ok = False
    else:
        print("OK: tranfs is mounted at /tranfs (A5)")
    if any(e["mnt"] == "/cache" for e in entries):
        print("FAIL: recovery.fstab still mounts a partition at /cache")
        ok = False

    misc_entry = next((e for e in entries if e["mnt"] == "/misc"), None)
    if misc_entry is None:
        print("FAIL: no /misc entry in recovery.fstab")
        ok = False
    elif misc_entry["fstype"] != "emmc":
        print(f"FAIL: /misc uses {misc_entry['fstype']}, expected emmc")
        ok = False
    else:
        print("OK: /misc is a raw emmc entry")

    if not os.path.exists(paths.mounts):
        print(f"FAIL: mounts.txt not found: {paths.mounts}")
        ok = False
    else:
        mounts = parse_mounts(paths.mounts)
        for mnt, fstype in [("/data", "f2fs"), ("/metadata", "f2fs"), ("/tranfs", "ext4")]:
            rows = mounts.get(mnt)
            if not rows:
                print(f"FAIL: mounts.txt has no {mnt} entry")
                ok = False
                continue
            if rows[0][2] != fstype:
                print(f"FAIL: mounts.txt {mnt} is {rows[0][2]}, expected {fstype}")
                ok = False
            else:
                print(f"OK: mounts.txt {mnt} is {fstype}")
        data_rows = mounts.get("/data")
        if data_rows:
            data_opts = set(data_rows[0][3].split(","))
            for token in ["inlinecrypt", "reserve_root=134217", "resgid=1065",
                          "fsync_mode=nobarrier"]:
                if token not in data_opts:
                    print(f"FAIL: mounts.txt /data options missing {token}")
                    ok = False

    if not os.path.exists(paths.kernel_config):
        print(f"FAIL: kernel.config not found: {paths.kernel_config}")
        ok = False
    else:
        config = parse_kernel_config(paths.kernel_config)
        fstype_map = {
            "erofs": "CONFIG_EROFS_FS",
            "f2fs": "CONFIG_F2FS_FS",
            "ext4": "CONFIG_EXT4_FS",
        }
        for fstype in sorted({e["fstype"] for e in entries} - {"emmc"}):
            key = fstype_map.get(fstype)
            if key is None:
                print(f"FAIL: recovery.fstab uses unknown filesystem type {fstype!r}")
                ok = False
            elif config.get(key) != "y":
                print(f"FAIL: recovery.fstab uses {fstype}, but {key} is not =y "
                      f"in kernel.config")
                ok = False
            else:
                print(f"OK: recovery.fstab filesystem {fstype} is supported by {key}=y")

    first_stage_path = os.path.join(
        REPO_ROOT, "recovery/root/first_stage_ramdisk/fstab.mt6835")
    if not os.path.exists(first_stage_path):
        print(f"FAIL: {first_stage_path} not found")
        ok = False
    elif not os.path.exists(paths.stock_fstab):
        print(f"FAIL: stock fstab not found: {paths.stock_fstab}")
        ok = False
    else:
        tree_sha = sha256_file(first_stage_path)
        stock_sha = sha256_file(paths.stock_fstab)
        if tree_sha != stock_sha:
            print(f"FAIL: first_stage_ramdisk/fstab.mt6835 is not the stock copy "
                  f"(tree={tree_sha}, stock={stock_sha})")
            ok = False
        else:
            print(f"OK: first_stage_ramdisk/fstab.mt6835 is byte-identical to stock "
                  f"({tree_sha[:12]}...)")

    if os.path.exists(paths.scatter):
        scatter = "\n".join(read_lines(paths.scatter))
        for name in sorted(EXPECTED_BYNAME):
            if not re.search(r"\b" + re.escape(name) + r"\b", scatter):
                print(f"FAIL: {name} not found in scatter-table.txt")
                ok = False
        print("OK: scatter-table.txt cross-check done")
    else:
        print(f"FAIL: scatter-table.txt not found: {paths.scatter}")
        ok = False

    return ok


def check_boardconfig():
    print("=== BoardConfig Consistency vs Evidence ===")
    ok = True
    bc_path = os.path.join(REPO_ROOT, "BoardConfig.mk")
    if not os.path.exists(bc_path):
        print(f"FAIL: {bc_path} not found")
        return False
    content = open(bc_path, errors="replace").read()

    exact_checks = [
        ("TARGET_OTA_ASSERT_DEVICE := TECNO-KL8,KL8",
         r"^TARGET_OTA_ASSERT_DEVICE\s*:=\s*TECNO-KL8,KL8\s*$"),
        ("TARGET_INIT_VENDOR_LIB := libinit_KL8",
         r"^TARGET_INIT_VENDOR_LIB\s*:=\s*libinit_KL8\s*$"),
        ('TARGET_RECOVERY_PIXEL_FORMAT := "BGRA_8888"',
         r'^TARGET_RECOVERY_PIXEL_FORMAT\s*:=\s*"BGRA_8888"\s*$'),
        ("TW_MAX_BRIGHTNESS := 4095",
         r"^\s*override\s+TW_MAX_BRIGHTNESS\s*:=\s*4095\s*$"),
        ("TW_DEFAULT_BRIGHTNESS := 2047",
         r"^\s*override\s+TW_DEFAULT_BRIGHTNESS\s*:=\s*2047\s*$"),
        ("BOARD_SUPER_PARTITION_SIZE := 10598588416",
         r"^BOARD_SUPER_PARTITION_SIZE\s*:=\s*10598588416\s*$"),
        ("BOARD_MAIN_SIZE := 10596491264",
         r"^BOARD_MAIN_SIZE\s*:=\s*10596491264\s*$"),
        ("TARGET_RECOVERY_FSTAB points at recovery.fstab",
         r"^TARGET_RECOVERY_FSTAB\s*:=\s*\$\(DEVICE_PATH\)/recovery/root/system/etc/recovery\.fstab\s*$"),
    ]
    for label, pattern in exact_checks:
        if re.search(pattern, content, re.M):
            print(f"OK: {label}")
        else:
            print(f"FAIL: missing or wrong: {label}")
            ok = False

    for part in ["system_dlkm", "tr_carrier", "tr_company", "tr_mi",
                 "tr_preload", "tr_product", "tr_region", "tr_theme"]:
        if re.search(r"^\s*" + re.escape(part) + r"\s*\\?\s*$", content, re.M):
            print(f"OK: BOARD_MAIN_PARTITION_LIST contains {part}")
        else:
            print(f"FAIL: BOARD_MAIN_PARTITION_LIST missing {part}")
            ok = False

    dtb_size_lines = re.findall(r"^BOARD_DTB_SIZE\s*:=\s*(\d+)\s*$", content, re.M)
    if not dtb_size_lines:
        print("OK: no BOARD_DTB_SIZE override in BoardConfig.mk (A1)")
    elif dtb_size_lines == [str(EXPECTED_DTB_SIZE)]:
        print(f"OK: BOARD_DTB_SIZE := {EXPECTED_DTB_SIZE}")
    else:
        print(f"FAIL: BOARD_DTB_SIZE override is {dtb_size_lines}, "
              f"expected {EXPECTED_DTB_SIZE} or no override")
        ok = False

    return ok


def check_getprop(paths):
    print("=== Getprop Cross-Check (A7) ===")
    ok = True
    if not os.path.exists(paths.getprop):
        print(f"FAIL: getprop.redacted.txt not found: {paths.getprop}")
        return False

    props = {}
    for line in read_lines(paths.getprop):
        m = re.match(r"^\[([^\]]+)\]: \[(.*)\]$", line)
        if m:
            props[m.group(1)] = m.group(2)

    required = {
        "ro.boot.hardware": "mt6835",
        "ro.crypto.state": "encrypted",
        "ro.product.device": "TECNO-KL8",
        "ro.product.model": "TECNO KL8",
        "ro.product.marketname": "TECNO POVA 6 Neo 5G",
        "ro.product.first_api_level": "34",
        "ro.vendor.api_level": "33",
        "ro.board.first_api_level": "33",
    }
    for key, expected in required.items():
        actual = props.get(key)
        if actual != expected:
            print(f"FAIL: {key} = {actual!r}, expected {expected!r}")
            ok = False
        else:
            print(f"OK: {key} = {actual}")

    boot_devices = props.get("ro.boot.boot_devices", "")
    if "112b0000.ufshci" not in boot_devices:
        print(f"FAIL: ro.boot.boot_devices = {boot_devices!r}, "
              f"expected to contain 112b0000.ufshci")
        ok = False
    else:
        print(f"OK: ro.boot.boot_devices contains 112b0000.ufshci")

    stock_name = props.get("ro.product.name")
    if stock_name != "KL8-IN":
        print(f"FAIL: stock ro.product.name = {stock_name!r}, expected 'KL8-IN'")
        ok = False
    else:
        print("OK: stock ro.product.name = KL8-IN "
              "(init_KL8.cpp intentionally overrides it to KL8 per R5)")

    return ok


def check_identity(paths):
    print("=== Identity, Init RC, and Provenance Checks ===")
    ok = True

    init_path = os.path.join(REPO_ROOT, "init/init_KL8.cpp")
    if not os.path.exists(init_path):
        print(f"FAIL: {init_path} not found")
        ok = False
    else:
        props = {}
        for line in read_lines(init_path):
            m = re.search(r'property_override\("([^"]+)",\s*"([^"]+)"\);', line)
            if m:
                props[m.group(1)] = m.group(2)
        required = {
            "ro.product.brand": "TECNO",
            "ro.product.name": "KL8",
            "ro.product.device": "TECNO-KL8",
            "ro.product.model": "TECNO KL8",
            "ro.product.marketname": "TECNO POVA 6 Neo 5G",
            "ro.product.system.device": "TECNO-KL8",
        }
        for key, expected in required.items():
            actual = props.get(key)
            if actual != expected:
                print(f"FAIL: init_KL8.cpp {key} = {actual!r}, expected {expected!r}")
                ok = False
            else:
                print(f"OK: init_KL8.cpp {key} = {actual}")

    rc_path = os.path.join(REPO_ROOT, "recovery/root/init.recovery.mt6835.rc")
    if not os.path.exists(rc_path):
        print(f"FAIL: {rc_path} not found")
        return False

    raw_lines = read_lines(rc_path)
    active = [l.strip() for l in raw_lines if l.strip() and not l.strip().startswith("#")]

    required_rc = [
        "wait /dev/block/platform/soc/112b0000.ufshci",
        "symlink /dev/block/platform/soc/112b0000.ufshci /dev/block/bootdevice",
    ]
    for needle in required_rc:
        if any(needle in line for line in active):
            print(f"OK: init.recovery.mt6835.rc active line: {needle}")
        else:
            print(f"FAIL: init.recovery.mt6835.rc missing active line: {needle}")
            ok = False

    # Resolve active symlink statements transitively. The stock file
    # (analysis/vendor_boot/init.recovery.mt6835.rc:13-22) deliberately creates
    # the eMMC boot compatibility names from sda/sdb and points the by-name
    # preloader links at those names. What matters is the final device, not the
    # absence of intermediate names.
    #
    statements_by_dst = {}
    actions_by_line = {}
    action = None
    for lineno, raw in enumerate(raw_lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0] == "on":
            action = " ".join(parts[1:])
        elif parts[0] in ("import", "service"):
            action = None
        elif len(parts) == 3 and parts[0] == "symlink":
            _, src, dst = parts
            statements_by_dst.setdefault(dst, []).append((lineno, src))
            actions_by_line[lineno] = action

    expected_roots = {
        "/dev/block/by-name/preloader_a": "/dev/block/sda",
        "/dev/block/by-name/preloader_b": "/dev/block/sdb",
        "/dev/block/by-name/preloader_em" + "mc_a": "/dev/block/sda",
        "/dev/block/by-name/preloader_em" + "mc_b": "/dev/block/sdb",
        "/dev/block/by-name/preloader_ufs_a": "/dev/block/sda",
        "/dev/block/by-name/preloader_ufs_b": "/dev/block/sdb",
    }
    boot_slot_roots = {
        "/dev/block/" + "mmcblk0" + "boot0": "/dev/block/sda",
        "/dev/block/" + "mmcblk0" + "boot1": "/dev/block/sdb",
    }

    # The common tree declares these two aliases in both actions with the
    # same mapper targets. Only that exact declaration pair is allowed.
    inherited_targets = {
        "/dev/block/by-name/preloader_raw_a": "/dev/block/mapper/pl_a",
        "/dev/block/by-name/preloader_raw_b": "/dev/block/mapper/pl_b",
    }
    inherited_actions = {"post-fs", "property:persist.vendor.mtk.pl_lnk=1"}
    duplicates = set()
    for dst, stmts in sorted(statements_by_dst.items()):
        if len(stmts) == 1:
            continue
        if (dst in inherited_targets and len(stmts) == 2
                and all(src == inherited_targets[dst] for _, src in stmts)
                and {actions_by_line[lineno] for lineno, _ in stmts} == inherited_actions):
            continue
        duplicates.add(dst)
        detail = ", ".join(f"line {lineno} -> {src}" for lineno, src in stmts)
        print(f"FAIL: init.recovery.mt6835.rc duplicate symlink destination "
              f"{dst} ({len(stmts)} active statements: {detail})")
        ok = False

    # (b) A cycle anywhere in the symlink graph is rejected and named.
    for cycle in find_simple_cycles(statements_by_dst):
        print(f"FAIL: init.recovery.mt6835.rc symlink cycle detected: "
              f"{' -> '.join(cycle + [cycle[0]])}")
        ok = False

    def resolve(dst):
        """Follow the symlink chain that starts at dst.

        Returns (terminal, chain, blocked). blocked is None when the chain
        ends at a device, otherwise it names the reason the chain could not be
        resolved (a cycle or a destination declared more than once). Such a
        chain is already reported above, so the caller must not report it a
        second time as a slot swap.
        """
        chain = []
        cur = dst
        while True:
            if cur in chain:
                return cur, chain, f"cycle through {cur}"
            stmts = statements_by_dst.get(cur)
            if not stmts:
                return cur, chain, None
            if cur in duplicates:
                return cur, chain, f"duplicate destination {cur}"
            chain.append(cur)
            cur = stmts[0][1]

    for dst, expected in expected_roots.items():
        terminal, chain, blocked = resolve(dst)
        name = dst.rsplit("/", 1)[1]
        if blocked:
            print(f"NOTE: init.recovery.mt6835.rc {name} not resolved: {blocked}")
            continue
        if terminal == expected:
            path = " -> ".join(chain + [terminal])
            print(f"OK: init.recovery.mt6835.rc {name} resolves to {terminal} ({path})")
        else:
            print(f"FAIL: init.recovery.mt6835.rc {name} resolves to {terminal}, "
                  f"expected {expected} (slot swap or broken chain)")
            ok = False

    for dst, expected in sorted(boot_slot_roots.items()):
        stmts = statements_by_dst.get(dst)
        if not stmts:
            continue
        src = stmts[0][1]
        terminal, _chain, blocked = resolve(dst)
        if blocked:
            print(f"NOTE: init.recovery.mt6835.rc {dst} not resolved: {blocked}")
            continue
        if terminal != expected:
            print(f"FAIL: init.recovery.mt6835.rc {dst} created without a link to "
                  f"{expected} (resolves to {terminal})")
            ok = False
        else:
            print(f"OK: init.recovery.mt6835.rc {dst} created from {src} and "
                  f"resolves to {expected}")
    if ok:
        print("OK: init.recovery.mt6835.rc preloader links resolve to the correct slot")

    imports = [line.split(None, 1)[1].strip() for line in active
               if line.startswith("import ") and len(line.split(None, 1)) == 2]
    for imp in imports:
        rel = imp.lstrip("/")
        local = os.path.join(REPO_ROOT, "recovery/root", rel)
        common = (os.path.join(paths.common, "recovery/root", rel)
                  if paths.common else None)
        if os.path.exists(local):
            print(f"OK: import {imp} exists in this tree")
        elif common and os.path.exists(common):
            print(f"OK: import {imp} exists in the common tree")
        else:
            print(f"FAIL: import {imp} does not exist in this tree or the common tree")
            ok = False

    required_services = [
        "service mtk.plpath.utils.link /system/bin/mtk_plpath_utils",
        "service vendor.gatekeeper-1-0 /vendor/bin/hw/android.hardware.gatekeeper@1.0-service",
        "service vendor.keymint-trustonic /vendor/bin/hw/android.hardware.security.keymint-service.trustonic",
        "on property:crypto.ready=1",
        "start vendor.keymint-trustonic",
        "on property:hwservicemanager.ready=true",
        "start mobicore",
        "start vendor.gatekeeper-1-0",
    ]
    for needle in required_services:
        if any(needle in line for line in active):
            print(f"OK: TEE/plpath definition present: {needle}")
        else:
            print(f"FAIL: TEE/plpath definition missing: {needle}")
            ok = False

    vs_path = os.path.join(REPO_ROOT, "vendorsetup.sh")
    if not os.path.exists(vs_path):
        print(f"FAIL: {vs_path} not found")
        ok = False
    else:
        vs = open(vs_path, errors="replace").read()
        if AUDITED_COMMON_URL in vs:
            print(f"OK: vendorsetup.sh uses audited common tree URL")
        else:
            print(f"FAIL: vendorsetup.sh does not use {AUDITED_COMMON_URL}")
            ok = False
        if "-b fox_12.1" in vs:
            print("OK: vendorsetup.sh uses branch fox_12.1")
        else:
            print("FAIL: vendorsetup.sh does not use branch fox_12.1")
            ok = False

    readme_path = os.path.join(REPO_ROOT, "README.md")
    if not os.path.exists(readme_path):
        print(f"FAIL: {readme_path} not found")
        ok = False
    else:
        readme = open(readme_path, errors="replace").read()
        readme_low = readme.lower()
        for label, needle in [
            ("audited common commit", EXPECTED_COMMON_COMMIT),
            ("RamaBP credit", "RamaBP"),
            ("template-author credit", "Deva" + "yu"),
            ("not-audited note", "not audited"),
        ]:
            if needle.lower() in readme_low:
                print(f"OK: README.md contains {label}")
            else:
                print(f"FAIL: README.md missing {label}")
                ok = False

    scripts_dir = os.path.join(REPO_ROOT, "scripts")
    home_pattern = re.compile(r"/ho[m]e/")
    for name in sorted(os.listdir(scripts_dir)):
        if not name.endswith((".sh", ".py")):
            continue
        path = os.path.join(scripts_dir, name)
        content = open(path, errors="replace").read()
        if home_pattern.search(content):
            print(f"FAIL: scripts/{name} contains a hard-coded home-directory path")
            ok = False
        else:
            print(f"OK: scripts/{name} has no hard-coded home-directory path")

    cb_path = os.path.join(scripts_dir, "copy-blobs.sh")
    if not os.path.exists(cb_path):
        print(f"FAIL: {cb_path} not found")
        ok = False
    else:
        cb = open(cb_path, errors="replace").read()
        if "KL8_WORK_DIR" in cb:
            print("OK: copy-blobs.sh is parameterized with KL8_WORK_DIR")
        else:
            print("FAIL: copy-blobs.sh does not use KL8_WORK_DIR")
            ok = False

    return ok


def check_hygiene(paths):
    print("=== Hygiene Checks (case-insensitive, tracked text files) ===")
    ok = True
    provenance_allowances = 0
    stock_rc_allowances = 0
    stock_comment_allowances = 0
    binary_skipped = 0
    scanned_files = 0
    try:
        tracked = tracked_files()
    except Exception as e:
        print(f"FAIL: cannot list the tracked files: {e}")
        return False
    if not tracked:
        print("FAIL: git ls-files returned no files, nothing was scanned")
        return False

    stock_rc_lines = []
    if paths.stock_recovery_rc:
        try:
            stock_rc_lines = read_lines(paths.stock_recovery_rc)
        except OSError:
            # Without the stock file, no comment can substantiate a citation.
            pass

    # Occurrences of the six stock link statements, so that a stock statement
    # repeated anywhere in the tree can be reported.
    stock_occurrences = {statement: [] for statement in ALLOWED_EMMC_RC_LINES}

    for rel in tracked:
        path = os.path.join(REPO_ROOT, rel)
        if not os.path.exists(path):
            print(f"FAIL: tracked file is missing from the working tree: {rel}")
            ok = False
            continue
        if is_binary_file(path):
            binary_skipped += 1
            continue
        try:
            lines = read_lines(path)
        except Exception as e:
            print(f"FAIL: cannot read {rel}: {e}")
            ok = False
            continue
        scanned_files += 1
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped in stock_occurrences:
                stock_occurrences[stripped].append(f"{rel}:{lineno}")
            for key, pattern, desc in FORBIDDEN:
                if not pattern.search(line):
                    continue
                if provenance_allowed(key, path, line):
                    provenance_allowances += 1
                    continue
                if emmc_name_allowed(key, pattern, path, line, stock_rc_lines):
                    if stripped.startswith("#"):
                        stock_comment_allowances += 1
                    else:
                        stock_rc_allowances += 1
                    continue
                print(f"FAIL: forbidden {desc} in {rel}:{lineno}: {stripped}")
                ok = False

    # A stock link statement may appear exactly once in the tree. A second
    # copy is a duplicate of a stock statement and is rejected, whether it
    # sits in another position of the rc file or in another file.
    for statement in sorted(stock_occurrences):
        where = stock_occurrences[statement]
        if len(where) > 1:
            print(f"FAIL: stock eMMC link statement appears more than once in the "
                  f"tree: \"{statement}\" ({', '.join(where)})")
            ok = False

    if ok:
        print(f"OK: no forbidden terms in tracked text files "
              f"({scanned_files} files scanned, {binary_skipped} binary files skipped, "
              f"{provenance_allowances} provenance allowances in README.md, "
              f"{stock_rc_allowances} stock link allowances and "
              f"{stock_comment_allowances} cited comment allowances in "
              f"init.recovery.mt6835.rc)")
    return ok


DOC_COMMAND_RE = re.compile(r"^\s*(fastboot|adb|dd)\b", re.I)


def check_docs_no_commands():
    print("=== Docs Command Hygiene ===")
    ok = True
    docs_dir = os.path.join(REPO_ROOT, "docs")
    fence_marker = None
    fence_start = 0
    fence_hits = 0
    in_fence = False
    for name in sorted(os.listdir(docs_dir)):
        if not name.endswith(".md"):
            continue
        path = os.path.join(docs_dir, name)
        in_fence = False
        fence_marker = None
        fence_hits = 0
        for lineno, line in enumerate(read_lines(path), 1):
            stripped = line.strip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                if not in_fence:
                    in_fence = True
                    fence_marker = stripped[:3]
                    fence_start = lineno
                elif stripped[:3] == fence_marker:
                    if fence_hits:
                        print(f"FAIL: docs/{name}:{fence_start}: code fence contains a command line")
                        ok = False
                    in_fence = False
                    fence_marker = None
                    fence_hits = 0
                continue
            if DOC_COMMAND_RE.match(line):
                where = " inside a code fence" if in_fence else ""
                print(f"FAIL: docs/{name}:{lineno}: command line{where}: {line.strip()}")
                ok = False
                if in_fence:
                    fence_hits += 1
    if ok:
        print("OK: no fastboot/adb/dd command lines or command fences in docs/*.md")
    return ok


def check_kernel_report(paths):
    print("=== Kernel Config Report (A13) ===")
    if not os.path.exists(paths.kernel_config):
        print(f"FAIL: kernel.config not found: {paths.kernel_config}")
        return False
    lines = read_lines(paths.kernel_config)
    groups = [
        ("EROFS_FS", r"^CONFIG_EROFS_FS="),
        ("F2FS_FS", r"^CONFIG_F2FS_FS="),
        ("EXT4_FS", r"^CONFIG_EXT4_FS="),
        ("FS_ENCRYPTION", r"^CONFIG_FS_ENCRYPTION="),
        ("FS_VERITY", r"^CONFIG_FS_VERITY="),
        ("BLK_INLINE_ENCRYPTION", r"^CONFIG_BLK_INLINE_ENCRYPTION="),
        ("DM_VERITY", r"^CONFIG_DM_VERITY="),
        ("DM_USER", r"^CONFIG_DM_USER="),
        ("SCSI_UFS (all)", r"^CONFIG_SCSI_UFS"),
        ("MODVERSIONS", r"^CONFIG_MODVERSIONS="),
        ("MODULE_SIG*", r"^CONFIG_MODULE_SIG"),
        ("LOCALVERSION", r"^CONFIG_LOCALVERSION"),
        ("ANDROID_BINDER*", r"^CONFIG_ANDROID_BINDER"),
        ("USB_CONFIGFS*", r"^CONFIG_USB_CONFIGFS"),
    ]
    for label, pattern in groups:
        matches = [(i, line) for i, line in enumerate(lines, 1)
                   if re.search(pattern, line)]
        if matches:
            for i, line in matches:
                print(f"{label}: kernel.config:{i}: {line}")
        else:
            print(f"{label}: not present in file")
    return True


def main():
    parser = argparse.ArgumentParser(
        description="KL8 recovery device tree static verification")
    parser.add_argument("--analysis-dir", default=os.environ.get("KL8_ANALYSIS_DIR"),
                        help="analysis directory (or set KL8_ANALYSIS_DIR)")
    parser.add_argument("--common-tree", default=os.environ.get("KL8_COMMON_TREE"),
                        help="common tree checkout (or set KL8_COMMON_TREE)")
    parser.add_argument("--by-name", help="override by-name.txt path")
    parser.add_argument("--mounts", help="override mounts.txt path")
    parser.add_argument("--getprop", help="override getprop.redacted.txt path")
    parser.add_argument("--kernel-config", help="override kernel.config path")
    parser.add_argument("--stock-load-recovery",
                        help="override stock modules.load.recovery path")
    parser.add_argument("--stock-fstab", help="override stock fstab.mt6835 path")
    parser.add_argument("--scatter", help="override scatter-table.txt path")
    parser.add_argument("--strict-blobs", action="store_true",
                        help="verify .ko and firmware blobs on disk")
    args = parser.parse_args()

    paths = Paths(args)
    results = []
    results.append(("Analysis inputs", check_inputs(paths)))
    if not paths.analysis:
        print("\n=== SOME CHECKS FAILED ===")
        return 1

    results.append(("Modules", check_modules(paths, args.strict_blobs)))
    results.append(("DTB", check_dtb()))
    results.append(("Fstab", check_fstab(paths)))
    results.append(("BoardConfig", check_boardconfig()))
    results.append(("Getprop", check_getprop(paths)))
    results.append(("Identity", check_identity(paths)))
    results.append(("Hygiene", check_hygiene(paths)))
    results.append(("Docs command hygiene", check_docs_no_commands()))
    results.append(("Kernel config report", check_kernel_report(paths)))

    print("\n=== Summary ===")
    for name, ok in results:
        print(f"{'OK' if ok else 'FAIL'}: {name}")
    if all(ok for _, ok in results):
        print("\n=== ALL CHECKS PASSED ===")
        return 0
    print("\n=== SOME CHECKS FAILED ===")
    return 1


if __name__ == "__main__":
    sys.exit(main())
