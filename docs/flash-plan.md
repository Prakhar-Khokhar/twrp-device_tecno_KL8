# KL8 TWRP Flash Plan — Prerequisites & Open Questions (A12)

**Status:** Design document only — no commands to execute.  
**Device:** TECNO POVA 6 Neo 5G (KL8, India build KL8-IN)  
**Bootloader:** LOCKED — flashing not possible until unlocked.  
**Tree Location:** `device/tecno/KL8` (branch `kl8-bringup`)

---

## Prerequisites for Flashing

1. **Bootloader Unlock**
   - Official unlock via TECNO/Transsion (if available) or exploit.
   - `fastboot flashing unlock` or `fastboot oem unlock` required.
   - Warning: unlock wipes userdata.

2. **Working Fastboot/EDL Mode Access**
   - EDL mode (via test points or `fastboot oem edl`) for deep flash if needed.
   - MediaTek DA (Download Agent) compatible with MT6835 (DA_BR.bin from stock).

3. **Host Environment**
   - Linux host with `fastboot`, `adb`, `python3`, `avbtool`, `mkbootimg`, `lpunpack`/`lpdump`.
   - Python deps: `protobuf` (for avbtool), `pycryptodome` (for AVB signing if needed).

4. **Built Artifacts (from this tree)**
   - `recovery.img` (or `boot.img` + `vendor_boot.img` + `dtbo.img` + `init_boot.img` for GKI)
   - `vendor_boot.img` containing recovery ramdisk (single default-type fragment per stock)
   - `dtbo.img` (stock single-entry DTBO overlay)
   - `super_empty.img` (for dynamic partition metadata, optional)

5. **Stock Firmware Blobs (copied via `scripts/copy-blobs.sh`)**
   - 213 kernel modules (5.15.189-android13-8-g8681fab10d16-dirty)
   - 70 vendor firmware files
   - `prebuilt/dtb.img` (181,494 B, dt_table header + FDT v17)

---

## Flash Sequence (Theoretical — Not Tested)

> **WARNING:** Order matters. Do not attempt without unlocked bootloader.

### 1. Flash vbmeta partitions (disable verification for recovery)
```bash
# vbmeta with verification disabled for recovery boot
fastboot flash vbmeta vbmeta.img --disable-verity --disable-verification
fastboot flash vbmeta_system vbmeta_system.img
fastboot flash vbmeta_vendor vbmeta_vendor.img
```

### 2. Flash dtbo (display/camera/sensor overlays)
```bash
fastboot flash dtbo dtbo.img
```

### 3. Flash vendor_boot (contains recovery ramdisk + DTB)
```bash
fastboot flash vendor_boot vendor_boot.img
```

### 4. Flash init_boot (first-stage init + snapuserd)
```bash
fastboot flash init_boot init_boot.img
```

### 5. Flash boot (kernel — required for GKI boot flow)
```bash
fastboot flash boot boot.img
```

### 5b. (Alternative) Flash recovery directly if partition exists
```bash
# KL8 has NO recovery partition (TARGET_NO_RECOVERY=true)
# Recovery boots via vendor_boot ramdisk
```

### 6. Flash super (dynamic partitions) — ONLY for full ROM flash
```bash
# Requires super.img built with lpmake using BOARD_SUPER_PARTITION_SIZE=10598588416
# and BOARD_MAIN_SIZE=10596491264 for main_a/main_b
fastboot flash super super.img
```

### 6b. Flash logical partitions individually (for recovery-only testing)
```bash
# Not applicable — logical partitions are inside super
# Use fastbootd in recovery to flash logical partitions
```

### 7. Boot to Recovery
```bash
fastboot reboot recovery
# Or: fastboot boot vendor_boot.img (if supported)
```

---

## Open Questions & Risks

| # | Question | Impact | Status |
|---|----------|--------|--------|
| 1 | Does stock `vendor_boot.img` single default-type fragment (type 0x1) work with `BOARD_INCLUDE_RECOVERY_RAMDISK_IN_VENDOR_BOOT=true` + `BOARD_MOVE_RECOVERY_RESOURCES_TO_VENDOR_BOOT=true`? | Recovery may not be found at boot if packaging mismatches. | **UNKNOWN** (C7) — cannot test while locked. |
| 2 | Does raw `dtb.img` (181,494 B, dt_table wrapper) boot on MT6835 LK? | Kernel DTB parse failure = no display/storage/PMIC init. | **RISK** — stock uses same blob; common tree expects raw FDT. |
| 3 | Will `PRODUCT_SHIPPING_API_LEVEL=34` / `VNDK=33` build on `fox_12.1` (Android 12.1 base)? | Build may fail VINTF/SELinux checks. | **UNKNOWN** — needs build test. |
| 4 | Does `userdata` `fsverity` + `inlinecrypt` mount in TWRP? | FBE decryption fails if kernel/config mismatched. | **UNKNOWN** — kernel has FS_VERITY=y, BLK_INLINE_ENCRYPTION=y. |
| 5 | Will Trustonic KeyMint (keymint@2.0) work with TWRP's prebuilt `mcDriverDaemon` + `mcRegistry`? | Crypto operations fail; backup/restore broken. | **RISK** — stock TAs differ from common tree (27/31 mismatch). |
| 6 | Does UFS preloader symlink logic in `init.recovery.mt6835.rc` work? | `mtk_plpath_utils` may fail; OTA/super updates broken. | **UNKNOWN** — derived from stock + mtk_plpath_utils.cpp. |
| 7 | Pixel format `BGRA_8888` vs panel `td4160_hdp_dsi_vdo_*_kl8` — correct? | Display corrupted/blank in recovery. | **UNKNOWN** — stock `ro.minui.pixel_format=BGRA_8888`. |
| 8 | Does `tranfs` at `/tranfs` (not `/cache`) work for TWRP logs/OTA? | TWRP may not find cache for logs/sideload. | **DESIGN CHOICE** (A5) — mirrors stock. |
| 9 | `ro.product.name = "KL8"` in init vs stock `KL8-IN` — zip assert issues? | Custom ZIPs may fail assert. | **OPEN** — propose `KL8` or `KL8-IN`. |
| 10 | `TARGET_OTA_ASSERT_DEVICE := TECNO-KL8,KL8` — sufficient for all ZIPs? | OTA sideload may reject package. | **OPEN** — may need `KL8-IN,KL8-OP`. |

---

## Post-Flash Validation (If Bootloader Unlocked)

1. **Recovery boots** → TWRP main menu visible (check pixel format)
2. **Touch works** → `gt9896s.ko` + `omnivision_td4160.ko` + `adaptive-ts.ko` loaded
3. **Display works** → `td4160_hdp_dsi_vdo_*_kl8.ko` + `mediatek-drm` + panel init
4. **Storage mounts** → `/data` decrypts (FBE v2), `/system`, `/vendor`, etc. mount (EROFS)
5. **ADB works** → `sys.usb.configfs=1`, `11201000.usb0` controller
6. **Fastbootd works** → `fastbootd` binary in vendor_boot ramdisk
7. **Backup/Restore** → `dd` of partitions, Tar backup of `/data`
8. **OTA sideload** → `fastboot update rom.zip` via fastbootd

---

## Rollback Plan

If recovery boot fails:
1. Flash stock `vendor_boot.img` + `init_boot.img` + `boot.img` + `dtbo.img` + `vbmeta*.img` via fastboot.
2. Or use EDL mode + MediaTek Flash Tool + stock scatter.xml + `super.img` (full restore).

---

## References

- Device tree: `device/tecno/KL8` (branch `kl8-bringup`)
- Common base: `device/transsion/mt6835-common` (branch `fox_12.1`)
- Evidence: `KL8/analysis/stage4/plan.md`, `KL8/analysis/bootparams.md`, `KL8/analysis/raw/lpdump-India_super.txt`
- Stock blobs: `KL8/work/vendor_boot_0/`, `KL8/work/vendor_a_x/`

---

**DO NOT EXECUTE ANY COMMANDS ABOVE UNTIL BOOTLOADER IS UNLOCKED AND YOU ACCEPT THE RISKS.**