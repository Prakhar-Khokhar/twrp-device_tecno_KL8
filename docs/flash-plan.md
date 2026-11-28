# KL8 TWRP Flash Plan — Prerequisites & Open Questions (A12)

**Status:** Design document only — no commands to execute; this file contains no command lines or command blocks.  
**Device:** TECNO POVA 6 Neo 5G (KL8, India build KL8-IN)  
**Bootloader:** LOCKED — flashing not possible until unlocked.  
**Tree Location:** `device/tecno/KL8` (branch `kl8-bringup`)

---

## Prerequisites

1. **Bootloader unlock through the vendor-supported route.** Official unlock via TECNO/Transsion is preferred when available. MediaTek hardware does not have Qualcomm EDL mode; the MediaTek low-level recovery path is BROM/preloader mode. No test-point procedure is part of this plan. Unlocking wipes userdata.
2. **Host tooling.** A Linux host with the standard Android image inspection and flashing utilities, plus the Python tooling used by the analysis scripts. No build or flash was performed while writing this document.
3. **Built artifacts from this tree.** Recovery ramdisk inside `vendor_boot`, `init_boot`, `boot`, `dtbo`, and the verification metadata that matches them. The stock `dt_table` DTB blob is committed unchanged per A1; its format is not a risk item.
4. **Stock evidence and blobs.** The stock firmware, manifests, and analysis evidence already on disk. Blobs are populated by the copy script and are not tracked in Git.
5. **Scope boundary.** This is a recovery bring-up plan. Dynamic partition metadata and `super` images are out of scope for a recovery; no step below writes them.

---

## Flashing steps described in prose (not to be executed)

1. Confirm the bootloader is unlocked and that the images match this device and its active slot before any write.
2. Place the device into the vendor-supported bootloader mode. The MediaTek low-level equivalent of Qualcomm EDL is BROM/preloader mode; do not use test-point procedures.
3. Verify image identities, sizes, and hashes against the manifests and stock evidence before any write.
4. Write the verification metadata first, then the boot-chain images, then the image carrying the recovery ramdisk. Do not write dynamic partition metadata or a `super` image for a recovery-only exercise.
5. Boot through the normal device boot chain. Recovery lives inside the `vendor_boot` ramdisk; there is no valid standalone way to boot a `vendor_boot` image directly, so no such shortcut is proposed.
6. Validate recovery by observing boot, touch, display, storage mounts, and debug access. None of these observations is verified until an actual unlocked device is available.
7. If a restore is required, use the vendor-supported stock image set and the documented MediaTek BROM/preloader tooling. No test-point procedure is proposed.

---

## Risks and open questions

| # | Question | Impact | Status |
|---|----------|--------|--------|
| 1 | Does the single default-type `vendor_boot` ramdisk packaging work with the common tree's recovery flags? | Recovery may not be found at boot if packaging mismatches. | **UNKNOWN** (C7) — cannot test while locked. |
| 2 | Will API level 34 and VNDK 33 build on the `fox_12.1` base? | Build may fail VINTF/SELinux checks. | **UNKNOWN** — needs a build test. |
| 3 | Does `userdata` with `fsverity` and `inlinecrypt` mount in TWRP? | FBE decryption may fail if kernel flags differ. | **UNKNOWN** — kernel has `FS_VERITY=y` and `BLK_INLINE_ENCRYPTION=y`. |
| 4 | Will the Trustonic KeyMint stack work with TWRP's prebuilt TEE components? | Crypto operations may fail; backup/restore may be broken. | **RISK** — see `docs/trustonic-inventory.md` and stage-5 comparison; no copying decision yet. |
| 5 | Does the UFS preloader symlink logic work in recovery? | The plpath helper may fail; OTA/super updates may be broken. | **UNKNOWN** — derived from stock plus the helper source. |
| 6 | Is `BGRA_8888` the correct pixel format for the KL8 panel? | Display may be corrupt or blank in recovery. | **UNKNOWN** — stock reports `BGRA_8888`. |
| 7 | Does mounting `tranfs` at `/tranfs` rather than `/cache` work for TWRP logs and sideload? | TWRP may not find a cache location. | **DESIGN CHOICE** (A5) — mirrors stock. |
| 8 | Is the `ro.product.name` override correct for OTA ZIP asserts? | Custom ZIPs may fail their assert. | **OPEN** — 'KL8' is in use pending confirmation. |
| 9 | Is the device assert list sufficient for all ZIPs? | OTA sideload may reject a package. | **OPEN** — may need additional values. |

---

## Post-flash validation (if the bootloader is unlocked)

Observe recovery boot, touch, display, storage decryption and mounts, debug access, backup and restore, and OTA sideload. Record each observation; none is presumed from static analysis.

---

## Rollback considerations

If recovery boot fails, restore the vendor-supported stock image set using the documented MediaTek BROM/preloader tooling. Dynamic partitions are outside the recovery scope and are not part of this rollback plan.

---

## References

- Device tree: `device/tecno/KL8` (branch `kl8-bringup`)
- Common base: `device/transsion/mt6835-common` (branch `fox_12.1`)
- Evidence: `KL8/analysis/stage4/plan.md`, `KL8/analysis/bootparams.md`, `KL8/analysis/raw/lpdump-India_super.txt`
- Stock blobs: `KL8/work/vendor_boot_0/`, `KL8/work/vendor_a_x/`
- Stage-5 TEE correction: `KL8/analysis/stage5/t1-inventory.md`, `KL8/analysis/stage5/t4-tee-comparison.md`

---

**DO NOT EXECUTE ANY COMMANDS ABOVE UNTIL BOOTLOADER IS UNLOCKED AND YOU ACCEPT THE RISKS.**
