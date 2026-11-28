# KL8 Trustonic/KeyMint/Gatekeeper/mcDriverDaemon Inventory Report (A8)

**Status:** Corrected, report-only comparison. No stock Trustonic binary or TA has been copied into this tree, and no copying decision has been made.

**Scope:** `work/vendor_a_x` compared with the audited common tree's recovery vendor root for Trustonic TEE, KeyMint, Gatekeeper, `mcDriverDaemon`, and `mcRegistry` trusted applications. Only static names, sizes, and hashes were inspected; no stock binary was executed.

---

## Correction record

The earlier version of this report contained two incorrect claims. Both are superseded by the stage-5 evidence:

1. **TA counts.** The earlier prose claimed 31 TAs with 27 differing. Stage 5 found that both `app/mcRegistry` directories contain exactly 28 regular files with the same 28 basenames: 23 differ in SHA-256 and 5 are byte-identical. Evidence: `analysis/stage5/t1-inventory.md:14` — "The stock Trustonic registry directory contains exactly **28 regular files** and 28 total entries; it contains no symlinks."; `analysis/stage5/t4-tee-comparison.md:10` — "**23 of 28** same-name registry artifacts have different SHA-256 values; **5 of 28** are byte-identical." See also `analysis/stage5/t4-tee-comparison.md:8-9`.

2. **KeyMint interface generation.** The earlier prose described stock as AIDL and the common stack as HIDL. Both KeyMint services are AIDL-based: stock is an explicit V2 AIDL service, common is a V1-platform AIDL service, and the common init file carries stale HIDL Keymaster tags although its binary is AIDL-based. Evidence: `analysis/stage5/t4-tee-comparison.md:201` — "Stock service: `android.hardware.security.keymint@2.0-service.trustonic`; requires `android.hardware.security.keymint-V2-ndk.so` ...; VINTF declares explicit KeyMint AIDL version 2."; `:202` — "Common service: `android.hardware.security.keymint-service.trustonic`; requires `android.hardware.security.keymint-V1-ndk_platform.so` ..."; `:204` — "The common init declares HIDL `android.hardware.keymaster@4.0` and `4.1` interfaces ... although the binary is AIDL-based"; `:205` — "stock is an explicit V2 AIDL service; common is a V1-platform AIDL service with stale/mismatched HIDL init tags."

The earlier report's inconsistent "4/31" match count and "27/31" difference count are not repeated as facts. Its 28-row per-file table remains consistent with the stage-5 count and is not restated here; the stage-5 reports carry full sizes and SHA-256 values.

---

## Verified artifact summary (unchanged from the earlier inventory)

| Artifact | Stock (`work/vendor_a_x`) | Common tree |
|---|---|---|
| `bin/mcDriverDaemon` | 744,136 bytes, SHA-256 `5d654bae57adbd6f7b7ba404fb65d4b14447a02e9efa6397cf79a61bca95446e` | 732,256 bytes, SHA-256 `079cca2b24daf82f1461b9f1559c2f039d6aca06150c5efda539052d9abf30c2` |
| Gatekeeper service | `bin/hw/android.hardware.gatekeeper@1.0-service`, 11,232 bytes | `bin/hw/android.hardware.gatekeeper@1.0-service`, 11,160 bytes |
| KeyMint service | `bin/hw/android.hardware.security.keymint@2.0-service.trustonic`, 137,272 bytes | `bin/hw/android.hardware.security.keymint-service.trustonic`, 128,864 bytes |
| `app/mcRegistry` regular files | 28 | 28 (23 differing hashes, 5 identical) |

Both stacks also declare HIDL `android.hardware.gatekeeper@1.0::IGatekeeper/default`; that is separate from the KeyMint AIDL generation difference described above (`analysis/stage5/t4-tee-comparison.md:209`).

---

## Open decision

This document is inventory only. A decision on whether to ship stock KL8 Trustonic files, rely on the vendor partition at runtime, or use a hybrid approach is deferred pending bootloader unlock and runtime testing. No stock Trustonic file has been added to this device tree.

---

**End of report** — no binary was copied, no build was run, and no device was accessed.
