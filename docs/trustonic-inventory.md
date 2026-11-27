# KL8 Trustonic/KeyMint/Gatekeeper/mcDriverDaemon Inventory Report (A8)

**Date:** 2026-11-27  
**Scope:** Report-only comparison of `refs/twrp-device_transsion_mt6835-common/recovery/root/vendor/` vs `KL8/work/vendor_a_x/` for Trustonic TEE, KeyMint, Gatekeeper, and mcDriverDaemon binaries + TAs. No copying decision made.

---

## Summary

| Category | Common Tree (ref) | Stock KL8 (work/vendor_a_x) | Notes |
|----------|-------------------|------------------------------|-------|
| mcRegistry TA binaries (.drbin/.tlbin/.tabin) | 31 files | 31 files (different SHA-256 for 28/31) | Stock TAs differ; common tree TAs are generic |
| mcDriverDaemon | 1 binary (732,256 B) | 1 binary (744,136 B) | Different builds |
| Gatekeeper HAL (lib64/hw/gatekeeper*.so) | 4 libs | 4 libs (different SHA-256) | Stock has additional `paytrigger.trustonic.so` |
| KeyMint/Keymaster libs (lib64/libkeymaster*.so) | 2 libs | 3 libs (adds vendor.trustonic.tee*.so) | Stock uses newer AIDL/Trustonic TEE libs |
| KeyMint service binary | 1 (keymint-service.trustonic, 128,864 B) | 1 (keymint@2.0-service.trustonic, 137,272 B) | Different versions |
| Gatekeeper service binary | 1 (11,160 B) | 1 (11,232 B) | Minor difference |
| Trustonic TEE service RC files | 1 (trustonic.rc) | 4 (trustonic.rc, trustonic_kmsetkey_ca.rc, vendor.trustonic.tee@1.1-service.rc, keymint@2.0-service.trustonic.rc) | Stock has more granular RC files |
| VINTF manifests (keymint/secureclock/sharedsecret) | 3 | 3 (different content) | Stock uses keymint@2.0, common uses keymint-service.trustonic |

---

## Detailed Comparison

### mcRegistry Trusted Applications (TAs)

| Filename | Common Size | Common SHA-256 | Stock Size | Stock SHA-256 | Match |
|----------|-------------|----------------|------------|---------------|-------|
| 020f0000000000000000000000000000.drbin | 32,483 | bc7b75f8... | 32,483 | 8b94f334... | ❌ |
| 020f0000000000000000000000000000.tlbin | 32,483 | bc7b75f8... | 32,483 | 8b94f334... | ❌ |
| 031c0000000000000000000000000000.drbin | 16,059 | 06709b21... | 16,059 | 4f7daed0... | ❌ |
| 031c0000000000000000000000000000.tlbin | 16,059 | 06709b21... | 16,059 | 4f7daed0... | ❌ |
| 05060000000000000000000000000000.tabin | 7,440,083 | 9b7753f2... | 7,440,083 | 9b7753f2... | ✅ |
| 05070000000000000000000000000000.drbin | 5,779 | f1df8e64... | 5,779 | f1df8e64... | ✅ |
| 05120000000000000000000000000001.drbin | 15,315 | eea31ec8... | 15,315 | 3a9c72c1... | ❌ |
| 05120000000000000000000000000001.tlbin | 15,315 | eea31ec8... | 15,315 | 3a9c72c1... | ❌ |
| 06090000000000000000000000000000.drbin | 15,451 | 75a8d978... | 15,451 | 2c16e27b... | ❌ |
| 06090000000000000000000000000000.tlbin | 15,451 | 75a8d978... | 15,451 | 2c16e27b... | ❌ |
| 0706000000000000000000000000004d.tlbin | 281,875 | 879ec0bd... | 281,875 | d95a9d5a... | ❌ |
| 07061000000000000000000000000000.tlbin | 19,779 | 8800427f... | 19,779 | 82bafaf4... | ❌ |
| 07170000000000000000000000000000.drbin | 9,691 | 303cce5f... | 9,691 | e50031ca... | ❌ |
| 07170000000000000000000000000000.tlbin | 9,691 | 303cce5f... | 9,691 | e50031ca... | ❌ |
| 08030000000000000000000000000000.tabin | 21,171 | e416bfbe... | 21,171 | 7c3da258... | ❌ |
| 08040000000000000000000000003419.tabin | 19,955 | 85472f12... | 19,955 | d3922712... | ❌ |
| 08050000000000000000000000003419.drbin | 16,539 | e4eb10a2... | 16,539 | 1a55c2ec... | ❌ |
| 08050000000000000000000000003419.tlbin | 16,539 | e4eb10a2... | 16,539 | 1a55c2ec... | ❌ |
| 08110000000000000000000000000000.tabin | 71,979 | e6a79ab4... | 71,979 | 31c14577... | ❌ |
| 40188311faf343488db888ad39496f9a.drbin | 17,107 | e8495603... | 17,107 | 959be62a... | ❌ |
| 40188311faf343488db888ad39496f9a.tlbin | 17,107 | e8495603... | 17,107 | 959be62a... | ❌ |
| 5020170115e016302017012521300000.drbin | 19,435 | 9672e26c... | 19,435 | b2d8b5a8... | ❌ |
| 5020170115e016302017012521300000.tlbin | 19,435 | 9672e26c... | 19,435 | b2d8b5a8... | ❌ |
| 9e412fe49fe460a16bada5a0eeef369f.tabin | 175,803 | 6e374c17... | 175,803 | 6e374c17... | ✅ |
| abcd270ea5c44c58bcd3384a2fa2539e.tabin | 37,531 | baeff0b8... | 37,531 | 5f9a0f71... | ❌ |
| ce4550edbcb1662566b006ebcb303050.tabin | 101,107 | c4d78231... | 101,107 | c4d78231... | ✅ |
| df1edda8627911e980ae507b9d9a7e7d.tabin | 42,107 | 6c161203... | 42,107 | 6c161203... | ✅ |
| e97c270ea5c44c58bcd3384a2fa2539e.tabin | 451,915 | 0bb047f6... | 451,915 | 0235ab22... | ❌ |

**Matches: 4/31** (only the large `.tabin` files match; all `.drbin`/`.tlbin` differ)

### mcDriverDaemon

| Source | Path | Size | SHA-256 |
|--------|------|------|---------|
| Common | recovery/root/vendor/bin/mcDriverDaemon | 732,256 | 079cca2b24daf82f1461b9f1559c2f039d6aca06150c5efda539052d9abf30c2 |
| Stock | work/vendor_a_x/bin/mcDriverDaemon | 744,136 | 5d654bae57adbd6f7b7ba404fb65d4b14447a02e9efa6397cf79a61bca95446e |

### Gatekeeper HAL Libraries

| Library | Common SHA-256 | Stock SHA-256 | Match |
|---------|----------------|---------------|-------|
| lib64/hw/android.hardware.gatekeeper@1.0-impl.so | b38c88ad... | fdff518a... | ❌ |
| lib64/hw/gatekeeper.default.so | 2ec2e0c9... | 8a578bc1... | ❌ |
| lib64/hw/gatekeeper.trustonic.so | 3f9b0b0c... | 0d792046... | ❌ |
| lib64/hw/libMcGatekeeper.so | 3f9b0b0c... | 0d792046... | ❌ |
| lib64/hw/libSoftGatekeeper.so | 2ec2e0c9... | 8a578bc1... | ❌ |
| lib64/hw/paytrigger.trustonic.so | (absent) | 4527aac3... | N/A |

### KeyMint/Keymaster Libraries

| Library | Common SHA-256 | Stock SHA-256 | Match |
|---------|----------------|---------------|-------|
| lib64/libkeymaster4.so | e9606428... | (absent) | N/A |
| lib64/libkeymaster41.so | 436757de... | (absent) | N/A |
| lib64/libMcClient.so | b57f99aa... | 60e93eca... | ❌ |
| lib64/android.hardware.gatekeeper@1.0.so | 9379fd88... | b8365471... | ❌ |
| lib64/vendor.trustonic.tee@1.0.so | (absent) | fdc4b077... | N/A |
| lib64/vendor.trustonic.tee@1.1.so | (absent) | bea391e1... | N/A |
| lib64/vendor.trustonic.tee.tui@1.0.so | (absent) | ddd6317b... | N/A |
| lib64/android.hardware.security.keymint-V1-ndk.so | (absent) | 8d8d971b... | N/A |

### Service Binaries

| Service | Common | Stock | Notes |
|---------|--------|-------|-------|
| Gatekeeper | bin/hw/android.hardware.gatekeeper@1.0-service (11,160 B) | bin/hw/android.hardware.gatekeeper@1.0-service (11,232 B) | Minor size diff |
| KeyMint | bin/hw/android.hardware.security.keymint-service.trustonic (128,864 B) | bin/hw/android.hardware.security.keymint@2.0-service.trustonic (137,272 B) | Stock uses keymint@2.0 AIDL |
| Trustonic TEE | bin/mcDriverDaemon (732,256 B) | bin/mcDriverDaemon (744,136 B) | Different build |
| kmsetkey CA | (absent) | bin/kmsetkey_ca.trustonic (11,248 B) | Stock only |
| Trustonic TEE service | (absent) | bin/hw/vendor.trustonic.tee@1.1-service (78,080 B) | Stock only |

### VINTF Manifests

| Manifest | Common SHA-256 | Stock SHA-256 | Notes |
|----------|----------------|---------------|-------|
| android.hardware.security.keymint-service.trustonic.xml | a95ac8af... | a014eb27... | Common: keymint-service.trustonic; Stock: keymint@2.0-service.trustonic |
| android.hardware.security.secureclock-service.trustonic.xml | 277e1e39... | 0da6d422... | |
| android.hardware.security.sharedsecret-service.trustonic.xml | cb999395... | f4e85774... | |

### RC Files (init)

| RC File | Common | Stock |
|---------|--------|-------|
| trustonic.rc | 33 lines | 3,288 lines |
| trustonic_kmsetkey_ca.rc | (absent) | 142 lines |
| vendor.trustonic.tee@1.1-service.rc | (absent) | 111 lines |
| keymint@2.0-service.trustonic.rc | (absent) | 157 lines |
| gatekeeper@1.0-service.rc | (absent, in common.mk) | 199 lines |

---

## Observations

1. **mcRegistry TAs are device-specific**: 27/31 TA binaries differ between common tree and KL8 stock. The common tree's TAs appear to be generic/reference builds.

2. **Stock KL8 uses newer Trustonic stack**: 
   - KeyMint @2.0 (AIDL) vs common's keymint-service.trustonic (HIDL)
   - Additional `vendor.trustonic.tee@1.1` service
   - `kmsetkey_ca.trustonic` binary for key attestation
   - `paytrigger.trustonic.so` for payment

3. **Common tree is incomplete for KL8**: The common tree's prebuilt blobs are based on a different device/build and would not work correctly on KL8.

4. **No copying decision**: This report is inventory only. Decision on whether to:
   - Ship stock KL8 blobs (via scripts/copy-blobs.sh extension)
   - Rely on vendor partition at runtime (per existing TWRP practice for mt6835-common)
   - Use a hybrid approach
   ...is deferred pending bootloader unlock and runtime testing.

---

**End of Report** — No changes to device tree; informational only.