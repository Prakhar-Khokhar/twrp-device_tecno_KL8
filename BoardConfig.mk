#
# Copyright (C) 2022 The LineageOS Project
#
# SPDX-License-Identifier: Apache-2.0
#

DEVICE_PATH := device/tecno/KL8

# Inherit from mt6835-common
include device/transsion/mt6835-common/BoardConfigCommon.mk

# Assert
TARGET_OTA_ASSERT_DEVICE := TECNO-KL8,KL8

# Brightness (stock max_brightness = 4095)
override TW_DEFAULT_BRIGHTNESS := 2047
override TW_MAX_BRIGHTNESS := 4095

# Init
TARGET_INIT_VENDOR_LIB := libinit_KL8
TARGET_RECOVERY_DEVICE_MODULES += libinit_KL8

# TWRP Configs
TW_DEVICE_VERSION := KL8

# KL8-specific overrides (per evidence)

# C6 / A1: Use stock vendor_boot DTB blob (181,494 bytes, dt_table magic 0xd7b7ab1e,
# one entry with embedded FDT sha256=fd909db8...)
# Do NOT override BOARD_DTB_SIZE from common (209018) — keep stock vendor_boot DTB size
# TARGET_PREBUILT_DTB is set in common to $(DEVICE_PATH)/prebuilt/dtb.img

# C2: Super partition sizes (India build, KL8-IN)
# Verified: analysis/raw/lpdump-India_super.txt:184,194
BOARD_SUPER_PARTITION_SIZE := 10598588416
BOARD_MAIN_SIZE := 10596491264
# Keep BOARD_SUPER_PARTITION_GROUPS := main (common tree) — build adds _a/_b

# Add system_dlkm and all 7 tr_* partitions to main partition list
BOARD_MAIN_PARTITION_LIST += \
    system_dlkm \
    tr_carrier \
    tr_company \
    tr_mi \
    tr_preload \
    tr_product \
    tr_region \
    tr_theme

# C5: KL8 shipped with Android 14 (API 34). OrangeFox fox_12.1 builds on
# platform SDK 32, so do not inherit that branch's SDK as the board's SDK level.
# Keep the board System SDK version aligned with the device's actual launch API.
BOARD_SYSTEMSDK_VERSIONS := 34

# KL8 recovery fstab (EROFS-only logicals, system_dlkm + 7 tr_*, userdata fsverity + 112b0000.ufshci)
TARGET_RECOVERY_FSTAB := $(DEVICE_PATH)/recovery/root/system/etc/recovery.fstab

# Pixel format (A4): BGRA_8888 per stock vendor_build.prop ro.minui.pixel_format
TARGET_RECOVERY_PIXEL_FORMAT := "BGRA_8888"
