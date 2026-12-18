#
# Copyright (C) 2022 The LineageOS Project
#
# SPDX-License-Identifier: Apache-2.0
#

# Inherit from mt6835-common
$(call inherit-product, device/transsion/mt6835-common/common.mk)

# Build the recovery against OrangeFox fox_12.1's Android 12L system SDK (32).
# This branch's system SDK snapshots stop at 32; the stock device API remains
# represented by its vendor properties and VNDK version below.
PRODUCT_SHIPPING_API_LEVEL := 32
# VNDK version 33 — stock vendor-matrix.xml / vendor_build.prop
PRODUCT_TARGET_VNDK_VERSION := 33

PRODUCT_PROPERTY_OVERRIDES += \
    ro.vendor.api_level=33 \
    ro.board.first_api_level=33
