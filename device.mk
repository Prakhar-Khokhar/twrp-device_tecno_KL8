#
# Copyright (C) 2022 The LineageOS Project
#
# SPDX-License-Identifier: Apache-2.0
#

# Inherit from mt6835-common
$(call inherit-product, device/transsion/mt6835-common/common.mk)

# API levels (C5 / A11): override common.mk values (31) with KL8 stock values
# ro.product.first_api_level = 34 (Android 14) — analysis/device/product-props.txt:4
# ro.vendor.api_level = 33 — analysis/device/product-props.txt:1
# ro.board.first_api_level = 33 — analysis/device/product-props.txt:1
# VNDK version 33 — analysis/device/vendor-matrix.xml:38, erofs_extract/vendor_build.prop:226,795
PRODUCT_SHIPPING_API_LEVEL := 34
PRODUCT_TARGET_VNDK_VERSION := 33

PRODUCT_PROPERTY_OVERRIDES += \
    ro.vendor.api_level=33 \
    ro.board.first_api_level=33