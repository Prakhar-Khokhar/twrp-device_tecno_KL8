#
# Copyright (C) 2022 The LineageOS Project
#
# SPDX-License-Identifier: Apache-2.0
#

# Inherit from TECNO-KL8 device
$(call inherit-product, device/tecno/KL8/device.mk)

# Inherit some common TWRP stuff.
$(call inherit-product, vendor/twrp/config/common.mk)

# Product Specifics
PRODUCT_NAME := twrp_KL8
PRODUCT_DEVICE := KL8
PRODUCT_BRAND := TECNO
PRODUCT_MODEL := TECNO KL8
PRODUCT_MANUFACTURER := TECNO

PRODUCT_GMS_CLIENTID_BASE := android-tecno

# OF_MAINTAINER: omitted (awaiting maintainer assignment)