#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <android-base/properties.h>

#define _REALLY_INCLUDE_SYS__SYSTEM_PROPERTIES_H_
#include <sys/_system_properties.h>

using android::base::GetProperty;
using std::string;

void property_override(string prop, string value)
{
    auto pi = (prop_info *)__system_property_find(prop.c_str());

    if (pi != nullptr)
        __system_property_update(pi, value.c_str(), value.size());
    else
        __system_property_add(prop.c_str(), prop.size(), value.c_str(), value.size());
}

void vendor_load_properties()
{
    // Base product properties (matching KL8 stock values from analysis/device/product-props.txt)
    property_override("ro.product.brand", "TECNO");
    property_override("ro.product.name", "KL8");        // Proposed value for confirmation (stock shows KL8-IN)
    property_override("ro.product.device", "TECNO-KL8");
    property_override("ro.product.model", "TECNO KL8");
    property_override("ro.product.marketname", "TECNO POVA 6 Neo 5G");

    // System partition properties (avoid the loop concatenation bug from KL8h template)
    property_override("ro.product.system.device", "TECNO-KL8");

    // Vendor/ODM partitions (match stock ro.product.vendor.name = KL8-OP, etc.)
    property_override("ro.product.vendor.brand", "TECNO");
    property_override("ro.product.vendor.name", "KL8-OP");
    property_override("ro.product.vendor.device", "TECNO-KL8");
    property_override("ro.product.vendor.model", "TECNO KL8");

    property_override("ro.product.odm.brand", "TECNO");
    property_override("ro.product.odm.name", "KL8-OP");
    property_override("ro.product.odm.device", "TECNO-KL8");
    property_override("ro.product.odm.model", "TECNO KL8");

    property_override("ro.product.odm_dlkm.brand", "TECNO");
    property_override("ro.product.odm_dlkm.name", "KL8-OP");
    property_override("ro.product.odm_dlkm.device", "TECNO-KL8");
    property_override("ro.product.odm_dlkm.model", "TECNO KL8");
}