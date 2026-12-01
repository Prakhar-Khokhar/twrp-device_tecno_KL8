#!/usr/bin/env bash
# Run from the root of an existing recovery source checkout.
set -euo pipefail

revision=79379df5b0c962734cb9c2a4ed0e875c4175cd6e
destination=device/transsion/mt6835-common
url=https://github.com/RamaBP-Recovery-Project/twrp-device_transsion_mt6835-common.git

if [[ ! -f build/envsetup.sh || ! -d .repo ]]; then
    echo 'Run this script from the root of a synced recovery source checkout.' >&2
    exit 1
fi
if [[ -e "$destination" ]]; then
    echo "$destination already exists; inspect it and select commit $revision manually." >&2
    exit 1
fi
mkdir -p "$(dirname "$destination")"
git clone --branch fox_12.1 "$url" "$destination"
git -C "$destination" checkout --detach "$revision"
printf 'Common tree prepared at %s\n' "$revision"
