## Device config for TWRP TECNO POVA 6 Neo 5G (KL8)

### Common tree provenance

This device tree depends on the audited common tree:

- URL: `https://github.com/RamaBP-Recovery-Project/twrp-device_transsion_mt6835-common`
- Branch: `fox_12.1`
- Audited commit: `79379df5b0c962734cb9c2a4ed0e875c4175cd6e`

`vendorsetup.sh` clones exactly that URL and branch.

### Build handoff

This repository is a device tree, not a complete recovery source checkout.
The recommended starting point is OrangeFox `fox_12.1`, using the official
[build guide](https://wiki.orangefox.tech/dev/building) and its sync script.
The common tree has OrangeFox A12+ configuration. Compatibility and exact
source revisions have not yet been verified with a build: record `repo manifest
-r` after syncing so the build can be reproduced.

In the root of the synced recovery source, place this repository at
`device/tecno/KL8`. From the same root, run:

```bash
bash device/tecno/KL8/scripts/setup-common.sh
```

The script clones the common tree and checks out the audited commit; it refuses
to replace an existing directory. The stock DTB, 213 kernel modules and 70
firmware files are included in the tree. `scripts/copy-blobs.sh` can restore
them from matching extracted stock files and verifies their sizes and hashes.

The common tree's `vendorsetup.sh` can clone `external/gflags` and apply a
recovery patch; inspect its commands and their applicability to the selected
source before running it. Confirm the build host dependencies and build target
against that source's instructions. Do not treat a successful build as proof
that the image is safe to flash or that decryption works.

### Template provenance

The initial device tree was imported from the KL8h template tree at
commit `282bf65958d14a0b777d912152f04d59e35d46eb`.

The original template's `vendorsetup.sh` pointed at a DevAyu fork; that fork is NOT audited and is no longer used.

### Credits and licence

- RamaBP (Rama Bondan Prakoso) — `twrp-device_transsion_mt6835-common`.
- DevAyu — original KL8h template (not audited).

The files imported from the common tree and the template retain their
upstream copyright headers and SPDX licence identifiers. New KL8 changes
are provided under the same Apache-2.0 terms.
