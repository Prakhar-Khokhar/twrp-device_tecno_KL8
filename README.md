## Device config for TWRP TECNO POVA 6 Neo 5G (KL8)

### Common tree provenance

This device tree depends on the audited common tree:

- URL: `https://github.com/RamaBP-Recovery-Project/twrp-device_transsion_mt6835-common`
- Branch: `fox_12.1`
- Audited commit: `79379df5b0c962734cb9c2a4ed0e875c4175cd6e`

`vendorsetup.sh` clones exactly that URL and branch.

### Template provenance

The initial device tree was imported from the KL8h template tree at
commit `282bf65958d14a0b777d912152f04d59e35d46eb`.

The original template's `vendorsetup.sh` pointed at a DevAyu fork that has NOT been audited; that fork is no longer used.

### Credits and licence

- RamaBP (Rama Bondan Prakoso) — `twrp-device_transsion_mt6835-common`.
- DevAyu — original KL8h template (not audited).

The files imported from the common tree and the template retain their
upstream copyright headers and SPDX licence identifiers. New KL8 changes
are provided under the same Apache-2.0 terms.
