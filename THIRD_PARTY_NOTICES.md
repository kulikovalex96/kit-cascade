# Third-party notices — KIT Cascade V1.0

**Draft for review — not yet a redistribution clearance.**

The MIT license in `LICENSE` covers original KIT Cascade code and documentation only.
Copyright (c) 2026 Kulikov Tech. Third-party components retain their
own licenses and copyright notices. No license grant for third-party components
is made by KIT Cascade.

## Xray-core v26.11.9 (Linux amd64)

- Upstream: https://github.com/XTLS/Xray-core
- Release: https://github.com/XTLS/Xray-core/releases/tag/v26.11.9
- Corresponding tagged source: https://github.com/XTLS/Xray-core/tree/v26.11.9
- Source archive: https://github.com/XTLS/Xray-core/archive/refs/tags/v26.11.9.tar.gz
- Upstream build workflow: https://github.com/XTLS/Xray-core/blob/v26.11.9/.github/workflows/release.yml
- Original binary archive: https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip
- SHA-256: `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82` (matches official release asset digest checked 2026-12-10).
- License: Mozilla Public License 2.0; original text retained inside the upstream archive and copied unchanged to `licenses/Xray-core-MPL-2.0.txt`.
- The upstream archive, including its README, is embedded without modification in the accepted installer.
- Linked Go modules: see `licenses/Xray-linked-modules.tsv`, extracted from binary build metadata without executing Xray. This inventory is not a complete license/attribution review. Go toolchain reported by metadata: go1.27.3. Preserve all applicable upstream dependency notices before redistribution.

## GeoIP and GeoSite

The tagged upstream asset-update workflow identifies XTLS/Xray-rules-dat as the source of GeoIP Lite and GeoSite Standard. It downloads moving release-branch assets, so the exact historical data revision cannot be inferred solely from the Xray tag.

- Workflow: https://github.com/XTLS/Xray-core/blob/v26.11.9/.github/workflows/scheduled-assets-update.yml
- Project and credits: https://github.com/XTLS/Xray-rules-dat
- Historical releases: https://github.com/XTLS/Xray-rules-dat/releases
- GeoIP sources/build instructions: https://github.com/XTLS/Xray-rules-dat/tree/geoip
- GeoSite sources/build instructions: https://github.com/XTLS/Xray-rules-dat/tree/geosite
- Project licenses: https://github.com/XTLS/Xray-rules-dat/blob/main/LICENSE ; https://github.com/XTLS/Xray-rules-dat/blob/main/LICENSE-GeoSite ; https://github.com/XTLS/Xray-rules-dat/blob/main/LICENSE-GeoSite-inherit
- IPinfo Lite attribution (where applicable): IP address data powered by IPinfo (https://ipinfo.io). CC BY-SA 4.0: https://creativecommons.org/licenses/by-sa/4.0/ . See https://ipinfo.io/developers/ipinfo-lite-database .

Actual embedded hashes:

- `geoip.dat`: `283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4`
- `geosite.dat`: `daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7`
- `xray`: `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`

Exact matching historical geodata source commits, source availability, licenses of
all incorporated data, and any required attributions remain to be verified.
Current upstream documentation describes GPL-3.0 and MIT tools and inherited data
terms; it is not evidence that every embedded historical data file is MIT or GPL.
Do not distribute the binary bundle based on this draft alone.

## System dependencies

APT-installed system packages are not bundled in the installer. Their respective
licenses apply. This notice does not relicense those packages.

## Build fidelity

`NOTICE.md` in the source tree is an original build input; the same bytes are
inside KIT-Cascade.run. Keep that file unchanged when reproducing V1.0. This
external notice is separate from the embedded historical notice. Final release
notices must accompany binary downloads and clarify the historical wording.
