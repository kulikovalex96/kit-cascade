# Building the V1.0 source

Use a separate working directory, not an installed KIT host. Obtain the exact official Xray-linux-64.zip asset for v26.11.9 from https://github.com/XTLS/Xray-core/releases/tag/v26.11.9 . The required SHA256 is `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`.

From the source root, with the destination file not already present:

```sh
python3 -B build_release.py /absolute/path/Xray-linux-64.zip /absolute/path/new/KIT-Cascade.run
```

The builder enforces the Xray archive pin. Preserve the embedded `INSTALL.md` and `NOTICE.md` exactly; external `INSTALL.txt` is the current user guide. The accepted installer SHA256 is `1413d0e77ae08d665d4d2eb4381234605695245d7cc7e61c632fa063b76bf6f1`. Different Python/zlib versions may yield different bytes. Do not overwrite the accepted installer on mismatch. This document does not claim a new reproducible-build test or authorize redistribution of third-party binary assets.

The historical wording in embedded files is retained to preserve the accepted payload. Current public release status and licensing are described in the external README and notices.
