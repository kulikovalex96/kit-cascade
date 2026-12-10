# KIT Cascade V1.0

<p align="center">
  <img src="assets/logo.png" alt="KIT Cascade" width="600">
</p>

[Русский](README.ru.md)

**Self-hosted two-node VLESS TCP/RAW REALITY XTLS Vision cascade.**

Manage client profiles and maintain your own two-server network from an interactive command-line interface, without a separate web panel or database. KIT is free and open source under the MIT license for its own code. VPS hosting and other third-party services are separate costs.

## Download KIT Cascade V1.0

**[⬇ Download ready-to-use ZIP — 16.95 MB](https://github.com/kulikovalex96/kit-cascade/releases/download/v1.0.0/KIT-Cascade-V1.0-RELEASE-REVIEW.zip)**

[⬇ KIT-Cascade.run installer](https://github.com/kulikovalex96/kit-cascade/releases/download/v1.0.0/KIT-Cascade.run) · [Russian guide](INSTALL.txt) · [English guide](INSTALL.en.txt) · [SHA256](SHA256SUMS.txt) · [All releases](https://github.com/kulikovalex96/kit-cascade/releases)

Alternatively, use **Code → Download ZIP**: the `main` branch archive contains the V1.0 installer, both guides, checksums and source code. For installation, use `KIT-Cascade.run` and `INSTALL.en.txt` (or `INSTALL.txt`).

V1.0 installer SHA256:

```
1413d0e77ae08d665d4d2eb4381234605695245d7cc7e61c632fa063b76bf6f1
```

Compare the hash against a trusted source before running the installer. The repository-root `SHA256SUMS.txt` covers the installer and guides; `SHA256SUMS` covers the entire repository file set except itself. The release ZIP retains its own unchanged manifest.

## Architecture

```mermaid
flowchart TD
    A["Client: phone / TV / PC"] -->|"VLESS REALITY"| B["EDGE — server in Russia"]
    B -->|"Inter-node connection"| C["EGRESS — server abroad"]
    C --> D["Internet — freedom of choice"]
```

| Component | Purpose |
|---|---|
| **Client** | A phone, tablet, computer, smart TV or another device on which a compatible app is available: HAPP, Hiddify, v2rayNG and others. The user imports their VLESS profile. |
| **EDGE (VPS 1)** | Entry node: accepts connections, manages client profiles and forwards user traffic to EGRESS. |
| **EGRESS (VPS 2)** | Exit node: receives traffic from EDGE and provides internet access through its public IPv4 address. |

Servers in Russia and abroad are an example of a two-node topology, not a mandatory KIT requirement. Both nodes use Xray-core 26.11.9. The same standalone installer supports both roles.

The specific client version and platform must support **VLESS TCP/RAW REALITY XTLS Vision**. The listed apps are examples, not a compatibility guarantee for all versions and devices. See the verified scenarios below.

## Features

- Guided installation and maintenance.
- Create, revoke and retrieve existing client profiles, including links and QR codes.
- Interface-wide traffic counters (not per-user billing).
- Role-specific backups and recovery, subject to environment requirements.
- EGRESS replacement and supported IPv4 changes.

## Requirements

Two amd64 VPS instances with public IPv4 addresses, root access and signed package repositories. Target OS: Ubuntu 24.04 / 26.04. Compatibility with every provider or network environment is not guaranteed. Clients must support VLESS, TCP/RAW, REALITY and XTLS Vision.

## Installation and maintenance

The original Russian user guide is [INSTALL.txt](INSTALL.txt); the English companion is [INSTALL.en.txt](INSTALL.en.txt). Use only a trusted release and verify the installer hash before running it. A checksum alone is not a digital signature. See [documentation notes](docs/USER-GUIDE-NOTES.md) for clarifications and compatibility.

## Verification status

V1.0 was installed by upgrading both nodes from 09-RC1. The developer verified preservation of existing profiles and state, nondecreasing traffic counters, retrieval and import of an existing profile, creation of backups for both roles, and a working client connection after the EGRESS upgrade. An independent HTTPS and exit-IP check after the EDGE upgrade and off-server backup storage were not separately confirmed.

Clean installation of V1.0, live recovery/cleanup, EGRESS replacement/IPv4 changes and maximum-load scenarios have not yet been practically verified for this version. Local automated tests are not a substitute for live acceptance. Recovery requires compatible interfaces, the previous IPv4 and service UID, prepared dependencies and no installed KIT. A new EDGE IPv4 does not automatically preserve old IP-based links. Backups contain secrets and are not encrypted.

## Client compatibility

During earlier testing (09-RC1), v2rayNG 2.4.5 (Android) and HAPP 6.5.0 (iOS) worked. We encountered connectivity issues with HAPP 4.13.0 for Android using an older Xray core. The exact cause was not established. If you experience similar issues, consider trying a client with a more recent Xray core. These observations do not imply that older cores are generally incompatible.

## Source and build

See [build documentation](docs/BUILD.md). Original embedded documentation is retained unchanged for build fidelity.

## Licensing and security

Original KIT code is licensed under the [MIT License](LICENSE), Copyright (c) 2026 Kulikov Tech. Third-party components retain their own licenses. See [third-party notices](THIRD_PARTY_NOTICES.md), [supplemental licenses](licenses/supplement/README.md) and [security guidance](SECURITY.md). The accepted standalone installer is available at the root of `main` and through [Releases](https://github.com/kulikovalex96/kit-cascade/releases). Completeness of certain license notices and exact historical geodata revisions have not been independently established; see the supplement.
