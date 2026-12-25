<p align="center">
  <img src="docs/images/iosstore_cli_cover_banner.jpg" alt="iosstore-cli banner" width="100%" />
</p>

<h1 align="center">iosstore-cli</h1>

<p align="center">
  <strong>100% Pure-Go, Zero-CGO, Zero-Emulator iOS App Store Downloader &amp; Offline FairPlay Decryptor</strong>
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> | <a href="README_CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://github.com/zhaoboy9692/iosstore-cli-go/releases"><img src="https://img.shields.io/github/v/release/zhaoboy9692/iosstore-cli-go?color=00ADD8" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.25+" />
  <img src="https://img.shields.io/badge/CGO-0-2ea44f" alt="CGO_ENABLED=0" />
  <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows-informational" alt="Platforms" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" /></a>
</p>

---

## Overview

`iosstore-cli` is a standalone command-line tool built **entirely with the Go standard library** (`CGO_ENABLED=0`, ~7.7 MB single binary). It implements the complete iOS App Store authentication, signing, download, and offline FairPlay IPA decryption workflow without requiring any C bindings, closed-source framework downloads, or ARM64 emulators.

## Key Features

- **100% Pure Go & Zero CGO**: Depends exclusively on the Go standard library — no emulators, no bytecode VMs, no embedded `.bin`/`.zlib` blobs, and zero runtime framework downloads.
- **Cross-Platform Single Binary**: Prebuilt releases and `CGO_ENABLED=0` builds for **macOS (Apple Silicon & Intel)**, **Linux (amd64 & arm64)**, and **Windows (amd64 & arm64)**.
- **Complete App Store Protocol Stack**:
  - Apple ID login with **pure-Go native SMS / Voice 2FA** (GrandSlam SRP-6a + `DSID=-2` CoreADI provisioning + interactive trusted phone picker by ID or last 2 digits + PET exchange), trusted-device 2FA, account status, and logout;
  - Pure-Go **Apple SAP v200** certificate verification, handshake, and action signature generation;
  - Pure-Go **Apple ADI** device provisioning (`StartProvisioning` / `EndProvisioning`), online `Synchronize`, arbitrary valid `f2` (`492..516B`) `adi.pb` unpacking, and `X-Apple-AMD` / `X-Apple-AMD-M` generation;
  - Pure-Go **212-byte FairPlay KBSync** generator (`AES-128-ECB` + `MD5` + `AES-128-CBC` + `HMAC-SHA1`) supporting `ent/download` and standard download endpoints;
  - Historical version listing (`versions`), automatic free-app license acquisition, and IPA downloading (`download`).
- **FairPlay Authorization Export & Offline Decryption**:
  - Pure-Go `export-auth`: reads local `SC Info.sidb` and burned-in `IOMACAddress` (via macOS IORegistry) on an Apple Silicon Mac to export a self-verified `.fpauth` file;
  - Pure-Go `decrypt`: offline FairPlay IPA decryption on any platform (macOS / Linux / Windows) with full CodeDirectory SHA-1 & SHA-256 plaintext page verification.

## Architecture

<p align="center">
  <img src="docs/images/iosstore_cli_architecture.png" alt="iosstore-cli Architecture" width="100%" />
</p>

| Module | Description |
| --- | --- |
| `cmd/iosstore-cli` | Standalone CLI entry point (human-readable and `--json` structured output) |
| `engine` | Session orchestration, pure-Go default providers, and unified JSON call boundary |
| `store` | App Store login, license acquisition, version lookup, download, and AMD challenge protocol |
| `sap` | Pure-Go SAP v200 certificate validation, handshake, and action signing |
| `adi` | Pure-Go ADI provisioning, synchronization, `adi.pb` unpacking, and AMD/AMD-M calculation |
| `fairplay` | Pure-Go 212B KBSync generator, `.fpauth` export/import, SINF key recovery, IPA decryption, and verification |
| `core` | HTTP client, Plist/JSON/ZIP codecs, crypto helpers, and secure private file storage |

### 212-Byte KBSync Cryptographic Pipeline

<p align="center">
  <img src="docs/images/iosstore_cli_kbsync_pipeline.png" alt="212-Byte KBSync Pipeline" width="100%" />
</p>

## Installation

### Prebuilt Binaries

Download the latest archive for your OS/architecture from the [Releases](https://github.com/zhaoboy9692/iosstore-cli-go/releases) page (`darwin`, `linux`, `windows` × `amd64`, `arm64`) and verify with `SHA256SUMS.txt`:

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

### Build from Source

Requires **Go 1.25+**:

```bash
git clone https://github.com/zhaoboy9692/iosstore-cli-go.git
cd iosstore-cli-go
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o iosstore-cli ./cmd/iosstore-cli
```

Run the full race-detector test suite across all modules:

```bash
go test -race ./core ./adi ./sap ./fairplay ./store ./engine ./cmd/iosstore-cli
```

## Usage

All commands support `--json` for machine-readable output.

```bash
# Inspect runtime environment and pure-Go provider readiness
./iosstore-cli env
./iosstore-cli prepare

# Sign in to Apple ID (password can also be passed via IOSSTORE_PASSWORD or interactive prompt)
./iosstore-cli login <apple-id> --password <password> --code <2fa-code>

# Native SMS / Voice 2FA login (lists trusted phones with last 2 digits when multiple exist)
./iosstore-cli login <apple-id> --list-phones
./iosstore-cli login <apple-id> --sms
./iosstore-cli login <apple-id> --sms --phone-id 1 --sms-mode sms
./iosstore-cli account

# List available versions and download an IPA (auto-acquires free app licenses)
./iosstore-cli versions <app-id|bundle-id>
./iosstore-cli download <app-id|bundle-id> --out ./out

# Export and verify FairPlay authorization (.fpauth) on an Apple Silicon Mac
sudo ./iosstore-cli export-auth -f -o ./authorization.fpauth
./iosstore-cli export-auth --verify ./authorization.fpauth

# Import authorization and decrypt IPAs offline on any platform
./iosstore-cli import-auth ./authorization.fpauth --replace
./iosstore-cli decrypt ./out/app.ipa --out ./out/app.decrypted.ipa --report ./out/report.json
./iosstore-cli inspect ./out/app.decrypted.ipa
```

## Acknowledgments

We gratefully acknowledge the open-source and security research community for their foundational work on iOS App Store protocols and FairPlay formats, including:

- [WindySha/iOSStore](https://github.com/WindySha/iOSStore)
- [ipatool](https://github.com/majd/ipatool) and related open-source projects
- The App Store SAP / ADI and FairPlay security research community

## License

Released under the [MIT License](LICENSE). Intended solely for lawful personal research, app backup, and authorized security testing.
