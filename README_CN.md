<p align="center">
  <img src="docs/images/iosstore_cli_cover_banner.jpg" alt="iosstore-cli 封面图" width="100%" />
</p>

<h1 align="center">iosstore-cli</h1>

<p align="center">
  <strong>100% 纯 Go · 零 CGO · 零模拟器的 iOS App Store 下载与 FairPlay 离线解密命令行工具</strong>
</p>

<p align="center">
  <a href="README.md">English</a> | <a href="README_CN.md"><strong>简体中文</strong></a>
</p>

<p align="center">
  <a href="https://github.com/zhaoboy9692/iosstore-cli-go/releases"><img src="https://img.shields.io/github/v/release/zhaoboy9692/iosstore-cli-go?color=00ADD8" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.25+" />
  <img src="https://img.shields.io/badge/CGO-0-2ea44f" alt="CGO_ENABLED=0" />
  <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows-informational" alt="支持平台" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" /></a>
</p>

---

## 项目简介

`iosstore-cli` 是一个**完全基于 Go 标准库构建**（`CGO_ENABLED=0`，单文件仅约 7.7 MB）的独立命令行工具。它在不依赖任何 C 动态库、闭源框架镜像或 ARM64 指令模拟器的前提下，完整实现了 iOS App Store 登录、签名、下载与 FairPlay 离线解密全流程。

## 核心特性

- **100% 纯 Go 零 CGO**：仅依赖 Go 标准库，零指令模拟器、零字节码虚拟机、零 `.bin`/`.zlib` 嵌入资产、运行期 0 闭源框架下载。
- **全平台单文件交付**：提供 **macOS（Apple Silicon / Intel）**、**Linux（amd64 / arm64）**、**Windows（amd64 / arm64）** 六平台预编译发行包。
- **App Store 完整协议栈支持**：
  - 账号登录（支持**纯 Go 原生短信/语音 2FA**：GrandSlam SRP-6a + `DSID=-2` CoreADI 注册 + 多手机号按编号或尾号后 2 位交互选择 + 完整 PET 换票，以及受信任设备弹窗 2FA）、状态查询与注销；
  - 纯 Go **Apple SAP v200** 证书链校验、在线握手与动作签名；
  - 纯 Go **Apple ADI** 设备认证（在线 `StartProvisioning` / `EndProvisioning` / `Synchronize`、任意合法 `f2` 布局 `492..516B` 的 `adi.pb` 解包与 `X-Apple-AMD` / `X-Apple-AMD-M` 计算）；
  - 纯 Go **212 字节 FairPlay KBSync** 生成（标准 `AES-128-ECB` + `MD5` + `AES-128-CBC` + `HMAC-SHA1`，支持 `ent/download` 与标准下载通道）；
  - 应用历史版本查询（`versions`）、免费应用自动获取许可与 IPA 下载（`download`）。
- **FairPlay 授权导出与离线脱壳**：
  - 纯 Go `export-auth`：在 Apple 芯片 Mac 上读取本机 `SC Info.sidb` 与 IORegistry 烧录硬件标识，导出并加密自校验 `.fpauth` 授权文件；
  - 纯 Go `decrypt`：导入 `.fpauth` 后，在 macOS / Linux / Windows 任意平台实现零硬件依赖的离线 FairPlay IPA 解密与 CodeDirectory SHA-1/SHA-256 明文全页校验。

## 架构概览

<p align="center">
  <img src="docs/images/iosstore_cli_architecture.png" alt="iosstore-cli 架构全景" width="100%" />
</p>

| 模块 | 说明 |
| --- | --- |
| `cmd/iosstore-cli` | 独立 CLI 入口（支持人类可读输出与 `--json` 结构化输出） |
| `engine` | 会话编排、默认纯 Go 提供方与统一 JSON 调用边界 |
| `store` | App Store 登录、购置、版本查询、下载与 AMD 挑战协议 |
| `sap` | 纯 Go SAP v200 证书校验、握手与动作签名 |
| `adi` | 纯 Go ADI 设备配置、同步、`adi.pb` 解包与 AMD/AMD-M 计算 |
| `fairplay` | 纯 Go 212B KBSync 生成、授权导出/导入、SINF 密钥恢复、IPA 解密与校验 |
| `core` | 底层 HTTP、Plist/JSON/ZIP 编解码、密码学与私有文件安全存储 |

### 212 字节 KBSync 密码学流水线

<p align="center">
  <img src="docs/images/iosstore_cli_kbsync_pipeline.png" alt="212 字节 KBSync 密码学流水线" width="100%" />
</p>

## 安装与构建

### 下载预编译发行包

前往 [Releases](https://github.com/zhaoboy9692/iosstore-cli-go/releases) 页面下载对应系统与架构的压缩包（支持 `darwin` / `linux` / `windows` × `amd64` / `arm64`），可使用 `SHA256SUMS.txt` 校验完整性：

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

### 从源码编译

需要 **Go 1.25+**：

```bash
git clone https://github.com/zhaoboy9692/iosstore-cli-go.git
cd iosstore-cli-go
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o iosstore-cli ./cmd/iosstore-cli
```

运行全模块竞态测试：

```bash
go test -race ./core ./adi ./sap ./fairplay ./store ./engine ./cmd/iosstore-cli
```

## 常用命令

所有命令均支持 `--json` 以输出结构化 JSON 结果。

```bash
# 查看运行环境与纯 Go 提供方状态
./iosstore-cli env
./iosstore-cli prepare

# 登录 Apple ID（密码也支持通过 IOSSTORE_PASSWORD 环境变量或交互输入）
./iosstore-cli login <apple-id> --password <password> --code <2fa-code>

# 原生短信/语音 2FA 登录（多手机号自动列出尾号后 2 位，可直接输编号或尾号后 2 位选择）
./iosstore-cli login <apple-id> --list-phones
./iosstore-cli login <apple-id> --sms
./iosstore-cli login <apple-id> --sms --phone-id 1 --sms-mode sms
./iosstore-cli account

# 查询历史版本并下载 IPA（免费应用自动获取许可）
./iosstore-cli versions <app-id|bundle-id>
./iosstore-cli download <app-id|bundle-id> --out ./out

# 在 Apple 芯片 Mac 上导出并校验 FairPlay 授权 (.fpauth)
sudo ./iosstore-cli export-auth -f -o ./authorization.fpauth
./iosstore-cli export-auth --verify ./authorization.fpauth

# 在任意平台导入授权并离线脱壳与校验
./iosstore-cli import-auth ./authorization.fpauth --replace
./iosstore-cli decrypt ./out/app.ipa --out ./out/app.decrypted.ipa --report ./out/report.json
./iosstore-cli inspect ./out/app.decrypted.ipa
```

## 致谢

感谢开源社区在 iOS App Store 协议与 FairPlay 格式研究方面所做的贡献，包括但不限于：

- [WindySha/iOSStore](https://github.com/WindySha/iOSStore)
- [ipatool](https://github.com/majd/ipatool) 及相关开源社区项目
- App Store SAP / ADI 与 FairPlay 协议安全研究社区

## 许可证

本项目基于 [MIT License](LICENSE) 开源。仅供合法的个人研究、应用备份与授权测试使用。
