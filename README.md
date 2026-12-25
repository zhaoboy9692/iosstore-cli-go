# iosstore-cli

纯 Go（`CGO_ENABLED=0`、零第三方 C 依赖、零模拟器）实现的 iOS App Store 下载与 FairPlay 离线解密命令行工具。

## 核心特性

- **100% 纯 Go 零 CGO**：仅依赖 Go 标准库，无需安装或下载任何闭源框架镜像或 ARM64 指令模拟器。
- **App Store 完整协议支持**：
  - 账号登录（支持双因素认证 2FA）、状态查询与注销；
  - 纯 Go Apple SAP v200 在线握手与请求签名；
  - 纯 Go Apple ADI 设备认证（支持在线 `StartProvisioning` / `EndProvisioning` / `Synchronize` 及任意合法 `f2` 布局 `492..516B` 的 `adi.pb` 解包）；
  - 纯 Go FairPlay KBSync 生成（212 字节 `AES-128-ECB` + `MD5` + `AES-128-CBC` + `HMAC-SHA1`，支持 `ent/download` 与标准下载通道）；
  - 应用历史版本查询、免费应用自动获取许可与 IPA 下载。
- **FairPlay 离线解密与授权导出**：
  - 纯 Go `export-auth`：在 Apple 芯片 Mac 上读取本机 `SC Info.sidb` 与硬件标识，导出并加密自校验 `.fpauth` 授权文件；
  - 纯 Go `decrypt`：基于 `.fpauth` 实现零硬件依赖的离线 FairPlay IPA 解密与 CodeDirectory SHA-1/SHA-256 明文完整性校验。

## 架构概览

| 模块 | 说明 |
| --- | --- |
| `cmd/iosstore-cli` | 独立 CLI 入口（支持人类可读输出与 `--json` 结构化输出） |
| `engine` | 会话编排、默认纯 Go 提供方与统一 JSON 调用边界 |
| `store` | App Store 登录、购置、版本查询、下载与 AMD 挑战协议 |
| `sap` | 纯 Go SAP v200 证书校验、握手与动作签名 |
| `adi` | 纯 Go ADI 设备配置、同步、`adi.pb` 解包与 AMD/AMD-M 计算 |
| `fairplay` | 纯 Go FairPlay KBSync 生成、授权导出/导入、SINF 密钥恢复、IPA 解密与校验 |
| `core` | 底层 HTTP、Plist/JSON 编解码、密码学与私有文件安全存储 |

## 快速构建

需要 Go 1.25+：

```bash
CGO_ENABLED=0 go build -o iosstore-cli ./cmd/iosstore-cli
```

运行全量竞态测试：

```bash
go test -race ./core ./adi ./sap ./fairplay ./store ./engine ./cmd/iosstore-cli
```

## 常用命令

```bash
# 查看运行环境与授权状态
./iosstore-cli env
./iosstore-cli prepare

# 登录 Apple ID（支持 2FA）
./iosstore-cli login <apple-id> --password <password> --code <2fa-code>
./iosstore-cli account

# 查询历史版本并下载 IPA
./iosstore-cli versions <app-id|bundle-id>
./iosstore-cli download <app-id|bundle-id> --out ./out

# 在 Apple 芯片 Mac 上导出并校验 FairPlay 授权 (.fpauth)
sudo ./iosstore-cli export-auth -f -o ./authorization.fpauth
./iosstore-cli export-auth --verify ./authorization.fpauth

# 导入授权并离线解密 IPA
./iosstore-cli import-auth ./authorization.fpauth --replace
./iosstore-cli decrypt ./out/app.ipa --out ./out/app.decrypted.ipa --report ./out/report.json
./iosstore-cli inspect ./out/app.decrypted.ipa
```

所有命令均支持 `--json` 以输出结构化 JSON 结果。

## 致谢 / Acknowledgments

感谢开源社区在 iOS App Store 协议与 FairPlay 格式分析方面所做的研究与贡献，包括但不限于：

- [WindySha/iOSStore](https://github.com/WindySha/iOSStore)
- [ipatool](https://github.com/majd/ipatool) 及相关开源社区项目
- App Store SAP / ADI 与 FairPlay 协议安全研究社区

## 许可证

本项目基于 [MIT License](LICENSE) 开源。仅供合法的个人研究、应用备份与授权测试使用。
