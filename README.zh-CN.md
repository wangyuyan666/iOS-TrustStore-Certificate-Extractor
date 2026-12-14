# iOS TrustStore 证书提取工具

这是一个只读的 macOS 命令行工具，用于从**未加密**的 Finder/iTunes iPhone
本地备份中提取 `ProtectedDomain/trustd/private/TrustStore.sqlite3` 数据库里的
X.509 证书。

它适用于检查和导出这样的证书：原始描述文件可能已经不存在，但证书仍残留在
iOS 系统信任库中。

> **默认文档语言为英文**，请查看 [`README.md`](README.md)。
> 本文件为简体中文说明。

## 功能

- 接受直接包含 `Manifest.db` 的设备备份目录；也接受仅包含一个设备备份的父目录。
- 通过 `Manifest.db` 定位 `ProtectedDomain` 中的 TrustStore 数据库。
- 根据 `fileID` 定位备份中的实际文件。
- 读取 `tsettings.data` 字段，并使用 OpenSSL 验证 DER 编码的 X.509 证书。
- 导出证书，并生成包含 Subject、Issuer、CA 标记和 SHA-256 指纹的报告。
- 仅使用 Python 标准库，不需要安装第三方 Python 包。
- **不会**修改备份，也不会连接或修改 iPhone。

## 环境要求

- macOS（或具有兼容 iOS 备份目录结构的 Unix-like 环境）
- Python 3.7 或更高版本
- `openssl` 命令可在 `PATH` 中找到
- **未加密**的 Finder/iTunes iPhone 本地备份

检查环境：

```bash
python3 --version
openssl version
```

## 创建 iPhone 备份

1. 使用数据线连接 iPhone 和 Mac。
2. 打开 Finder 并选择 iPhone。
3. 在「通用」页面选择将 iPhone 上的所有数据备份到此 Mac。
4. 本工具要求使用**未加密**的本地备份。
5. 点击「立即备份」，等待备份完成。

备份目录通常包含：

```text
<设备备份目录>/
├── Info.plist
├── Manifest.db
├── Manifest.plist
├── Status.plist
├── 00/
├── 01/
└── ...
```

运行时传入直接包含 `Manifest.db` 的目录。

## 使用方法

```bash
python3 extract_ios_truststore_certs.py "/path/to/device-backup"
```

示例：

```bash
python3 extract_ios_truststore_certs.py \
  "/Users/peter/Library/Application Support/MobileSync/Backup/设备备份ID"
```

也可以传入只包含一个设备备份子目录的父目录：

```bash
python3 extract_ios_truststore_certs.py \
  "/Users/peter/Library/Application Support/MobileSync/Backup"
```

脚本始终将当前工作目录切换为脚本所在目录，所有输出均写入脚本旁边的
`output/` 目录。

## 输出内容

脚本会在脚本所在目录创建 `output/`：

```text
ios-truststore-certificate-extractor/
├── extract_ios_truststore_certs.py
├── README.md
├── README.zh-CN.md
└── output/
    ├── TrustStore-Protected.sqlite3
    ├── TrustStore-Protected_row7_9956938e7dbc.crt
    └── report.txt
```

实际证书文件名由数据库 row ID 和证书指纹决定。

- `TrustStore-Protected.sqlite3`：提取出的 TrustStore 数据库副本。
- `*.crt`：DER 编码的 X.509 证书。虽然扩展名是 `.crt`，内容仍然是 DER，不是 PEM。
- `report.txt`：提取结果及证书元数据。

验证导出的证书：

```bash
openssl x509 \
  -inform DER \
  -in "output/TrustStore-Protected_row7_9956938e7dbc.crt" \
  -noout -subject -issuer -fingerprint -sha256
```

## 在 iPhone 上手动清理（可选）

这是独立的手动步骤。脚本只负责提取证书，不会在设备上安装或删除任何内容。

有一个 iOS 27.0.1 的实际案例通过重新安装并移除描述文件成功清除了残留证书：

1. 根据 `report.txt` 中的 Subject 和 SHA-256 指纹确认目标证书。
2. 通过 AirDrop 等方式将对应 `.crt` 文件发送到 iPhone。
3. 在 iPhone 上打开证书文件，按系统提示下载/安装描述文件。
4. 进入「设置 → 通用 → VPN 与设备管理」，确认下载的描述文件包含目标证书。
5. 安装描述文件。仅为此次清理操作，**不要开启证书的完全信任**。
6. 返回「VPN 与设备管理」，移除刚刚安装的描述文件。
7. 重启 iPhone，检查「设置 → 通用 → 关于本机 → 证书信任设置」。

**重要：** 这是有实际案例的变通方法，不是 Apple 官方支持或保证对所有设备有效的清理方式。
不同 iOS 版本和证书状态可能导致结果不同。如果页面显示的不是目标证书或目标描述文件，
请停止操作，不要移除其他描述文件。修改设备配置前请保留备份。

## 安全与隐私

- 脚本以只读方式打开备份，不会修改 `Manifest.db` 或备份文件。
- 脚本本身不会修改 iPhone。
- 导出的 TrustStore 数据库可能包含多张证书及其他信任设置，请将 `output/` 视为可能包含敏感信息的目录。
- 未检查内容和分享权限前，不要公开发布 `output/` 目录或其中的证书。
- `.gitignore` 已排除 `output/`，降低误将提取数据提交到 Git 的风险。

## 限制

- 不支持加密备份。
- 备份中必须实际存在目标 `TrustStore.sqlite3` 文件。`Manifest.db` 中存在记录，并不代表文件实体一定存在。
- 当前脚本依赖本文说明的 `Files` 和 `tsettings` 表结构。Apple 未来可能调整 iOS 备份或 TrustStore 格式。
- 脚本优先选择精确路径
  `ProtectedDomain/trustd/private/TrustStore.sqlite3`，不会修改 `KeychainDomain` 数据库。
- 脚本只导出 `data` 字段可被解析为 DER X.509 证书的记录；其他或不支持的数据会被提示并跳过。

## 故障排查

### 找不到 `openssl`

请确保 OpenSSL 已安装且位于 `PATH` 中，然后执行：

```bash
openssl version
```

### 找不到 `ProtectedDomain` TrustStore 记录

请确认参数指向包含 `Manifest.db` 的设备备份目录，而不是任意文件夹或不完整的备份副本。

### Manifest 中有记录，但找不到对应文件

脚本按以下路径查找文件：

```text
<备份目录>/<fileID 前两位>/<fileID>
```

请使用完整的 Finder 备份目录，并等待备份完成。

### 备份已加密

请在 Finder 中重新创建未加密的本地备份。本工具不会解密备份，也不会尝试恢复备份密码。

## 许可证

当前压缩包不包含许可证文件。公开仓库前，请根据你的意愿添加合适的开源许可证。
