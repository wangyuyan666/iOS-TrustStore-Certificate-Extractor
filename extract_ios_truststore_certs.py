#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
从未加密的 Finder/iTunes iPhone 备份中提取 ProtectedDomain 的 TrustStore 证书。

用法：
    python3 extract_ios_truststore_certs.py "/path/to/device-backup-folder"

也可以传入只包含一个设备备份目录的 Backup 父目录。

脚本始终以脚本所在目录作为工作目录，所有输出写入脚本旁边的 output/。
脚本只读取备份，不修改备份、不修改 iPhone，也不会自动安装或删除证书。
"""

import argparse
import hashlib
import os
import plistlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, Optional, Tuple
from urllib.parse import quote


SCRIPT_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = SCRIPT_DIR / "output"


def load_plist(path):
    """读取 plist；文件不存在时返回 None。"""
    if not path.is_file():
        return None
    try:
        with path.open("rb") as f:
            value = plistlib.load(f)
        return value if isinstance(value, dict) else None
    except Exception as exc:
        raise RuntimeError("无法读取 {}: {}".format(path.name, exc))


def resolve_backup_dir(raw_path):
    """允许传入设备备份目录，或只包含一个设备备份的父目录。"""
    p = Path(raw_path).expanduser()
    if not p.is_absolute():
        p = SCRIPT_DIR / p
    p = p.resolve()

    if not p.is_dir():
        raise RuntimeError("备份目录不存在或不是目录：{}".format(p))

    if (p / "Manifest.db").is_file():
        return p

    candidates = sorted({x.parent for x in p.glob("*/Manifest.db")})
    if len(candidates) == 1:
        print("检测到设备备份子目录：{}".format(candidates[0]))
        return candidates[0]

    if len(candidates) > 1:
        names = "\n  ".join(str(x) for x in candidates)
        raise RuntimeError(
            "指定目录下存在多个设备备份。请把参数改为其中一个包含 Manifest.db 的设备目录：\n  "
            + names
        )

    raise RuntimeError("目录中没有找到 Manifest.db：{}".format(p))


def sqlite_readonly(path):
    """以只读模式打开 SQLite，避免意外修改备份数据库。"""
    uri = "file:" + quote(str(path), safe="/") + "?mode=ro"
    try:
        return sqlite3.connect(uri, uri=True)
    except sqlite3.Error as exc:
        raise RuntimeError(
            "无法以只读方式打开 SQLite 数据库 {}: {}".format(path, exc)
        )


def find_truststore_record(manifest_db):
    """从 Manifest.db 中定位 ProtectedDomain 的系统 TrustStore。"""
    conn = sqlite_readonly(manifest_db)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if "Files" not in tables:
            raise RuntimeError(
                "Manifest.db 中没有 Files 表，备份格式可能不受支持或备份已加密。"
            )

        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(Files)")
        }
        required = {"domain", "relativePath", "fileID", "flags"}
        if not required.issubset(columns):
            missing = sorted(required - columns)
            raise RuntimeError(
                "Manifest.db 的 Files 表缺少字段：{}".format(missing)
            )

        rows = conn.execute(
            """
            SELECT domain, relativePath, fileID, flags
            FROM Files
            WHERE lower(relativePath) LIKE '%truststore.sqlite3%'
              AND flags = 1
            ORDER BY
              CASE WHEN domain = 'ProtectedDomain' THEN 0 ELSE 1 END,
              relativePath
            """
        ).fetchall()

    except sqlite3.Error as exc:
        raise RuntimeError("查询 Manifest.db 失败：{}".format(exc))
    finally:
        conn.close()

    protected = [row for row in rows if row[0] == "ProtectedDomain"]
    exact = [
        row for row in protected
        if row[1].lower() == "trustd/private/truststore.sqlite3"
    ]
    candidates = exact or protected

    if not candidates:
        if rows:
            detail = "\n".join(
                "  {} | {} | {} | flags={}".format(r[0], r[1], r[2], r[3])
                for r in rows
            )
            suffix = "\n找到的其他候选记录：\n{}".format(detail)
        else:
            suffix = "\n没有找到任何 TrustStore.sqlite3 记录。"
        raise RuntimeError(
            "备份中没有找到 ProtectedDomain 的 TrustStore.sqlite3。" + suffix
        )

    if len(candidates) > 1:
        print(
            "发现多个 ProtectedDomain 候选，优先使用：{}".format(
                candidates[0][1]
            )
        )

    domain, relative_path, file_id, flags = candidates[0]
    return str(domain), str(relative_path), str(file_id), int(flags)


def locate_payload(backup_dir, file_id):
    """按 fileID 前两位目录定位备份中的实际文件。"""
    if not re.fullmatch(r"[0-9a-fA-F]{40}", file_id):
        raise RuntimeError(
            "Manifest.db 中的 fileID 格式异常：{!r}".format(file_id)
        )

    expected = backup_dir / file_id[:2] / file_id
    if expected.is_file():
        return expected

    # 兼容旧式平铺布局；现代 Finder 备份通常使用前两位分片目录。
    legacy = backup_dir / file_id
    if legacy.is_file():
        return legacy

    raise RuntimeError(
        "Manifest.db 找到了 TrustStore.sqlite3 记录，但备份文件实体不存在。\n"
        "预期路径：{}\n"
        "请确认传入的是包含 00..ff 分片目录的完整设备备份目录。".format(
            expected
        )
    )


def openssl_certificate_info(openssl, data, temp_dir):
    """用 OpenSSL 验证 DER X.509，并返回 Subject、Issuer 和 CA 标记。"""
    fd, temp_name = tempfile.mkstemp(
        prefix="cert_", suffix=".der", dir=str(temp_dir)
    )
    os.close(fd)
    temp_path = Path(temp_name)

    try:
        temp_path.write_bytes(data)

        command = [
            openssl, "x509", "-inform", "DER", "-in", str(temp_path),
            "-noout", "-subject", "-issuer", "-fingerprint", "-sha256"
        ]
        result = subprocess.run(
            command, capture_output=True, text=True
        )

        if result.returncode != 0:
            raise ValueError(
                result.stderr.strip() or "OpenSSL 无法解析 DER 证书"
            )

        lines = [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip()
        ]
        subject = next(
            (
                line.split("=", 1)[1].strip()
                for line in lines
                if line.lower().startswith("subject=")
            ),
            "(未知)"
        )
        issuer = next(
            (
                line.split("=", 1)[1].strip()
                for line in lines
                if line.lower().startswith("issuer=")
            ),
            "(未知)"
        )

        text_command = [
            openssl, "x509", "-inform", "DER", "-in", str(temp_path),
            "-noout", "-text"
        ]
        text_result = subprocess.run(
            text_command, capture_output=True, text=True
        )
        is_ca = (
            text_result.returncode == 0
            and "CA:TRUE" in text_result.stdout
        )

        return subject, issuer, is_ca

    finally:
        try:
            temp_path.unlink()
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(
        description=(
            "从未加密的 Finder/iTunes iPhone 备份中提取 "
            "ProtectedDomain TrustStore 根证书。"
        )
    )
    parser.add_argument(
        "backup_dir",
        help=(
            "iPhone 设备备份目录（包含 Manifest.db）；"
            "也可传入只包含一个设备备份的 Backup 父目录"
        )
    )
    args = parser.parse_args()

    # 要求：无论从哪个终端目录启动，工作目录都切换到脚本所在目录。
    os.chdir(SCRIPT_DIR)

    openssl = shutil.which("openssl")
    if not openssl:
        print(
            "错误：找不到 openssl。请确认 macOS 命令行工具可用。",
            file=sys.stderr
        )
        return 2

    try:
        backup_dir = resolve_backup_dir(args.backup_dir)
        manifest_db = backup_dir / "Manifest.db"

        manifest_plist = load_plist(backup_dir / "Manifest.plist")
        if manifest_plist is None:
            print(
                "警告：没有找到 Manifest.plist，无法确认备份是否加密；"
                "将继续尝试读取。"
            )
        elif manifest_plist.get("IsEncrypted") is True:
            raise RuntimeError(
                "该备份已加密。此脚本只支持未加密的 Finder/iTunes 备份；"
                "请在 Finder 中创建未加密备份后重试。"
            )

        status = load_plist(backup_dir / "Status.plist")
        if status:
            snapshot_state = status.get("SnapshotState")
            if snapshot_state and snapshot_state != "finished":
                print(
                    "警告：备份 SnapshotState={!r}，备份可能尚未完成。".format(
                        snapshot_state
                    )
                )
            if status.get("IsFullBackup") is False:
                print(
                    "提示：这是增量备份（IsFullBackup=false）；"
                    "脚本会检查目标文件实体是否实际存在。"
                )
        else:
            print("警告：没有找到 Status.plist，无法检查备份完成状态。")

        domain, relative_path, file_id, flags = find_truststore_record(
            manifest_db
        )
        payload = locate_payload(backup_dir, file_id)

        print("备份目录：{}".format(backup_dir))
        print(
            "目标记录：{} | {} | flags={}".format(
                domain, relative_path, flags
            )
        )
        print("数据库文件：{}".format(payload))

        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        trust_db = OUTPUT_DIR / "TrustStore-Protected.sqlite3"
        shutil.copy2(str(payload), str(trust_db))

        conn = sqlite_readonly(trust_db)
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            if "tsettings" not in tables:
                raise RuntimeError(
                    "提取出的 TrustStore.sqlite3 中没有 tsettings 表。"
                )

            columns = {
                row[1] for row in conn.execute("PRAGMA table_info(tsettings)")
            }
            if "data" not in columns:
                raise RuntimeError(
                    "tsettings 表中没有 data 字段，数据库结构与预期不同。"
                )

            rows = conn.execute(
                """
                SELECT rowid, data
                FROM tsettings
                WHERE data IS NOT NULL AND length(data) > 0
                ORDER BY rowid
                """
            ).fetchall()

        except sqlite3.Error as exc:
            raise RuntimeError(
                "读取 TrustStore.sqlite3 失败：{}".format(exc)
            )
        finally:
            conn.close()

        if not rows:
            raise RuntimeError(
                "tsettings 表中没有可提取的 data 证书数据。"
            )

        report_lines = [
            "iOS TrustStore certificate extraction report",
            "Backup: {}".format(backup_dir),
            "Source: {} | {} | fileID={}".format(
                domain, relative_path, file_id
            ),
            "TrustStore copy: {}".format(trust_db),
            ""
        ]

        seen = {}
        valid_count = 0
        invalid_count = 0

        print(
            "\n发现 {} 条含 data 的 tsettings 记录，"
            "开始验证 DER 证书……\n".format(len(rows))
        )

        for rowid, blob in rows:
            data = bytes(blob)

            try:
                subject, issuer, is_ca = openssl_certificate_info(
                    openssl, data, OUTPUT_DIR
                )
            except ValueError as exc:
                invalid_count += 1
                print(
                    "[跳过] rowid={}: 不是可解析的 DER X.509 证书：{}".format(
                        rowid, exc
                    )
                )
                report_lines.append(
                    "rowid={}: INVALID: {}".format(rowid, exc)
                )
                continue

            fingerprint = hashlib.sha256(data).hexdigest().upper()
            fingerprint_colon = ":".join(
                fingerprint[i:i + 2]
                for i in range(0, len(fingerprint), 2)
            )

            if fingerprint in seen:
                cert_path = seen[fingerprint]
                duplicate_note = "重复证书，复用 {}".format(cert_path.name)
            else:
                cert_path = OUTPUT_DIR / (
                    "TrustStore-Protected_row{}_{}.crt".format(
                        rowid, fingerprint[:12]
                    )
                )
                cert_path.write_bytes(data)
                seen[fingerprint] = cert_path
                duplicate_note = "已导出"

            valid_count += 1
            is_self_signed = subject == issuer
            is_mkcert = "mkcert" in (subject + " " + issuer).lower()
            marker = "  <== 目标 mkcert 证书" if is_mkcert else ""

            print(
                "[OK] rowid={} | {}{}".format(
                    rowid, duplicate_note, marker
                )
            )
            print("     Subject: {}".format(subject))
            print("     Issuer : {}".format(issuer))
            print(
                "     CA     : {} | 自签名: {}".format(
                    "是" if is_ca else "未标记为 CA",
                    "是" if is_self_signed else "否"
                )
            )
            print("     SHA256 : {}".format(fingerprint_colon))
            print("     文件   : {}\n".format(cert_path))

            report_lines.extend([
                "rowid={}".format(rowid),
                "subject={}".format(subject),
                "issuer={}".format(issuer),
                "is_ca={}".format(is_ca),
                "self_signed={}".format(is_self_signed),
                "is_mkcert={}".format(is_mkcert),
                "sha256={}".format(fingerprint_colon),
                "file={}".format(cert_path),
                ""
            ])

        report_lines.extend([
            "Valid records: {}".format(valid_count),
            "Invalid records: {}".format(invalid_count)
        ])

        report_path = OUTPUT_DIR / "report.txt"
        report_path.write_text(
            "\n".join(report_lines) + "\n",
            encoding="utf-8"
        )

        if valid_count == 0:
            raise RuntimeError(
                "没有成功解析任何 X.509 证书；"
                "请检查 TrustStore 数据库或 iOS 版本结构。"
            )

        print("=" * 72)
        print(
            "完成：有效证书记录 {} 条，无法解析 {} 条。".format(
                valid_count, invalid_count
            )
        )
        print("输出目录：{}".format(OUTPUT_DIR))
        print("报告文件：{}".format(report_path))
        print(
            "提示：.crt 文件为 DER 编码证书；"
            "脚本不会安装或删除 iPhone 上的证书。"
        )
        return 0

    except (RuntimeError, OSError, sqlite3.Error) as exc:
        print("错误：{}".format(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
