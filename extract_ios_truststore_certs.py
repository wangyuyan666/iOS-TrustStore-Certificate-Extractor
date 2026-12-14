#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Extract ProtectedDomain TrustStore certificates from an unencrypted Finder/iTunes iPhone backup.

Usage:
    python3 extract_ios_truststore_certs.py "/path/to/device-backup-folder"

You can also pass a Backup parent directory containing exactly one device backup.

The script uses its own directory as the working directory and writes all output to output/ alongside it.
The script reads the backup without modifying it or the iPhone. It never installs or removes certificates.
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
    """Read a plist and return None if the file does not exist."""
    if not path.is_file():
        return None
    try:
        with path.open("rb") as f:
            value = plistlib.load(f)
        return value if isinstance(value, dict) else None
    except Exception as exc:
        raise RuntimeError("Could not read {}: {}".format(path.name, exc))


def resolve_backup_dir(raw_path):
    """Accept a device backup directory or a parent containing exactly one device backup."""
    p = Path(raw_path).expanduser()
    if not p.is_absolute():
        p = SCRIPT_DIR / p
    p = p.resolve()

    if not p.is_dir():
        raise RuntimeError("Backup path does not exist or is not a directory: {}".format(p))

    if (p / "Manifest.db").is_file():
        return p

    candidates = sorted({x.parent for x in p.glob("*/Manifest.db")})
    if len(candidates) == 1:
        print("Found a device backup in the subdirectory: {}".format(candidates[0]))
        return candidates[0]

    if len(candidates) > 1:
        names = "\n  ".join(str(x) for x in candidates)
        raise RuntimeError(
            "The specified directory contains multiple device backups. "
            "Pass one of these device backup directories containing Manifest.db:\n  "
            + names
        )

    raise RuntimeError("Manifest.db was not found in the directory: {}".format(p))


def sqlite_readonly(path):
    """Open the SQLite database in read-only mode to avoid modifying the backup."""
    uri = "file:" + quote(str(path), safe="/") + "?mode=ro"
    try:
        return sqlite3.connect(uri, uri=True)
    except sqlite3.Error as exc:
        raise RuntimeError(
            "Could not open SQLite database {} in read-only mode: {}".format(path, exc)
        )


def find_truststore_record(manifest_db):
    """Locate the ProtectedDomain system TrustStore in Manifest.db."""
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
                "Manifest.db does not contain a Files table. "
                "The backup may be encrypted or use an unsupported format."
            )

        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(Files)")
        }
        required = {"domain", "relativePath", "fileID", "flags"}
        if not required.issubset(columns):
            missing = sorted(required - columns)
            raise RuntimeError(
                "The Files table in Manifest.db is missing columns: {}".format(missing)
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
        raise RuntimeError("Could not query Manifest.db: {}".format(exc))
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
            suffix = "\nOther candidate records found:\n{}".format(detail)
        else:
            suffix = "\nNo TrustStore.sqlite3 records were found."
        raise RuntimeError(
            "The backup does not contain a ProtectedDomain TrustStore.sqlite3 record." + suffix
        )

    if len(candidates) > 1:
        print(
            "Found multiple ProtectedDomain candidates. Using: {}".format(
                candidates[0][1]
            )
        )

    domain, relative_path, file_id, flags = candidates[0]
    return str(domain), str(relative_path), str(file_id), int(flags)


def locate_payload(backup_dir, file_id):
    """Locate the backup file in the directory named by the first two characters of its fileID."""
    if not re.fullmatch(r"[0-9a-fA-F]{40}", file_id):
        raise RuntimeError(
            "Unexpected fileID format in Manifest.db: {!r}".format(file_id)
        )

    expected = backup_dir / file_id[:2] / file_id
    if expected.is_file():
        return expected

    # Support older backups with a flat layout.
    # Recent Finder backups usually group files by the first two characters of their fileIDs.
    legacy = backup_dir / file_id
    if legacy.is_file():
        return legacy

    raise RuntimeError(
        "Manifest.db contains a TrustStore.sqlite3 record, but the backup file is missing.\n"
        "Expected path: {}\n"
        "Make sure you passed the complete device backup directory with its 00..ff subdirectories.".format(
            expected
        )
    )


def openssl_certificate_info(openssl, data, temp_dir):
    """Validate a DER-encoded X.509 certificate with OpenSSL and return its subject, issuer, and CA status."""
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
                result.stderr.strip() or "OpenSSL could not parse the DER certificate"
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
            "(unknown)"
        )
        issuer = next(
            (
                line.split("=", 1)[1].strip()
                for line in lines
                if line.lower().startswith("issuer=")
            ),
            "(unknown)"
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
            "Extract ProtectedDomain TrustStore root certificates from "
            "an unencrypted Finder/iTunes iPhone backup."
        )
    )
    parser.add_argument(
        "backup_dir",
        help=(
            "An iPhone device backup directory containing Manifest.db, "
            "or a Backup parent directory containing exactly one device backup."
        )
    )
    args = parser.parse_args()

    # Use the script's directory regardless of where it was launched.
    os.chdir(SCRIPT_DIR)

    openssl = shutil.which("openssl")
    if not openssl:
        print(
            "Error: openssl was not found. Make sure the macOS command-line tools are available.",
            file=sys.stderr
        )
        return 2

    try:
        backup_dir = resolve_backup_dir(args.backup_dir)
        manifest_db = backup_dir / "Manifest.db"

        manifest_plist = load_plist(backup_dir / "Manifest.plist")
        if manifest_plist is None:
            print(
                "Warning: Manifest.plist was not found, so encryption status is unknown. "
                "Continuing to read the backup."
            )
        elif manifest_plist.get("IsEncrypted") is True:
            raise RuntimeError(
                "This backup is encrypted. This script supports only unencrypted Finder/iTunes backups. "
                "Create an unencrypted backup in Finder and try again."
            )

        status = load_plist(backup_dir / "Status.plist")
        if status:
            snapshot_state = status.get("SnapshotState")
            if snapshot_state and snapshot_state != "finished":
                print(
                    "Warning: SnapshotState={!r}. The backup may be incomplete.".format(
                        snapshot_state
                    )
                )
            if status.get("IsFullBackup") is False:
                print(
                    "Note: This is an incremental backup (IsFullBackup=false). "
                    "The script will check whether the target file exists."
                )
        else:
            print("Warning: Status.plist was not found, so backup completion could not be verified.")

        domain, relative_path, file_id, flags = find_truststore_record(
            manifest_db
        )
        payload = locate_payload(backup_dir, file_id)

        print("Backup directory: {}".format(backup_dir))
        print(
            "Target record: {} | {} | flags={}".format(
                domain, relative_path, flags
            )
        )
        print("Database file: {}".format(payload))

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
                    "The extracted TrustStore.sqlite3 database does not contain a tsettings table."
                )

            columns = {
                row[1] for row in conn.execute("PRAGMA table_info(tsettings)")
            }
            if "data" not in columns:
                raise RuntimeError(
                    "The tsettings table is missing the expected data column."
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
                "Could not read TrustStore.sqlite3: {}".format(exc)
            )
        finally:
            conn.close()

        if not rows:
            raise RuntimeError(
                "The tsettings.data column contains no certificate data to extract."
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
            "\nFound {} tsettings records with data. "
            "Validating DER certificates...\n".format(len(rows))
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
                    "[SKIP] rowid={}: Could not parse a DER X.509 certificate: {}".format(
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
                duplicate_note = "Duplicate certificate, reusing {}".format(cert_path.name)
            else:
                cert_path = OUTPUT_DIR / (
                    "TrustStore-Protected_row{}_{}.crt".format(
                        rowid, fingerprint[:12]
                    )
                )
                cert_path.write_bytes(data)
                seen[fingerprint] = cert_path
                duplicate_note = "Exported"

            valid_count += 1
            is_self_signed = subject == issuer
            is_mkcert = "mkcert" in (subject + " " + issuer).lower()
            marker = "  <== Target mkcert certificate" if is_mkcert else ""

            print(
                "[OK] rowid={} | {}{}".format(
                    rowid, duplicate_note, marker
                )
            )
            print("     Subject: {}".format(subject))
            print("     Issuer : {}".format(issuer))
            print(
                "     CA     : {} | Self-signed: {}".format(
                    "Yes" if is_ca else "Not marked as a CA",
                    "Yes" if is_self_signed else "No"
                )
            )
            print("     SHA256 : {}".format(fingerprint_colon))
            print("     File   : {}\n".format(cert_path))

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
                "No X.509 certificates could be parsed. "
                "Check the TrustStore database or the database structure for this iOS version."
            )

        print("=" * 72)
        print(
            "Done: {} valid certificate records, {} could not be parsed.".format(
                valid_count, invalid_count
            )
        )
        print("Output directory: {}".format(OUTPUT_DIR))
        print("Report file: {}".format(report_path))
        print(
            "Note: .crt files contain DER-encoded certificates. "
            "The script does not install or remove certificates on the iPhone."
        )
        return 0

    except (RuntimeError, OSError, sqlite3.Error) as exc:
        print("Error: {}".format(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
