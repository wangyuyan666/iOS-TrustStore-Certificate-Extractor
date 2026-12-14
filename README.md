# iOS TrustStore Certificate Extractor

A read-only macOS command-line utility that extracts X.509 certificates from the
`ProtectedDomain/trustd/private/TrustStore.sqlite3` database in an **unencrypted**
Finder/iTunes iPhone backup.

The tool is intended to help inspect and export certificates that remain in the
iOS trust store after their original configuration profile is no longer present.

> **Default documentation language: English.** Chinese documentation is available
> in [`README.zh-CN.md`](README.zh-CN.md).

## Features

- Accepts a device backup directory containing `Manifest.db`, or a parent
  directory containing exactly one device backup.
- Locates the `ProtectedDomain` TrustStore database through `Manifest.db`.
- Resolves the backup payload using its `fileID`.
- Reads the `tsettings.data` column and validates DER-encoded X.509 certificates
  with OpenSSL.
- Exports certificates and writes a report containing Subject, Issuer,
  CA indication, and SHA-256 fingerprints.
- Uses only Python's standard library; no third-party Python packages are
  required.
- Does **not** modify the backup or communicate with / modify the iPhone.

## Requirements

- macOS (or another Unix-like environment with a compatible iOS backup layout)
- Python 3.7+
- `openssl` available on `PATH`
- An **unencrypted** Finder/iTunes local iPhone backup

Check the tools:

```bash
python3 --version
openssl version
```

## Create an iPhone backup

1. Connect the iPhone to the Mac.
2. Open Finder and select the iPhone.
3. Under **General**, choose to back up all iPhone data to this Mac.
4. For this utility, use an **unencrypted** local backup.
5. Click **Back Up Now** and wait until the backup completes.

The backup directory usually contains files such as:

```text
<device-backup>/
├── Info.plist
├── Manifest.db
├── Manifest.plist
├── Status.plist
├── 00/
├── 01/
└── ...
```

Pass the directory that directly contains `Manifest.db`.

## Usage

```bash
python3 extract_ios_truststore_certs.py "/path/to/device-backup"
```

Example:

```bash
python3 extract_ios_truststore_certs.py \
  "/Users/alex/Library/Application Support/MobileSync/Backup/DEVICE_BACKUP_ID"
```

You may also pass a parent directory if it contains exactly one immediate
subdirectory with a `Manifest.db`:

```bash
python3 extract_ios_truststore_certs.py \
  "/Users/alex/Library/Application Support/MobileSync/Backup"
```

The script always changes its working directory to the directory containing the
script. All generated files are written relative to that directory.

## Output

The script creates an `output/` directory next to itself:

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

Actual certificate filenames depend on the database row ID and certificate
fingerprint.

- `TrustStore-Protected.sqlite3`: a copy of the extracted TrustStore database.
- `*.crt`: DER-encoded X.509 certificate files. Despite the `.crt` extension,
  the certificate data remains DER, not PEM.
- `report.txt`: extraction and certificate metadata.

Verify an exported certificate:

```bash
openssl x509 \
  -inform DER \
  -in "output/TrustStore-Protected_row7_9956938e7dbc.crt" \
  -noout -subject -issuer -fingerprint -sha256
```

## Optional manual cleanup on iPhone

This is a separate, manual step. The script only extracts certificates; it does
not install or remove anything on the device.

A profile reinstall/remove procedure was reported successful in one real-world
case on iOS 27.0.1:

1. Identify the exact certificate by its Subject and SHA-256 fingerprint in
   `report.txt`.
2. Transfer that `.crt` file to the iPhone (for example, with AirDrop).
3. Open the certificate file on the iPhone and follow the system prompt to
   download/install the configuration profile.
4. In **Settings → General → VPN & Device Management**, confirm that the
   downloaded profile contains the intended certificate.
5. Install the profile. Do **not** enable full trust for the certificate just
   for this cleanup procedure.
6. Return to **VPN & Device Management** and remove the profile you just
   installed.
7. Restart the iPhone and check **Settings → General → About → Certificate
   Trust Settings**.

**Important:** This is an observed workaround, not an Apple-supported or
universally guaranteed removal method. Behavior may differ by iOS version and
certificate state. If the profile or certificate shown is not the exact
intended one, stop rather than removing unrelated profiles. Keep a backup
before making device configuration changes.

## Safety and privacy

- The backup is opened read-only; the script does not change `Manifest.db` or
  any backup payload.
- The iPhone is not modified by this script.
- The extracted TrustStore database may contain multiple certificates and
  other trust settings. Treat the `output/` directory as potentially sensitive.
- Do not publish your `output/` directory or extracted certificates unless you
  have reviewed them and have permission to share them.
- The included `.gitignore` excludes `output/` to reduce the risk of committing
  extracted data accidentally.

## Limitations

- Encrypted backups are not supported.
- The target `TrustStore.sqlite3` payload must actually be present in the
  backup. A `Manifest.db` record alone does not prove that its payload exists.
- The script currently expects the `Files` and `tsettings` schemas described in
  this README. Apple may change backup or TrustStore formats in future iOS
  releases.
- The script prioritizes the exact
  `ProtectedDomain/trustd/private/TrustStore.sqlite3` record. It does not modify
  the `KeychainDomain` database.
- It exports records whose `data` field can be parsed as DER X.509 certificates.
  Non-certificate or unsupported data records are reported and skipped.

## Troubleshooting

### `openssl` not found

Install or make OpenSSL available on your `PATH`, then retry:

```bash
openssl version
```

### No `ProtectedDomain` TrustStore record found

Check that the argument points to the device backup directory containing
`Manifest.db`, not an arbitrary folder or a partial copy.

### Manifest record exists, but payload file is missing

The script expects the payload at:

```text
<backup>/<first-two-characters-of-fileID>/<fileID>
```

Use the complete Finder backup directory and wait for the backup to finish.

### Backup is encrypted

Create a new unencrypted local backup in Finder. This tool does not decrypt
backups or recover backup passwords.

## License

No license is included. Add a license before redistributing or accepting
contributions under specific reuse terms.
