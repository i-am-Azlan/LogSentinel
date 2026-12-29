# LogSentinel

Secure, zero-dependency log file integrity monitoring CLI written with the Python standard library.

## Features

- **Core integrity monitoring (Phase 1)**
  - Single-file and recursive directory scanning.
  - Chunk-based SHA-256 hashing (`64 KiB` default) so large logs keep RAM usage low.
  - Persistent baseline storage in `.logsentinel/manifest.json`.
  - Detects modified, missing, and newly created files.
  - Clear terminal reports and meaningful exit codes.
- **Security hardening (Phase 2)**
  - Restrictive owner-only permissions (`chmod 0600/0700` on POSIX, best-effort `icacls` ACL on Windows).
  - Atomic baseline writes (`mkstemp` + `fsync` + `os.replace`) and POSIX directory `fsync` to prevent corruption.
  - Exclusive advisory file locking (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows) to prevent lost updates during concurrent `init`, `update`, and `reinit` runs.
  - Crash-consistent secret rotation during `reinit` using immutable versioned keys (`keys/<key_id>.key`, referenced by `manifest["key_id"]`). The new key is persisted and fsynced before `manifest.json` is atomically replaced as the single authoritative commit point. Previous keys are preserved for backup recovery, and legacy manifests without `key_id` continue to verify strictly against `secret.key`.
  - HMAC-SHA256 authentication (with constant-time verification and key-fingerprint binding) and schema validation of the manifest.
  - Automatic exclusion of LogSentinel's own storage files (`state_dir`, `manifest.json`, `secret.key`, `audit.jsonl`, `baseline.lock`) from scanning.
  - Append-only JSONL audit trail (`audit.jsonl`) for `init`, `reinit`, `update`, `check`, and `tamper_detected` events.
  - Explicit confirmation before overwriting trusted hashes (`--yes` required non-interactively).
  - Detection of files changing while being hashed or during append-aware prefix verification (TOCTOU protection).
  - Safe handling of symbolic links (skipped by default; broken links reported when `--follow-symlinks` is used) and inaccessible files.
- **Advanced monitoring (Phase 3)**
  - Append-aware verification (`--append-aware`) for naturally growing logs while still flagging edits to previously existing bytes.
  - Hardened log rotation detection (`--detect-rotation`) requiring matching rotated filenames in the same directory, size ≥ baseline size, and SHA-256 verification of the **complete original baseline-length prefix** of the candidate file (not just a short header fingerprint).
  - Continuous monitoring mode (`logsentinel watch`).
  - Structured JSON output (`--json`) for integration with SIEM or security pipelines.

## Installation

LogSentinel uses only the Python standard library (Python 3.10+).

```bash
pip install -e .
```

Or run directly without installing:

```bash
python -m logsentinel --help
```

## Usage

```bash
# Initialize a trusted baseline
logsentinel init ./logs

# Check a directory or single file
logsentinel check ./logs
logsentinel check ./logs/auth.log

# Append-aware & rotation-aware check with JSON output
logsentinel check ./logs --append-aware --detect-rotation --json

# Update trusted baseline hashes (prompts for confirmation, or pass --yes)
logsentinel update ./logs/auth.log

# Replace the entire baseline and rotate the HMAC secret key
logsentinel reinit ./logs

# Inspect baseline status & verify manifest HMAC
logsentinel status

# Continuous monitoring
logsentinel watch ./logs --interval 10 --append-aware --detect-rotation

# View recent audit trail events
logsentinel audit --limit 25
```

### Example Output

```text
LogSentinel Integrity Report

[OK]       system.log
[MODIFIED] auth.log
[MISSING]  security.log
[NEW]      application.log

Files checked: 3
Unchanged:     1
Modified:      1
Missing:       1
New:           1

Integrity check: DISCREPANCIES FOUND
```

### Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0` | Integrity verified (no discrepancies) |
| `1` | Discrepancies found (modified, missing, new, or error) |
| `2` | Baseline manifest tampered, invalid path/schema, or HMAC verification failed |
| `3` | Baseline missing, cancelled, outside root, or invalid usage |
| `4` | Incomplete operation (scan/hash error prevented committing baseline changes) |

### Scheduled Integrity Checks

Use your OS scheduler to run `logsentinel check` automatically:

- **Linux (`cron`)**:
  ```cron
  0 * * * * /usr/local/bin/logsentinel check /var/log --append-aware --detect-rotation --json >> /var/log/logsentinel-report.jsonl
  ```
- **Windows (Task Scheduler)**:
  Create a scheduled task executing `logsentinel.exe check C:\logs --append-aware --detect-rotation --json`.

## Security Guarantees and Limitations

### Guarantees
- **Manifest integrity**: Every `manifest.json` load verifies its HMAC-SHA256 tag (constant-time `hmac.compare_digest`), validates `key_id` format and key fingerprint (when present), and validates the manifest schema before trusting any entry.
- **Single-commit secret rotation**: `reinit` writes and fsyncs a new immutable versioned key file (`keys/<key_id>.key`, or `<secret-file>.<key_id>`) before atomically replacing `manifest.json`. Replacing `manifest.json` is the single authoritative commit point; the previous key is preserved so an earlier manifest backup can still be verified. Legacy manifests without `key_id` remain supported via `secret.key`.
- **Serialized reads & updates**: Both writes (`init`, `reinit`, `update`) and reads (`check`, `status`, `load`) serialize manifest/key access with an exclusive advisory lock (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows) so concurrent checks and rotations cannot observe mismatched state or lose updates.
- **Full-prefix rotation & append safety**: Both `--append-aware` and `--detect-rotation` verify the complete original baseline-length byte prefix against the baseline SHA-256 with inode/device/size TOCTOU checks. Modifying any byte in previously trusted content or truncating a rotated file is detected as a discrepancy.
- **Strict root containment**: All `check`, `update`, and removal targets are resolved and validated with `Path.relative_to()` against the baseline root (handling Windows case-insensitivity, cross-drive paths, symlinks, and NTFS junctions). Authenticated manifest entry keys are also validated to reject absolute paths, backslashes, Windows drives, and `..` traversal.
- **Fail-closed baseline operations**: `init`, `reinit`, and `update` abort without committing a partial manifest or removing existing entries if any directory cannot be enumerated, any `lstat` fails with an access error (distinct from `FileNotFoundError`), or any file fails to hash. Incomplete attempts are recorded as `init_incomplete`, `reinit_incomplete`, or `update_incomplete` with `committed: false` and return exit code `4`.
- **External key permission checks**: `status` enumerates and inspects every versioned key belonging to a custom `--secret-file` configuration (leaving unrelated files in that directory untouched), and permission-restriction failures are surfaced as warnings.
- **Self-protection**: LogSentinel always excludes its own state directory, manifest, versioned keys, legacy secret key, lock file, and audit log from scanning.

### Threat Model & Limitations
- **Filesystem TOCTOU races**: Although hashing and append/rotation prefix checks compare `fstat` signatures (`size`, `mtime_ns`, `ino`, `dev`), LogSentinel operates on user-space filesystems without OS-level immutable snapshots or mandatory locking. A fast local attacker or writer could still race between directory scan and file open.
- **Key rollback / stale manifest restoration**: Preserving previous versioned keys allows legitimate recovery of an older manifest backup, but an attacker with write access to `manifest.json` (and without external backup monitoring) could roll back `manifest.json` to an earlier valid signed snapshot.
- **Same-host attacker**: If an attacker gains read/write access to both `manifest.json` and the key files (e.g., same OS user or administrator/root), they can forge a valid HMAC. Use `--secret-file` in a separately protected location for stronger separation.
- **Windows ACLs**: On Windows, owner-only permissions rely on best-effort `icacls` invocations and are not audited by `status` (unlike POSIX mode checks).
- **Rotation detection scope**: `--detect-rotation` matches uncompressed rotated files in the same directory using standard naming patterns (`name.1`, `name-YYYYMMDD`, `stem.date.ext`). Compressed archives (e.g. `.gz`) are not decompressed or matched.
- **Audit trail**: `audit.jsonl` is local and append-only by convention, not cryptographically chained or externally shipped. Forward logs/reports off-host for tamper-evident retention.
- **Windows symlinks**: Creating symbolic links in Windows tests/environments requires Developer Mode or elevated privileges.

## Testing

```bash
python -m unittest discover -s tests -v
```

## License

MIT License. See [LICENSE](LICENSE).
