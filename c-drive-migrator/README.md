# C: Drive Safe Migrator (`c-drive-migrator.exe`)

A standalone Windows `.exe` utility compiled with the built-in .NET Framework 4.x C# compiler (`csc.exe`) that safely migrates movable directories from `C:` to another NTFS drive using NTFS Directory Junctions (`mklink /J`), with full transactional safety and rollback support.

## Features
- **Double-Click Interactive Mode (default with no args):** Launching `c-drive-migrator.exe` directly opens an interactive menu that scans drives & folders, lets you migrate selected IDs / `ALL` safe unlocked items / custom `C:` paths, check `--status`, or `--rollback`, always asks for `y/N` confirmation before moving files, and pauses before exiting.
- **Safe Scan / Preview (`--scan` / `--dry-run`):** Detects non-C: drives (filesystem + free space) and scans known user folders, dev caches, and large third-party AppData folders without modifying anything.
- **Batch Safe Migration (`--migrate-safe`):** Migrates unlocked safe categories (excluding `desktop` by default and any `--exclude` IDs) to `<target-root>\<id>`, skipping locked/empty/already-migrated items gracefully without aborting the rest.
- **Unbypassable `SafetyGuard`:**
  - Blocks `C:\`, `C:\Windows`, `System32`, `SysWOW64`, `WinSxS`, `Boot`, `Recovery`, `System Volume Information`, `Program Files`, `Program Files (x86)`, `ProgramData`, `C:\Users`, `C:\Users\<user>`, `AppData`, `AppData\Local`, `AppData\Roaming`, `AppData\LocalLow`, `AppData\Local\Microsoft`, `AppData\Roaming\Microsoft`, `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`, etc. (including ancestor checks).
  - Refuses if source is already a junction/reparse point, not on `C:\`, target is on `C:\` or overlaps source, target drive is not NTFS, or target free space `< source size + 512 MB`.
- **Transactional Migration (`--migrate`):**
  1. Pre-flight lock check (aborts cleanly if files are in use).
  2. Copy to target preserving attributes and timestamps.
  3. Verify file count and total bytes match.
  4. Rename original source to `<source>.mbak_<HHmmss>`.
  5. Create NTFS Directory Junction (`cmd /c mklink /J`) and verify resolution via `GetFinalPathNameByHandleW`.
  6. Record migration in `%LOCALAPPDATA%\c-drive-migrator\manifest.tsv` (transaction committed).
  7. Delete backup in an isolated cleanup block (supports >260 char paths via `\\?\` fallback; unless `--keep-backup` is passed); errors before commit automatically roll back.
- **Status & Rollback (`--status`, `--rollback`):** Inspect junction health and cleanly restore migrated folders back to `C:`.
- **Interactive Menu (`--interactive`):** Guided prompt for scanning, migrating, checking status, or rolling back.

## Build
```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

## Usage
```powershell
# Interactive menu (also launched automatically when double-clicked with no arguments)
.\c-drive-migrator.exe

# Scan drives & migratable folders (read-only)
.\c-drive-migrator.exe --scan

# Batch-migrate all unlocked safe categories to D:\C_Migrated\<id> (excludes desktop by default)
.\c-drive-migrator.exe --migrate-safe --target-root D:\C_Migrated --exclude google,tencent-roaming --yes

# Migrate a built-in category to D:
.\c-drive-migrator.exe --migrate --id dot-cache --target D:\C_Migrated\dot-cache

# Migrate a custom C: directory
.\c-drive-migrator.exe --migrate --custom C:\Users\<Username>\AppData\Local\SomeCache --target D:\C_Migrated\SomeCache

# Check recorded migrations & junction health
.\c-drive-migrator.exe --status

# Rollback a migration back to C:
.\c-drive-migrator.exe --rollback dot-cache
```
