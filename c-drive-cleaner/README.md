# C: Drive Safe Cleaner (`c-drive-cleaner.exe`)

A standalone Windows `.exe` utility compiled with the built-in .NET Framework 4.x C# compiler (`csc.exe`), requiring no external runtime or DLLs.

## Features
- **Safe Preview (`--dry-run`, default):** Scans each safe category and prints the exact path, file count, and reclaimable size before deleting anything.
- **Unbypassable Safety Guard:** Hardcoded denylist + allowlist ensures it can never touch `C:\Windows\System32`, `SysWOW64`, `WinSxS`, `Boot`, `System Volume Information`, `Program Files`, `Program Files (x86)`, `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`, or user personal folders (`Desktop`, `Documents`, `Downloads`, `Pictures`, `Music`, `Videos`, `OneDrive`). Reparse points/junctions are never followed.
- **Graceful Locked-File Handling:** Skips in-use/locked files without crashing and reports skipped counts alongside freed space and before/after `C:` drive free space.

## Build
```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

## Usage
```powershell
# Preview reclaimable space (safe default, no deletions)
.\c-drive-cleaner.exe --dry-run

# Execute cleanup of strictly safe temp/cache targets
.\c-drive-cleaner.exe --clean

# Clean without emptying the Recycle Bin
.\c-drive-cleaner.exe --clean --no-recycle-bin

# Preview or clean a single category
.\c-drive-cleaner.exe --dry-run --category user-temp
```
