# C: Drive Toolkit（Windows C 盘安全清理与目录联接迁移工具集）

一套面向 Windows 的**零外部依赖**独立 `.exe` 工具集，使用系统内置 `.NET Framework 4.x` 编译器（`csc.exe`）直接编译为单文件可执行程序，核心原则是**严守系统运行安全、绝不触碰 Windows 核心运行文件**。

## 包含工具

### 1. [`c-drive-cleaner`](./c-drive-cleaner) — C 盘安全清理工具
- **默认安全预览（`--dry-run`）**：扫描各安全目录并统计可释放空间，默认不删除任何文件。
- **不可绕过安全防护（`SafetyGuard`）**：硬编码系统/启动/分页/个人文件夹黑名单 + 严格白名单，绝不触碰 `System32`、`SysWOW64`、`WinSxS`、`Boot`、`Program Files`、`pagefile.sys`、`hiberfil.sys`、桌面/文档/下载等目录，且不穿透符号链接/目录联接。
- **优雅跳过占用文件**：遇到正在使用的文件自动跳过，不中断清理，并输出清理前后的 C 盘空间变化。

### 2. [`c-drive-migrator`](./c-drive-migrator) — C 盘可迁移目录事务化迁移工具
- **双击即用交互菜单**：无参数直接双击运行自动进入交互式菜单，展示扫描结果并支持单项迁移、批量安全迁移、自定义路径迁移、健康状态巡检及一键回滚，所有写入操作均有 `y/N` 确认。
- **不可绕过安全防护（`SafetyGuard`）**：禁止迁移 Windows 核心目录、用户根目录、`AppData` 根目录、`AppData\Local|Roaming\Microsoft`、已有重解析点/目录联接、非 NTFS 目标盘及空间不足的目标盘（强制保留 `源大小 + 512 MB` 余量）。
- **事务化 NTFS 目录联接（Junction）迁移**：
  1. 预检文件占用（对应软件运行中则安全跳过）
  2. 复制到目标盘并校验文件数量与总字节数一致
  3. 原目录重命名为 `.mbak_<HHmmss>`
  4. 通过 `mklink /J` 建立 NTFS 目录联接并用 `GetFinalPathNameByHandleW` 校验指向（原软件无感读写）
  5. 落盘写入迁移清单（`%LOCALAPPDATA%\c-drive-migrator\manifest.tsv`）
  6. 在独立清理块中删除临时备份（支持 `\\?\` 超 260 字符长路径）；提交前任意步骤失败均自动完整回滚。
- **状态巡检与一键回滚**：支持 `--status` 校验联接健康状态与 `--rollback <id>` 完整迁回 C 盘。

## 一键编译

无需安装 Visual Studio 或 .NET SDK，仅依赖 Windows 自带的 `.NET Framework 4.x csc.exe`：

```powershell
powershell -ExecutionPolicy Bypass -File .\build-all.ps1
```

编译产物会分别生成在：
- `c-drive-cleaner\c-drive-cleaner.exe`
- `c-drive-migrator\c-drive-migrator.exe`

## 快速开始

```powershell
# C 盘安全清理（先预览，再清理）
.\c-drive-cleaner\c-drive-cleaner.exe --dry-run
.\c-drive-cleaner\c-drive-cleaner.exe --clean

# C 盘文件安全迁移（双击或无参数进入交互菜单；也支持 CLI 批量安全迁移）
.\c-drive-migrator\c-drive-migrator.exe
.\c-drive-migrator\c-drive-migrator.exe --scan
.\c-drive-migrator\c-drive-migrator.exe --migrate-safe --target-root D:\C_Migrated
.\c-drive-migrator\c-drive-migrator.exe --status
.\c-drive-migrator\c-drive-migrator.exe --rollback <id>
```
