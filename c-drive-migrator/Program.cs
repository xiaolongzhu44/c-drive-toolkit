using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace CDriveMigrator
{
    internal sealed class MigrationCategory
    {
        public string Id { get; private set; }
        public string Group { get; private set; }
        public string DisplayName { get; private set; }
        public string SourcePath { get; private set; }
        public bool CloseAppRecommended { get; private set; }

        public MigrationCategory(string id, string group, string displayName, string sourcePath, bool closeAppRecommended)
        {
            Id = id;
            Group = group;
            DisplayName = displayName;
            SourcePath = sourcePath;
            CloseAppRecommended = closeAppRecommended;
        }
    }

    internal sealed class DirStats
    {
        public long TotalBytes;
        public int FileCount;
        public int DirCount;
        public int ReparsePointsSkipped;
    }

    internal sealed class ManifestEntry
    {
        public string Id;
        public string SourcePath;
        public string TargetPath;
        public string TimestampUtc;
        public long Bytes;
        public int Files;
    }

    internal static class NativeMethods
    {
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FILE_NAME_NORMALIZED = 0x0;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(
            SafeFileHandle hFile,
            StringBuilder lpszFilePath,
            uint cchFilePath,
            uint dwFlags);

        public static string ResolveFinalPath(string path)
        {
            using (SafeFileHandle handle = CreateFileW(
                path,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    return string.Empty;
                }

                var sb = new StringBuilder(1024);
                uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, FILE_NAME_NORMALIZED);
                if (len == 0)
                {
                    return string.Empty;
                }
                if (len >= sb.Capacity)
                {
                    sb = new StringBuilder((int)len + 2);
                    len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, FILE_NAME_NORMALIZED);
                    if (len == 0)
                    {
                        return string.Empty;
                    }
                }

                string resolved = sb.ToString();
                if (resolved.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                {
                    resolved = @"\\" + resolved.Substring(8);
                }
                else if (resolved.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
                {
                    resolved = resolved.Substring(4);
                }
                return SafetyGuard.NormalizePath(resolved);
            }
        }
    }

    internal static class SafetyGuard
    {
        public const long SafetyMarginBytes = 512L * 1024L * 1024L; // 512 MB

        private static readonly string[] ProtectedSystemRoots = BuildProtectedSystemRoots();
        private static readonly string[] ProtectedExactOrSubtree = BuildProtectedExactOrSubtree();
        private static readonly string[] ProtectedAncestorsOnly = BuildProtectedAncestorsOnly();

        private static readonly string[] ProtectedFileNames = new string[]
        {
            "pagefile.sys",
            "hiberfil.sys",
            "swapfile.sys",
            "dumpstack.log.tmp",
            "bootmgr",
            "bootnxt"
        };

        private static string[] BuildProtectedSystemRoots()
        {
            // Entire subtrees that must NEVER be migrated.
            return NormalizeList(new string[]
            {
                @"C:\Windows",
                @"C:\Windows\System32",
                @"C:\Windows\SysWOW64",
                @"C:\Windows\WinSxS",
                @"C:\Windows\Boot",
                @"C:\Boot",
                @"C:\Recovery",
                @"C:\System Volume Information",
                @"C:\Program Files",
                @"C:\Program Files (x86)",
                @"C:\ProgramData",
                @"C:\$Recycle.Bin",
                @"C:\PerfLogs"
            });
        }

        private static string[] BuildProtectedExactOrSubtree()
        {
            var list = new List<string>();
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            if (!string.IsNullOrEmpty(localAppData))
            {
                list.Add(Path.Combine(localAppData, "Microsoft"));
                list.Add(Path.Combine(localAppData, "Temp"));
                list.Add(Path.Combine(localAppData, "Packages"));
                list.Add(Path.Combine(localAppData, "Comms"));
                list.Add(Path.Combine(localAppData, "ConnectedDevicesPlatform"));
                list.Add(Path.Combine(localAppData, "ElevatedDiagnostics"));
                list.Add(Path.Combine(localAppData, "c-drive-migrator"));
            }
            if (!string.IsNullOrEmpty(appData))
            {
                list.Add(Path.Combine(appData, "Microsoft"));
            }
            return NormalizeList(list.ToArray());
        }

        private static string[] BuildProtectedAncestorsOnly()
        {
            // Container roots that cannot be migrated themselves (nor any ancestor of them),
            // though specific safe child folders inside them CAN be migrated.
            var list = new List<string> { @"C:\Users" };
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(userProfile))
            {
                list.Add(userProfile);
                list.Add(Path.Combine(userProfile, "AppData"));
                list.Add(Path.Combine(userProfile, @"AppData\Local"));
                list.Add(Path.Combine(userProfile, @"AppData\Roaming"));
                list.Add(Path.Combine(userProfile, @"AppData\LocalLow"));
            }
            return NormalizeList(list.ToArray());
        }

        private static string[] NormalizeList(string[] raw)
        {
            var result = new List<string>();
            foreach (string item in raw)
            {
                string norm = NormalizePath(item);
                if (!string.IsNullOrEmpty(norm) && !result.Contains(norm))
                {
                    result.Add(norm);
                }
            }
            return result.ToArray();
        }

        public static string NormalizePath(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return string.Empty;
            }
            try
            {
                string full = Path.GetFullPath(path.Trim());
                if (full.Length > 3)
                {
                    full = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                }
                return full;
            }
            catch
            {
                return string.Empty;
            }
        }

        public static bool IsSafeSourceForMigration(string sourcePath, out string reason)
        {
            reason = string.Empty;
            string norm = NormalizePath(sourcePath);
            if (string.IsNullOrEmpty(norm))
            {
                reason = "Invalid or empty source path.";
                return false;
            }

            if (!norm.StartsWith(@"C:\", StringComparison.OrdinalIgnoreCase) || norm.Length <= 3)
            {
                reason = "Source must be a subdirectory on C:\\ (never C:\\ root or another drive).";
                return false;
            }

            string name = Path.GetFileName(norm);
            foreach (string pf in ProtectedFileNames)
            {
                if (string.Equals(name, pf, StringComparison.OrdinalIgnoreCase))
                {
                    reason = "Protected system file name: " + pf;
                    return false;
                }
            }

            foreach (string prot in ProtectedSystemRoots)
            {
                if (IsSameOrSubPath(norm, prot) || IsStrictAncestor(norm, prot))
                {
                    reason = "Blocked by protected system path rule: " + prot;
                    return false;
                }
            }

            foreach (string prot in ProtectedExactOrSubtree)
            {
                if (IsSameOrSubPath(norm, prot) || IsStrictAncestor(norm, prot))
                {
                    reason = "Blocked by protected Windows/Microsoft AppData rule: " + prot;
                    return false;
                }
            }

            foreach (string container in ProtectedAncestorsOnly)
            {
                if (string.Equals(norm, container, StringComparison.OrdinalIgnoreCase) || IsStrictAncestor(norm, container))
                {
                    reason = "Blocked: cannot migrate profile/AppData root container: " + container;
                    return false;
                }
            }

            return true;
        }

        public static bool ValidateTargetForMigration(string sourcePath, string targetPath, long sourceBytes, out string reason)
        {
            reason = string.Empty;
            string normSrc = NormalizePath(sourcePath);
            string normDst = NormalizePath(targetPath);

            if (string.IsNullOrEmpty(normDst) || normDst.Length <= 3)
            {
                reason = "Target must be a valid folder path on a non-C: drive (not a drive root).";
                return false;
            }

            if (normDst.StartsWith(@"C:\", StringComparison.OrdinalIgnoreCase))
            {
                reason = "Target must NOT be on C: drive.";
                return false;
            }

            if (IsSameOrSubPath(normDst, normSrc) || IsSameOrSubPath(normSrc, normDst))
            {
                reason = "Target cannot overlap or be inside source.";
                return false;
            }

            string root = Path.GetPathRoot(normDst);
            DriveInfo drive = null;
            try
            {
                drive = new DriveInfo(root);
                if (!drive.IsReady)
                {
                    reason = "Target drive is not ready: " + root;
                    return false;
                }
                if (!string.Equals(drive.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
                {
                    reason = string.Format("Target drive {0} is {1}; NTFS is required for reliable attributes/junctions.", root, drive.DriveFormat);
                    return false;
                }
                if (drive.AvailableFreeSpace < sourceBytes + SafetyMarginBytes)
                {
                    reason = string.Format("Insufficient free space on {0}: need {1} (including 512 MB safety margin), available {2}.",
                        root,
                        FormatHelper.FormatBytes(sourceBytes + SafetyMarginBytes),
                        FormatHelper.FormatBytes(drive.AvailableFreeSpace));
                    return false;
                }
            }
            catch (Exception ex)
            {
                reason = "Failed to inspect target drive: " + ex.Message;
                return false;
            }

            if (File.Exists(normDst))
            {
                reason = "Target path already exists as a file.";
                return false;
            }

            if (Directory.Exists(normDst))
            {
                try
                {
                    if (Directory.GetFileSystemEntries(normDst).Length > 0)
                    {
                        reason = "Target directory already exists and is not empty: " + normDst;
                        return false;
                    }
                }
                catch (Exception ex)
                {
                    reason = "Cannot inspect existing target directory: " + ex.Message;
                    return false;
                }
            }

            return true;
        }

        public static bool IsReparsePoint(FileSystemInfo info)
        {
            try
            {
                return (info.Attributes & FileAttributes.ReparsePoint) == FileAttributes.ReparsePoint;
            }
            catch
            {
                return true;
            }
        }

        private static bool IsSameOrSubPath(string candidate, string root)
        {
            if (string.IsNullOrEmpty(candidate) || string.IsNullOrEmpty(root))
            {
                return false;
            }
            return string.Equals(candidate, root, StringComparison.OrdinalIgnoreCase) ||
                   candidate.StartsWith(root + @"\", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsStrictAncestor(string candidate, string descendant)
        {
            if (string.IsNullOrEmpty(candidate) || string.IsNullOrEmpty(descendant))
            {
                return false;
            }
            return descendant.StartsWith(candidate + @"\", StringComparison.OrdinalIgnoreCase);
        }
    }

    internal static class FormatHelper
    {
        public static string FormatBytes(long bytes)
        {
            if (bytes < 0)
            {
                return "0 B";
            }
            string[] units = new string[] { "B", "KB", "MB", "GB", "TB" };
            double value = bytes;
            int idx = 0;
            while (value >= 1024.0 && idx < units.Length - 1)
            {
                value /= 1024.0;
                idx++;
            }
            return string.Format("{0:0.##} {1}", value, units[idx]);
        }
    }

    internal static class ManifestStore
    {
        private static string GetManifestPath()
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string dir = Path.Combine(localAppData, "c-drive-migrator");
            if (!Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }
            return Path.Combine(dir, "manifest.tsv");
        }

        public static List<ManifestEntry> Load()
        {
            var entries = new List<ManifestEntry>();
            string path = GetManifestPath();
            if (!File.Exists(path))
            {
                return entries;
            }

            string[] lines = File.ReadAllLines(path, Encoding.UTF8);
            foreach (string line in lines)
            {
                if (string.IsNullOrWhiteSpace(line) || line.StartsWith("#"))
                {
                    continue;
                }
                string[] parts = line.Split('\t');
                if (parts.Length < 6)
                {
                    continue;
                }
                long bytes;
                int files;
                long.TryParse(parts[4], out bytes);
                int.TryParse(parts[5], out files);
                entries.Add(new ManifestEntry
                {
                    Id = parts[0],
                    SourcePath = parts[1],
                    TargetPath = parts[2],
                    TimestampUtc = parts[3],
                    Bytes = bytes,
                    Files = files
                });
            }
            return entries;
        }

        public static void Save(List<ManifestEntry> entries)
        {
            string path = GetManifestPath();
            var sb = new StringBuilder();
            sb.AppendLine("# id\tsource\ttarget\ttimestamp_utc\tbytes\tfiles");
            foreach (ManifestEntry e in entries)
            {
                sb.AppendLine(string.Format("{0}\t{1}\t{2}\t{3}\t{4}\t{5}",
                    SanitizeField(e.Id),
                    SanitizeField(e.SourcePath),
                    SanitizeField(e.TargetPath),
                    SanitizeField(e.TimestampUtc),
                    e.Bytes,
                    e.Files));
            }
            File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
        }

        private static string SanitizeField(string s)
        {
            if (string.IsNullOrEmpty(s))
            {
                return string.Empty;
            }
            return s.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');
        }
    }

    internal static class Program
    {
        private static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.InputEncoding = Encoding.UTF8;

            if (args.Length == 0)
            {
                return RunInteractive();
            }

            string mode = null;
            string id = null;
            string customPath = null;
            string targetPath = null;
            string targetRoot = null;
            string excludeCsv = null;
            string rollbackQuery = null;
            bool keepBackup = false;
            bool autoYes = false;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i].Trim();
                if (IsFlag(arg, "--help", "-h", "/?"))
                {
                    PrintHelp();
                    return 0;
                }
                else if (IsFlag(arg, "--scan", "--dry-run", "-n"))
                {
                    mode = "scan";
                }
                else if (IsFlag(arg, "--migrate", null, null))
                {
                    mode = "migrate";
                }
                else if (IsFlag(arg, "--migrate-safe", null, null))
                {
                    mode = "migrate-safe";
                }
                else if (IsFlag(arg, "--status", null, null))
                {
                    mode = "status";
                }
                else if (IsFlag(arg, "--interactive", "-i", null))
                {
                    mode = "interactive";
                }
                else if (IsFlag(arg, "--keep-backup", null, null))
                {
                    keepBackup = true;
                }
                else if (IsFlag(arg, "--yes", "-y", null))
                {
                    autoYes = true;
                }
                else if (IsFlag(arg, "--id", null, null))
                {
                    if (i + 1 >= args.Length) { Console.Error.WriteLine("Error: --id requires a value."); return 2; }
                    id = args[++i].Trim();
                }
                else if (IsFlag(arg, "--custom", null, null))
                {
                    if (i + 1 >= args.Length) { Console.Error.WriteLine("Error: --custom requires a C:\\ path."); return 2; }
                    customPath = args[++i].Trim();
                }
                else if (IsFlag(arg, "--target", "-t", null))
                {
                    if (i + 1 >= args.Length) { Console.Error.WriteLine("Error: --target requires a destination path."); return 2; }
                    targetPath = args[++i].Trim();
                }
                else if (IsFlag(arg, "--target-root", null, null))
                {
                    if (i + 1 >= args.Length) { Console.Error.WriteLine("Error: --target-root requires a destination root path."); return 2; }
                    targetRoot = args[++i].Trim();
                }
                else if (IsFlag(arg, "--exclude", null, null))
                {
                    if (i + 1 >= args.Length) { Console.Error.WriteLine("Error: --exclude requires comma-separated category IDs."); return 2; }
                    excludeCsv = args[++i].Trim();
                }
                else if (IsFlag(arg, "--rollback", null, null))
                {
                    if (i + 1 >= args.Length) { Console.Error.WriteLine("Error: --rollback requires an ID or source path."); return 2; }
                    mode = "rollback";
                    rollbackQuery = args[++i].Trim();
                }
                else
                {
                    Console.Error.WriteLine("Unknown argument: " + arg);
                    PrintHelp();
                    return 2;
                }
            }

            if (string.IsNullOrEmpty(mode) || mode == "scan")
            {
                return RunScan();
            }
            if (mode == "status")
            {
                return RunStatus();
            }
            if (mode == "migrate")
            {
                return RunMigrate(id, customPath, targetPath, keepBackup);
            }
            if (mode == "migrate-safe")
            {
                return RunMigrateSafe(targetRoot, excludeCsv, autoYes, keepBackup);
            }
            if (mode == "rollback")
            {
                return RunRollback(rollbackQuery);
            }
            if (mode == "interactive")
            {
                return RunInteractive();
            }

            PrintHelp();
            return 2;
        }

        private static bool IsFlag(string arg, string f1, string f2, string f3)
        {
            if (!string.IsNullOrEmpty(f1) && string.Equals(arg, f1, StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrEmpty(f2) && string.Equals(arg, f2, StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrEmpty(f3) && string.Equals(arg, f3, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static void PrintHelp()
        {
            Console.WriteLine("c-drive-migrator.exe - Safe C: drive NTFS Junction migration tool");
            Console.WriteLine();
            Console.WriteLine("Usage:");
            Console.WriteLine("  c-drive-migrator.exe                                  Launch interactive menu (safe default on double-click)");
            Console.WriteLine("  c-drive-migrator.exe --scan | --dry-run               Scan drives & migratable folders (read-only)");
            Console.WriteLine("  c-drive-migrator.exe --migrate --id <id> --target <dst> [--keep-backup]");
            Console.WriteLine("  c-drive-migrator.exe --migrate --custom <C:\\path> --target <dst> [--keep-backup]");
            Console.WriteLine("  c-drive-migrator.exe --migrate-safe --target-root <D:\\C_Migrated> [--exclude <id1,id2>] [--yes] [--keep-backup]");
            Console.WriteLine("  c-drive-migrator.exe --status                         Show recorded migrations & junction health");
            Console.WriteLine("  c-drive-migrator.exe --rollback <id|source-path>      Restore migrated folder back to C:");
            Console.WriteLine("  c-drive-migrator.exe --interactive                    Interactive menu mode");
            Console.WriteLine("  c-drive-migrator.exe --help                           Show this help");
            Console.WriteLine();
            Console.WriteLine("Safety:");
            Console.WriteLine("  - Never migrates Windows, System32, SysWOW64, WinSxS, Boot, Program Files,");
            Console.WriteLine("    ProgramData, C:\\Users, user profile root, AppData roots, or Microsoft AppData.");
            Console.WriteLine("  - Requires NTFS target drive with >= source size + 512 MB free space.");
            Console.WriteLine("  - Transactional: pre-flight lock check -> copy -> verify -> backup rename ->");
            Console.WriteLine("    mklink /J -> verify junction -> manifest -> delete backup (auto-rollback on error).");
        }

        private static List<MigrationCategory> BuildCategories()
        {
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            var list = new List<MigrationCategory>
            {
                new MigrationCategory("downloads", "User Data", "Downloads", Path.Combine(userProfile, "Downloads"), false),
                new MigrationCategory("documents", "User Data", "Documents", Path.Combine(userProfile, "Documents"), false),
                new MigrationCategory("desktop", "User Data", "Desktop", Path.Combine(userProfile, "Desktop"), false),
                new MigrationCategory("pictures", "User Data", "Pictures", Path.Combine(userProfile, "Pictures"), false),
                new MigrationCategory("videos", "User Data", "Videos", Path.Combine(userProfile, "Videos"), false),
                new MigrationCategory("music", "User Data", "Music", Path.Combine(userProfile, "Music"), false),

                new MigrationCategory("dot-cache", "Dev Caches", "User .cache (codex-runtimes, babeldoc)", Path.Combine(userProfile, ".cache"), true),
                new MigrationCategory("ms-playwright", "Dev Caches", "Playwright Browsers", Path.Combine(localAppData, "ms-playwright"), true),
                new MigrationCategory("nuget-packages", "Dev Caches", "NuGet Packages (.nuget)", Path.Combine(userProfile, ".nuget"), true),
                new MigrationCategory("npm-cache", "Dev Caches", "npm Cache", Path.Combine(localAppData, "npm-cache"), true),
                new MigrationCategory("pip-cache", "Dev Caches", "Python pip Cache", Path.Combine(localAppData, "pip"), true),
                new MigrationCategory("uv-cache", "Dev Caches", "Python uv Cache", Path.Combine(localAppData, "uv"), true),

                new MigrationCategory("netease", "AppData (Close App)", "NetEase (Local)", Path.Combine(localAppData, "NetEase"), true),
                new MigrationCategory("tencent-roaming", "AppData (Close App)", "Tencent (Roaming)", Path.Combine(appData, "Tencent"), true),
                new MigrationCategory("tencent-local", "AppData (Close App)", "Tencent (Local)", Path.Combine(localAppData, "Tencent"), true),
                new MigrationCategory("vscode-roaming", "AppData (Close App)", "VS Code (Roaming)", Path.Combine(appData, "Code"), true),
                new MigrationCategory("google", "AppData (Close App)", "Google (Local)", Path.Combine(localAppData, "Google"), true),
                new MigrationCategory("wmpvp", "AppData (Close App)", "Wmpvp (Roaming)", Path.Combine(appData, "Wmpvp"), true),
                new MigrationCategory("baidu", "AppData (Close App)", "Baidu (Roaming)", Path.Combine(appData, "baidu"), true),
                new MigrationCategory("nrc", "AppData (Close App)", "NRC (Local)", Path.Combine(localAppData, "NRC"), true),
                new MigrationCategory("kingsoft", "AppData (Close App)", "Kingsoft (Roaming)", Path.Combine(appData, "kingsoft"), true),
                new MigrationCategory("minecraft", "AppData (Close App)", ".minecraft (Roaming)", Path.Combine(appData, ".minecraft"), true),
                new MigrationCategory("oopz", "AppData (Close App)", "oopz (Local)", Path.Combine(localAppData, "oopz"), true),
                new MigrationCategory("jianying", "AppData (Close App)", "JianyingPro (Local)", Path.Combine(localAppData, "JianyingPro"), true),
                new MigrationCategory("openai", "AppData (Close App)", "OpenAI (Local)", Path.Combine(localAppData, "OpenAI"), true),
                new MigrationCategory("steam-local", "AppData (Close App)", "Steam (Local)", Path.Combine(localAppData, "Steam"), true)
            };

            return list;
        }

        private static List<DriveInfo> GetCandidateTargetDrives()
        {
            var drives = new List<DriveInfo>();
            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady) continue;
                    if (d.Name.StartsWith(@"C:\", StringComparison.OrdinalIgnoreCase)) continue;
                    if (d.DriveType == DriveType.CDRom) continue;
                    drives.Add(d);
                }
                catch
                {
                }
            }
            return drives;
        }

        private static int RunScan()
        {
            Console.WriteLine("===========================================================================");
            Console.WriteLine("  C: Drive Safe Migrator  |  Mode: SCAN / DRY-RUN (read-only, no changes)");
            Console.WriteLine("===========================================================================");

            try
            {
                var cDrive = new DriveInfo("C");
                Console.WriteLine(string.Format("Source Drive C:\\ : Free {0} / Total {1} ({2})",
                    FormatHelper.FormatBytes(cDrive.AvailableFreeSpace),
                    FormatHelper.FormatBytes(cDrive.TotalSize),
                    cDrive.DriveFormat));
            }
            catch { }

            Console.WriteLine();
            Console.WriteLine("Available Non-C: Drives:");
            List<DriveInfo> targetDrives = GetCandidateTargetDrives();
            long maxNtfsFree = 0;
            if (targetDrives.Count == 0)
            {
                Console.WriteLine("  (none detected)");
            }
            else
            {
                foreach (DriveInfo d in targetDrives)
                {
                    bool isNtfs = string.Equals(d.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase);
                    if (isNtfs && d.AvailableFreeSpace > maxNtfsFree)
                    {
                        maxNtfsFree = d.AvailableFreeSpace;
                    }
                    Console.WriteLine(string.Format("  {0} [{1}] {2} | Free: {3} / Total: {4} | {5}",
                        d.Name,
                        string.IsNullOrEmpty(d.VolumeLabel) ? "No Label" : d.VolumeLabel,
                        d.DriveFormat,
                        FormatHelper.FormatBytes(d.AvailableFreeSpace),
                        FormatHelper.FormatBytes(d.TotalSize),
                        isNtfs ? "NTFS OK" : "NOT NTFS (cannot use)"));
                }
            }

            Console.WriteLine();
            Console.WriteLine("Migratable Categories:");
            List<MigrationCategory> categories = BuildCategories();
            long totalMovableBytes = 0;

            foreach (MigrationCategory cat in categories)
            {
                string norm = SafetyGuard.NormalizePath(cat.SourcePath);
                if (string.IsNullOrEmpty(norm) || !Directory.Exists(norm))
                {
                    continue;
                }

                var dirInfo = new DirectoryInfo(norm);
                if (SafetyGuard.IsReparsePoint(dirInfo))
                {
                    string resolved = NativeMethods.ResolveFinalPath(norm);
                    Console.WriteLine(string.Format("  [{0}] {1} ({2})", cat.Id, cat.DisplayName, cat.Group));
                    Console.WriteLine(string.Format("    Path: {0} -> ALREADY JUNCTION/LINK (-> {1})", norm, resolved));
                    continue;
                }

                string safetyReason;
                if (!SafetyGuard.IsSafeSourceForMigration(norm, out safetyReason))
                {
                    Console.WriteLine(string.Format("  [{0}] {1} -> BLOCKED: {2}", cat.Id, cat.DisplayName, safetyReason));
                    continue;
                }

                DirStats stats = MeasureDirectory(dirInfo);
                string status;
                if (stats.FileCount == 0 && stats.TotalBytes == 0)
                {
                    status = "Empty";
                }
                else if (maxNtfsFree >= stats.TotalBytes + SafetyGuard.SafetyMarginBytes)
                {
                    status = cat.CloseAppRecommended ? "Movable (close app first)" : "Movable";
                    totalMovableBytes += stats.TotalBytes;
                }
                else
                {
                    status = "Insufficient NTFS target space";
                }

                Console.WriteLine(string.Format("  [{0}] {1} ({2})", cat.Id, cat.DisplayName, cat.Group));
                Console.WriteLine(string.Format("    Path: {0}", norm));
                Console.WriteLine(string.Format("    Size: {0} ({1} files) | Status: {2}",
                    FormatHelper.FormatBytes(stats.TotalBytes), stats.FileCount, status));
            }

            Console.WriteLine("---------------------------------------------------------------------------");
            Console.WriteLine(string.Format("Total movable across listed categories: {0}", FormatHelper.FormatBytes(totalMovableBytes)));
            Console.WriteLine("Preview only. Use --migrate --id <id> --target <D:\\Dest> to migrate.");
            Console.WriteLine("===========================================================================");
            return 0;
        }

        private static int RunMigrate(string id, string customPath, string targetPath, bool keepBackup)
        {
            if (string.IsNullOrEmpty(targetPath))
            {
                Console.Error.WriteLine("Error: --target <destination_path> is required.");
                return 2;
            }

            if (string.IsNullOrEmpty(id) && string.IsNullOrEmpty(customPath))
            {
                Console.Error.WriteLine("Error: specify either --id <category_id> or --custom <C:\\path>.");
                return 2;
            }

            string sourcePath = null;
            string effectiveId = id;
            if (!string.IsNullOrEmpty(id))
            {
                foreach (MigrationCategory cat in BuildCategories())
                {
                    if (string.Equals(cat.Id, id, StringComparison.OrdinalIgnoreCase))
                    {
                        sourcePath = cat.SourcePath;
                        effectiveId = cat.Id;
                        break;
                    }
                }
                if (string.IsNullOrEmpty(sourcePath))
                {
                    Console.Error.WriteLine("Error: unknown category ID: " + id);
                    return 2;
                }
            }
            else
            {
                sourcePath = customPath;
                effectiveId = "custom-" + Path.GetFileName(SafetyGuard.NormalizePath(sourcePath));
            }

            string normSrc = SafetyGuard.NormalizePath(sourcePath);
            string normDst = SafetyGuard.NormalizePath(targetPath);

            string safetyReason;
            if (!SafetyGuard.IsSafeSourceForMigration(normSrc, out safetyReason))
            {
                Console.Error.WriteLine("SAFETY REFUSAL: " + safetyReason);
                return 3;
            }

            if (!Directory.Exists(normSrc))
            {
                Console.Error.WriteLine("Error: source directory does not exist: " + normSrc);
                return 2;
            }

            var srcInfo = new DirectoryInfo(normSrc);
            if (SafetyGuard.IsReparsePoint(srcInfo))
            {
                Console.Error.WriteLine("SAFETY REFUSAL: source is already a junction/symlink/reparse point: " + normSrc);
                return 3;
            }

            DirStats stats = MeasureDirectory(srcInfo);
            string targetReason;
            if (!SafetyGuard.ValidateTargetForMigration(normSrc, normDst, stats.TotalBytes, out targetReason))
            {
                Console.Error.WriteLine("TARGET REFUSAL: " + targetReason);
                return 3;
            }

            Console.WriteLine(string.Format("Pre-flight lock check on {0} ({1}, {2} files)...",
                normSrc, FormatHelper.FormatBytes(stats.TotalBytes), stats.FileCount));
            List<string> lockedFiles = FindLockedFiles(srcInfo, 10);
            if (lockedFiles.Count > 0)
            {
                Console.Error.WriteLine("ABORTED: One or more files are locked/in-use. Close the owning application first:");
                foreach (string lf in lockedFiles)
                {
                    Console.Error.WriteLine("  - " + lf);
                }
                return 4;
            }

            string backupPath = normSrc + ".mbak_" + DateTime.UtcNow.ToString("HHmmss");
            bool createdTarget = false;
            bool renamedToBackup = false;
            bool createdJunction = false;
            int copiedFiles = 0;
            long copiedBytes = 0;

            try
            {
                Console.WriteLine("Step 1/5: Copying files to " + normDst + " ...");
                if (!Directory.Exists(normDst))
                {
                    Directory.CreateDirectory(normDst);
                    createdTarget = true;
                }

                CopyDirectory(srcInfo, new DirectoryInfo(normDst), ref copiedFiles, ref copiedBytes);

                if (copiedFiles != stats.FileCount || copiedBytes != stats.TotalBytes)
                {
                    throw new IOException(string.Format(
                        "Verification mismatch after copy: expected {0} files ({1} bytes), copied {2} files ({3} bytes).",
                        stats.FileCount, stats.TotalBytes, copiedFiles, copiedBytes));
                }
                Console.WriteLine(string.Format("Step 2/5: Copy verified ({0} files, {1}).", copiedFiles, FormatHelper.FormatBytes(copiedBytes)));

                Console.WriteLine("Step 3/5: Renaming original source to backup: " + backupPath);
                Directory.Move(normSrc, backupPath);
                renamedToBackup = true;

                Console.WriteLine(string.Format("Step 4/5: Creating NTFS Junction {0} -> {1}", normSrc, normDst));
                CreateJunction(normSrc, normDst);
                createdJunction = true;

                var junctionInfo = new DirectoryInfo(normSrc);
                if (!Directory.Exists(normSrc) || !SafetyGuard.IsReparsePoint(junctionInfo))
                {
                    throw new IOException("Junction verification failed: source is not a reparse point.");
                }
                string resolved = NativeMethods.ResolveFinalPath(normSrc);
                if (!string.Equals(resolved, normDst, StringComparison.OrdinalIgnoreCase))
                {
                    throw new IOException(string.Format("Junction resolves to '{0}', expected '{1}'.", resolved, normDst));
                }

                List<ManifestEntry> manifest = ManifestStore.Load();
                manifest.Add(new ManifestEntry
                {
                    Id = effectiveId,
                    SourcePath = normSrc,
                    TargetPath = normDst,
                    TimestampUtc = DateTime.UtcNow.ToString("o"),
                    Bytes = copiedBytes,
                    Files = copiedFiles
                });
                ManifestStore.Save(manifest);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("MIGRATION FAILED: " + ex.Message);
                Console.Error.WriteLine("Attempting automatic rollback...");

                try
                {
                    if (createdJunction && Directory.Exists(normSrc) && SafetyGuard.IsReparsePoint(new DirectoryInfo(normSrc)))
                    {
                        Directory.Delete(normSrc, false);
                    }
                    if (renamedToBackup && Directory.Exists(backupPath) && !Directory.Exists(normSrc))
                    {
                        Directory.Move(backupPath, normSrc);
                    }
                    if (createdTarget && Directory.Exists(normDst))
                    {
                        DeleteDirectoryForce(normDst);
                    }
                    Console.Error.WriteLine("Rollback completed: original source restored.");
                }
                catch (Exception rbEx)
                {
                    Console.Error.WriteLine("CRITICAL: Rollback encountered an error: " + rbEx.Message);
                }
                return 5;
            }

            // Migration is now COMMITTED (junction verified and manifest saved).
            // Step 5 (backup cleanup) is isolated so a cleanup error never rolls back a committed migration.
            if (keepBackup)
            {
                Console.WriteLine("Step 5/5: Backup kept at " + backupPath + " (--keep-backup).");
            }
            else
            {
                Console.WriteLine("Step 5/5: Removing backup folder " + backupPath + " ...");
                try
                {
                    DeleteDirectoryForce(backupPath);
                }
                catch (Exception cleanupEx)
                {
                    Console.Error.WriteLine("WARNING: Migration succeeded, but backup cleanup failed: " + cleanupEx.Message);
                    Console.Error.WriteLine("WARNING: You may manually delete leftover backup: " + backupPath);
                }
            }

            Console.WriteLine(string.Format("SUCCESS: Migrated {0} -> {1} ({2} reclaimed on C:).",
                normSrc, normDst, FormatHelper.FormatBytes(copiedBytes)));
            return 0;
        }

        private static int RunStatus()
        {
            List<ManifestEntry> entries = ManifestStore.Load();
            Console.WriteLine("===========================================================================");
            Console.WriteLine("  C: Drive Safe Migrator  |  Recorded Migrations");
            Console.WriteLine("===========================================================================");
            if (entries.Count == 0)
            {
                Console.WriteLine("No migrations recorded.");
                return 0;
            }

            foreach (ManifestEntry e in entries)
            {
                bool srcExists = Directory.Exists(e.SourcePath);
                bool isJunction = srcExists && SafetyGuard.IsReparsePoint(new DirectoryInfo(e.SourcePath));
                bool dstExists = Directory.Exists(e.TargetPath);
                string resolved = isJunction ? NativeMethods.ResolveFinalPath(e.SourcePath) : string.Empty;
                bool healthy = isJunction && dstExists && string.Equals(resolved, SafetyGuard.NormalizePath(e.TargetPath), StringComparison.OrdinalIgnoreCase);

                Console.WriteLine(string.Format("  [{0}] {1} ({2} files, UTC {3})",
                    e.Id, FormatHelper.FormatBytes(e.Bytes), e.Files, e.TimestampUtc));
                Console.WriteLine(string.Format("    Source: {0}", e.SourcePath));
                Console.WriteLine(string.Format("    Target: {0}", e.TargetPath));
                Console.WriteLine(string.Format("    Health: {0}", healthy ? "OK (junction -> target verified)" : "BROKEN / MODIFIED"));
            }
            return 0;
        }

        private static int RunRollback(string query)
        {
            List<ManifestEntry> entries = ManifestStore.Load();
            string normQuery = SafetyGuard.NormalizePath(query);
            ManifestEntry match = null;

            for (int i = entries.Count - 1; i >= 0; i--)
            {
                ManifestEntry e = entries[i];
                if (string.Equals(e.Id, query, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(SafetyGuard.NormalizePath(e.SourcePath), normQuery, StringComparison.OrdinalIgnoreCase))
                {
                    match = e;
                    break;
                }
            }

            if (match == null)
            {
                Console.Error.WriteLine("Error: no recorded migration found matching '" + query + "'.");
                return 2;
            }

            string src = SafetyGuard.NormalizePath(match.SourcePath);
            string dst = SafetyGuard.NormalizePath(match.TargetPath);

            if (!Directory.Exists(dst))
            {
                Console.Error.WriteLine("Error: target directory does not exist: " + dst);
                return 3;
            }
            if (!Directory.Exists(src) || !SafetyGuard.IsReparsePoint(new DirectoryInfo(src)))
            {
                Console.Error.WriteLine("Error: source is not an active junction: " + src);
                return 3;
            }

            var dstInfo = new DirectoryInfo(dst);
            DirStats stats = MeasureDirectory(dstInfo);

            var cDrive = new DriveInfo("C");
            if (cDrive.AvailableFreeSpace < stats.TotalBytes + SafetyGuard.SafetyMarginBytes)
            {
                Console.Error.WriteLine(string.Format("Error: insufficient space on C:\\ to roll back. Need {0}, free {1}.",
                    FormatHelper.FormatBytes(stats.TotalBytes + SafetyGuard.SafetyMarginBytes),
                    FormatHelper.FormatBytes(cDrive.AvailableFreeSpace)));
                return 3;
            }

            List<string> locked = FindLockedFiles(dstInfo, 10);
            if (locked.Count > 0)
            {
                Console.Error.WriteLine("ABORTED: Target files are locked/in-use:");
                foreach (string lf in locked)
                {
                    Console.Error.WriteLine("  - " + lf);
                }
                return 4;
            }

            Console.WriteLine(string.Format("Rolling back {0} <- {1} ({2}, {3} files)...",
                src, dst, FormatHelper.FormatBytes(stats.TotalBytes), stats.FileCount));

            bool removedJunction = false;
            try
            {
                // Remove only the junction reparse point (does NOT delete target files).
                Directory.Delete(src, false);
                removedJunction = true;

                Directory.CreateDirectory(src);
                int copiedFiles = 0;
                long copiedBytes = 0;
                CopyDirectory(dstInfo, new DirectoryInfo(src), ref copiedFiles, ref copiedBytes);

                if (copiedFiles != stats.FileCount || copiedBytes != stats.TotalBytes)
                {
                    throw new IOException(string.Format(
                        "Rollback verification mismatch: expected {0} files ({1} bytes), restored {2} files ({3} bytes).",
                        stats.FileCount, stats.TotalBytes, copiedFiles, copiedBytes));
                }

                DeleteDirectoryForce(dst);
                entries.Remove(match);
                ManifestStore.Save(entries);

                Console.WriteLine(string.Format("ROLLBACK SUCCESS: Restored {0} ({1} files, {2}).",
                    src, copiedFiles, FormatHelper.FormatBytes(copiedBytes)));
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("ROLLBACK FAILED: " + ex.Message);
                if (removedJunction && !Directory.Exists(src))
                {
                    try
                    {
                        CreateJunction(src, dst);
                        Console.Error.WriteLine("Restored junction to keep data accessible.");
                    }
                    catch { }
                }
                return 5;
            }
        }

        private static int RunMigrateSafe(string targetRoot, string excludeCsv, bool autoYes, bool keepBackup)
        {
            if (string.IsNullOrEmpty(targetRoot))
            {
                Console.Error.WriteLine("Error: --target-root <destination_root> is required (e.g. D:\\C_Migrated).");
                return 2;
            }

            string normRoot = SafetyGuard.NormalizePath(targetRoot);
            if (string.IsNullOrEmpty(normRoot) || normRoot.Length <= 3 || normRoot.StartsWith(@"C:\", StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine("TARGET REFUSAL: --target-root must be a valid folder path on a non-C: NTFS drive.");
                return 3;
            }

            var excludedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            excludedIds.Add("desktop"); // Excluded by default in batch safe mode to avoid Explorer shell quirks.
            if (!string.IsNullOrEmpty(excludeCsv))
            {
                foreach (string part in excludeCsv.Split(','))
                {
                    string trimmed = part.Trim();
                    if (!string.IsNullOrEmpty(trimmed))
                    {
                        excludedIds.Add(trimmed);
                    }
                }
            }

            long cFreeBefore = GetCDriveFreeBytes();
            var candidates = new List<MigrationCategory>();
            var skipped = new List<string>();

            foreach (MigrationCategory cat in BuildCategories())
            {
                if (excludedIds.Contains(cat.Id))
                {
                    skipped.Add(string.Format("{0}: excluded", cat.Id));
                    continue;
                }

                string normSrc = SafetyGuard.NormalizePath(cat.SourcePath);
                if (string.IsNullOrEmpty(normSrc) || !Directory.Exists(normSrc))
                {
                    continue;
                }

                var dirInfo = new DirectoryInfo(normSrc);
                if (SafetyGuard.IsReparsePoint(dirInfo))
                {
                    skipped.Add(string.Format("{0}: already a junction/link", cat.Id));
                    continue;
                }

                string safetyReason;
                if (!SafetyGuard.IsSafeSourceForMigration(normSrc, out safetyReason))
                {
                    skipped.Add(string.Format("{0}: blocked by SafetyGuard ({1})", cat.Id, safetyReason));
                    continue;
                }

                DirStats stats = MeasureDirectory(dirInfo);
                if (stats.FileCount == 0 && stats.TotalBytes == 0)
                {
                    skipped.Add(string.Format("{0}: empty", cat.Id));
                    continue;
                }

                candidates.Add(cat);
            }

            Console.WriteLine("===========================================================================");
            Console.WriteLine("  C: Drive Safe Migrator  |  Batch Safe Migration (--migrate-safe)");
            Console.WriteLine("===========================================================================");
            Console.WriteLine("Target Root: " + normRoot);
            Console.WriteLine("Candidates found: " + candidates.Count);

            if (candidates.Count == 0)
            {
                Console.WriteLine("Nothing eligible to migrate.");
                foreach (string s in skipped)
                {
                    Console.WriteLine("  Skipped -> " + s);
                }
                return 0;
            }

            if (!autoYes)
            {
                foreach (MigrationCategory cat in candidates)
                {
                    Console.WriteLine(string.Format("  - [{0}] {1} -> {2}", cat.Id, cat.SourcePath, Path.Combine(normRoot, cat.Id)));
                }
                Console.Write("Proceed with migrating these items (locked items will be skipped)? [y/N]: ");
                string confirm = Console.ReadLine();
                if (string.IsNullOrEmpty(confirm) || !string.Equals(confirm.Trim(), "y", StringComparison.OrdinalIgnoreCase))
                {
                    Console.WriteLine("Cancelled by user.");
                    return 0;
                }
            }

            int succeededCount = 0;
            foreach (MigrationCategory cat in candidates)
            {
                string dest = Path.Combine(normRoot, cat.Id);
                Console.WriteLine();
                Console.WriteLine(string.Format(">>> Migrating [{0}] {1} -> {2}", cat.Id, cat.SourcePath, dest));
                int rc = RunMigrate(cat.Id, null, dest, keepBackup);
                if (rc == 0)
                {
                    succeededCount++;
                }
                else
                {
                    skipped.Add(string.Format("{0}: skipped (exit {1})", cat.Id, rc));
                }
            }

            long cFreeAfter = GetCDriveFreeBytes();
            Console.WriteLine();
            Console.WriteLine("===========================================================================");
            Console.WriteLine(string.Format("BATCH SUMMARY: {0} migrated, {1} skipped.", succeededCount, skipped.Count));
            foreach (string s in skipped)
            {
                Console.WriteLine("  Skipped -> " + s);
            }
            if (cFreeBefore >= 0 && cFreeAfter >= 0)
            {
                long delta = cFreeAfter - cFreeBefore;
                Console.WriteLine(string.Format("C: Free Before: {0}  ->  Free After: {1}  (Net Change: {2}{3})",
                    FormatHelper.FormatBytes(cFreeBefore),
                    FormatHelper.FormatBytes(cFreeAfter),
                    delta >= 0 ? "+" : "-",
                    FormatHelper.FormatBytes(Math.Abs(delta))));
            }
            Console.WriteLine("===========================================================================");
            return 0;
        }

        private static long GetCDriveFreeBytes()
        {
            try
            {
                return new DriveInfo("C").AvailableFreeSpace;
            }
            catch
            {
                return -1;
            }
        }

        private static int RunInteractive()
        {
            RunScan();

            while (true)
            {
                Console.WriteLine();
                Console.WriteLine("Interactive Menu:");
                Console.WriteLine("  1) Migrate selected ID(s) or ALL safe unlocked items");
                Console.WriteLine("  2) Migrate a custom C: path (protected by SafetyGuard)");
                Console.WriteLine("  3) View migration status (--status)");
                Console.WriteLine("  4) Rollback a migration (--rollback)");
                Console.WriteLine("  5) Re-scan drives and folders");
                Console.WriteLine("  0) Exit");
                Console.Write("Select [0-5]: ");

                string choice = Console.ReadLine();
                if (choice == null)
                {
                    break;
                }
                choice = choice.Trim();

                if (choice == "0")
                {
                    break;
                }
                else if (choice == "1")
                {
                    Console.Write("Enter comma-separated category IDs (e.g. downloads,dot-cache) or ALL: ");
                    string inputIds = Console.ReadLine();
                    if (string.IsNullOrWhiteSpace(inputIds)) continue;

                    Console.Write("Enter target root on non-C: NTFS drive (default D:\\C_Migrated): ");
                    string targetRoot = Console.ReadLine();
                    if (string.IsNullOrWhiteSpace(targetRoot))
                    {
                        targetRoot = @"D:\C_Migrated";
                    }
                    targetRoot = targetRoot.Trim();

                    if (string.Equals(inputIds.Trim(), "ALL", StringComparison.OrdinalIgnoreCase))
                    {
                        RunMigrateSafe(targetRoot, null, false, false);
                    }
                    else
                    {
                        string[] ids = inputIds.Split(',');
                        Console.Write(string.Format("Confirm migrating {0} item(s) to {1}\\<id>? [y/N]: ", ids.Length, targetRoot));
                        string confirm = Console.ReadLine();
                        if (string.IsNullOrEmpty(confirm) || !string.Equals(confirm.Trim(), "y", StringComparison.OrdinalIgnoreCase))
                        {
                            Console.WriteLine("Cancelled.");
                            continue;
                        }
                        foreach (string rawId in ids)
                        {
                            string id = rawId.Trim();
                            if (string.IsNullOrEmpty(id)) continue;
                            RunMigrate(id, null, Path.Combine(targetRoot, id), false);
                        }
                    }
                }
                else if (choice == "2")
                {
                    Console.Write("Enter custom C: source path: ");
                    string src = Console.ReadLine();
                    Console.Write("Enter exact destination path on non-C: NTFS drive: ");
                    string dst = Console.ReadLine();
                    if (string.IsNullOrWhiteSpace(src) || string.IsNullOrWhiteSpace(dst)) continue;

                    Console.Write(string.Format("Confirm migrating '{0}' -> '{1}'? [y/N]: ", src.Trim(), dst.Trim()));
                    string confirm = Console.ReadLine();
                    if (string.IsNullOrEmpty(confirm) || !string.Equals(confirm.Trim(), "y", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine("Cancelled.");
                        continue;
                    }
                    RunMigrate(null, src.Trim(), dst.Trim(), false);
                }
                else if (choice == "3")
                {
                    RunStatus();
                }
                else if (choice == "4")
                {
                    Console.Write("Enter ID or source path to rollback: ");
                    string q = Console.ReadLine();
                    if (!string.IsNullOrWhiteSpace(q))
                    {
                        RunRollback(q.Trim());
                    }
                }
                else if (choice == "5")
                {
                    RunScan();
                }
                else
                {
                    Console.WriteLine("Invalid choice. Please enter 0-5.");
                }
            }

            Console.WriteLine("Press Enter to exit...");
            Console.ReadLine();
            return 0;
        }

        private static DirStats MeasureDirectory(DirectoryInfo root)
        {
            var stats = new DirStats();
            MeasureRecursive(root, stats);
            return stats;
        }

        private static void MeasureRecursive(DirectoryInfo dir, DirStats stats)
        {
            if (SafetyGuard.IsReparsePoint(dir))
            {
                stats.ReparsePointsSkipped++;
                return;
            }

            FileInfo[] files;
            try
            {
                files = dir.GetFiles();
            }
            catch
            {
                return;
            }

            foreach (FileInfo f in files)
            {
                if (SafetyGuard.IsReparsePoint(f))
                {
                    stats.ReparsePointsSkipped++;
                    continue;
                }
                stats.FileCount++;
                try
                {
                    stats.TotalBytes += f.Length;
                }
                catch { }
            }

            DirectoryInfo[] subDirs;
            try
            {
                subDirs = dir.GetDirectories();
            }
            catch
            {
                return;
            }

            foreach (DirectoryInfo sub in subDirs)
            {
                stats.DirCount++;
                MeasureRecursive(sub, stats);
            }
        }

        private static List<string> FindLockedFiles(DirectoryInfo root, int maxReport)
        {
            var locked = new List<string>();
            FindLockedRecursive(root, locked, maxReport);
            return locked;
        }

        private static void FindLockedRecursive(DirectoryInfo dir, List<string> locked, int maxReport)
        {
            if (locked.Count >= maxReport || SafetyGuard.IsReparsePoint(dir))
            {
                return;
            }

            FileInfo[] files;
            try
            {
                files = dir.GetFiles();
            }
            catch (Exception ex)
            {
                locked.Add(dir.FullName + " (" + ex.Message + ")");
                return;
            }

            foreach (FileInfo f in files)
            {
                if (locked.Count >= maxReport) return;
                if (SafetyGuard.IsReparsePoint(f)) continue;

                try
                {
                    bool isReadOnly = (f.Attributes & FileAttributes.ReadOnly) == FileAttributes.ReadOnly;
                    FileAccess access = isReadOnly ? FileAccess.Read : FileAccess.ReadWrite;
                    using (new FileStream(f.FullName, FileMode.Open, access, FileShare.None))
                    {
                    }
                }
                catch (Exception ex)
                {
                    if (ex is IOException || ex is UnauthorizedAccessException || ex is SecurityException)
                    {
                        locked.Add(f.FullName);
                    }
                }
            }

            DirectoryInfo[] subDirs;
            try
            {
                subDirs = dir.GetDirectories();
            }
            catch
            {
                return;
            }

            foreach (DirectoryInfo sub in subDirs)
            {
                if (locked.Count >= maxReport) return;
                FindLockedRecursive(sub, locked, maxReport);
            }
        }

        private static void CopyDirectory(DirectoryInfo source, DirectoryInfo target, ref int copiedFiles, ref long copiedBytes)
        {
            if (SafetyGuard.IsReparsePoint(source))
            {
                return;
            }

            if (!target.Exists)
            {
                target.Create();
            }

            foreach (FileInfo file in source.GetFiles())
            {
                if (SafetyGuard.IsReparsePoint(file))
                {
                    continue;
                }
                string destFile = Path.Combine(target.FullName, file.Name);
                file.CopyTo(destFile, true);
                try
                {
                    File.SetLastWriteTimeUtc(destFile, file.LastWriteTimeUtc);
                    File.SetAttributes(destFile, file.Attributes);
                }
                catch { }
                copiedFiles++;
                copiedBytes += file.Length;
            }

            foreach (DirectoryInfo subDir in source.GetDirectories())
            {
                if (SafetyGuard.IsReparsePoint(subDir))
                {
                    continue;
                }
                DirectoryInfo destSub = new DirectoryInfo(Path.Combine(target.FullName, subDir.Name));
                CopyDirectory(subDir, destSub, ref copiedFiles, ref copiedBytes);
                try
                {
                    destSub.LastWriteTimeUtc = subDir.LastWriteTimeUtc;
                }
                catch { }
            }
        }

        private static void CreateJunction(string linkPath, string targetPath)
        {
            var psi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = string.Format("/c mklink /J \"{0}\" \"{1}\"", linkPath, targetPath),
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            using (Process proc = Process.Start(psi))
            {
                string stdout = proc.StandardOutput.ReadToEnd();
                string stderr = proc.StandardError.ReadToEnd();
                proc.WaitForExit();
                if (proc.ExitCode != 0)
                {
                    throw new IOException(string.Format("mklink /J failed (exit {0}): {1} {2}",
                        proc.ExitCode, stdout.Trim(), stderr.Trim()));
                }
            }
        }

        private static void DeleteDirectoryForce(string path)
        {
            if (!Directory.Exists(path))
            {
                return;
            }

            try
            {
                var dir = new DirectoryInfo(path);
                foreach (FileInfo f in dir.GetFiles("*", SearchOption.AllDirectories))
                {
                    if ((f.Attributes & FileAttributes.ReadOnly) == FileAttributes.ReadOnly)
                    {
                        f.Attributes &= ~FileAttributes.ReadOnly;
                    }
                }
                Directory.Delete(path, true);
                return;
            }
            catch (Exception ex)
            {
                if (!(ex is PathTooLongException || ex is DirectoryNotFoundException || ex is IOException || ex is UnauthorizedAccessException))
                {
                    throw;
                }
            }

            // Fallback for >260 char MAX_PATH or read-only/nested items using extended-length \\?\ path.
            string fullPath = SafetyGuard.NormalizePath(path);
            string extendedPath = fullPath.StartsWith(@"\\?\", StringComparison.Ordinal) ? fullPath : @"\\?\" + fullPath;
            var psi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = string.Format("/c rmdir /s /q \"{0}\"", extendedPath),
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            using (Process proc = Process.Start(psi))
            {
                string stdout = proc.StandardOutput.ReadToEnd();
                string stderr = proc.StandardError.ReadToEnd();
                proc.WaitForExit();
                if (proc.ExitCode != 0 && Directory.Exists(fullPath))
                {
                    throw new IOException(string.Format("rmdir /s /q failed (exit {0}): {1} {2}",
                        proc.ExitCode, stdout.Trim(), stderr.Trim()));
                }
            }
        }
    }
}
