using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;

namespace CDriveCleaner
{
    internal sealed class CleanupTarget
    {
        public string CategoryId { get; private set; }
        public string DisplayName { get; private set; }
        public string Path { get; private set; }
        public bool IsRecycleBin { get; private set; }

        public CleanupTarget(string categoryId, string displayName, string path, bool isRecycleBin)
        {
            CategoryId = categoryId;
            DisplayName = displayName;
            Path = path;
            IsRecycleBin = isRecycleBin;
        }
    }

    internal sealed class ScanStats
    {
        public long ReclaimableBytes;
        public long DeletedBytes;
        public long SkippedBytes;
        public int FileCount;
        public int DeletedFiles;
        public int SkippedFiles;
        public int DeletedDirs;
        public bool Exists;
        public bool BlockedBySafety;
        public string Note;
    }

    internal static class SafetyGuard
    {
        // Hardcoded, unbypassable denylist of protected system and personal paths.
        private static readonly string[] ProtectedExactOrPrefixPaths = BuildProtectedPaths();

        private static readonly string[] ProtectedFileNames = new string[]
        {
            "pagefile.sys",
            "hiberfil.sys",
            "swapfile.sys",
            "dumpstack.log.tmp",
            "bootmgr",
            "bootnxt"
        };

        private static string[] BuildProtectedPaths()
        {
            var list = new List<string>
            {
                @"C:\Windows\System32",
                @"C:\Windows\SysWOW64",
                @"C:\Windows\WinSxS",
                @"C:\Windows\Boot",
                @"C:\Windows\servicing",
                @"C:\Windows\SystemApps",
                @"C:\Windows\SystemResources",
                @"C:\Windows\Fonts",
                @"C:\Windows\INF",
                @"C:\Windows\System",
                @"C:\Boot",
                @"C:\System Volume Information",
                @"C:\Program Files",
                @"C:\Program Files (x86)",
                @"C:\Recovery",
                @"C:\$Recycle.Bin",
                @"C:\PerfLogs"
            };

            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(userProfile))
            {
                string[] personalFolders = new string[]
                {
                    "Desktop",
                    "Documents",
                    "Downloads",
                    "Pictures",
                    "Music",
                    "Videos",
                    "Favorites",
                    "Contacts",
                    "Links",
                    "Saved Games",
                    "OneDrive"
                };

                foreach (string folder in personalFolders)
                {
                    list.Add(System.IO.Path.Combine(userProfile, folder));
                }
            }

            // Also include SpecialFolder paths directly in case user redirected them.
            Environment.SpecialFolder[] specialFolders = new Environment.SpecialFolder[]
            {
                Environment.SpecialFolder.Desktop,
                Environment.SpecialFolder.DesktopDirectory,
                Environment.SpecialFolder.MyDocuments,
                Environment.SpecialFolder.MyPictures,
                Environment.SpecialFolder.MyMusic,
                Environment.SpecialFolder.MyVideos,
                Environment.SpecialFolder.Favorites
            };

            foreach (Environment.SpecialFolder sf in specialFolders)
            {
                string p = Environment.GetFolderPath(sf);
                if (!string.IsNullOrEmpty(p))
                {
                    list.Add(p);
                }
            }

            var normalized = new List<string>();
            foreach (string p in list)
            {
                string norm = NormalizePath(p);
                if (!string.IsNullOrEmpty(norm) && !normalized.Contains(norm))
                {
                    normalized.Add(norm);
                }
            }
            return normalized.ToArray();
        }

        public static string NormalizePath(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return string.Empty;
            }
            try
            {
                string full = Path.GetFullPath(path);
                return full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            }
            catch
            {
                return string.Empty;
            }
        }

        public static bool IsSafeToCleanPath(string path)
        {
            string norm = NormalizePath(path);
            if (string.IsNullOrEmpty(norm))
            {
                return false;
            }

            // Must be on C:\ drive and never C:\ root itself.
            if (!norm.StartsWith(@"C:\", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            if (norm.Length <= 3)
            {
                return false;
            }

            // Check protected file names.
            string fileName = Path.GetFileName(norm);
            foreach (string protectedFile in ProtectedFileNames)
            {
                if (string.Equals(fileName, protectedFile, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            // Check against every protected prefix (exact match or subpath) and ensure
            // we never target an ancestor of a protected path (e.g., C:\Windows or C:\Users\user).
            foreach (string prot in ProtectedExactOrPrefixPaths)
            {
                if (string.Equals(norm, prot, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                if (norm.StartsWith(prot + @"\", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                if (prot.StartsWith(norm + @"\", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            // Allowlist check: must reside inside one of the strictly safe root locations.
            string localAppData = NormalizePath(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            string appData = NormalizePath(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
            string programData = NormalizePath(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));

            bool inAllowedRoot =
                IsSameOrSubPath(norm, @"C:\Windows\Temp") ||
                IsSameOrSubPath(norm, @"C:\Windows\Minidump") ||
                IsSameOrSubPath(norm, @"C:\Windows\LiveKernelReports") ||
                IsSameOrSubPath(norm, @"C:\Windows\SoftwareDistribution\Download") ||
                (!string.IsNullOrEmpty(programData) && IsSameOrSubPath(norm, Path.Combine(programData, @"Microsoft\Windows\WER"))) ||
                (!string.IsNullOrEmpty(localAppData) && IsSameOrSubPath(norm, localAppData)) ||
                (!string.IsNullOrEmpty(appData) && IsSameOrSubPath(norm, Path.Combine(appData, "npm-cache")));

            return inAllowedRoot;
        }

        private static bool IsSameOrSubPath(string candidate, string root)
        {
            if (string.IsNullOrEmpty(root))
            {
                return false;
            }
            return string.Equals(candidate, root, StringComparison.OrdinalIgnoreCase) ||
                   candidate.StartsWith(root + @"\", StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsReparsePoint(FileSystemInfo info)
        {
            try
            {
                return (info.Attributes & FileAttributes.ReparsePoint) == FileAttributes.ReparsePoint;
            }
            catch
            {
                // If attributes cannot be read, treat conservatively as unsafe.
                return true;
            }
        }
    }

    internal static class NativeShell
    {
        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        public struct SHQUERYRBINFO
        {
            public int cbSize;
            public long i64Size;
            public long i64NumItems;
        }

        public const uint SHERB_NOCONFIRMATION = 0x00000001;
        public const uint SHERB_NOPROGRESSUI = 0x00000002;
        public const uint SHERB_NOSOUND = 0x00000004;

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        public static extern int SHQueryRecycleBin(string pszRootPath, ref SHQUERYRBINFO pSHQueryRBInfo);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        public static extern int SHEmptyRecycleBin(IntPtr hwnd, string pszRootPath, uint dwFlags);
    }

    internal static class Program
    {
        private static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            bool dryRun = true;
            bool includeRecycleBin = true;
            string filterCategory = null;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i].Trim();
                if (string.Equals(arg, "--help", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(arg, "-h", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(arg, "/?", StringComparison.OrdinalIgnoreCase))
                {
                    PrintHelp();
                    return 0;
                }
                else if (string.Equals(arg, "--dry-run", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "-n", StringComparison.OrdinalIgnoreCase))
                {
                    dryRun = true;
                }
                else if (string.Equals(arg, "--clean", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "--execute", StringComparison.OrdinalIgnoreCase))
                {
                    dryRun = false;
                }
                else if (string.Equals(arg, "--no-recycle-bin", StringComparison.OrdinalIgnoreCase))
                {
                    includeRecycleBin = false;
                }
                else if (string.Equals(arg, "--category", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "-c", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("Error: --category requires a category ID.");
                        return 2;
                    }
                    filterCategory = args[++i].Trim();
                }
                else
                {
                    Console.Error.WriteLine("Unknown argument: " + arg);
                    PrintHelp();
                    return 2;
                }
            }

            List<CleanupTarget> targets = BuildTargets(includeRecycleBin, filterCategory);
            if (targets.Count == 0)
            {
                Console.Error.WriteLine("No matching cleanup categories found.");
                return 2;
            }

            long freeBefore = GetCDriveFreeBytes();
            long totalSize = GetCDriveTotalBytes();

            Console.WriteLine("======================================================================");
            Console.WriteLine("  C: Drive Safe Cleaner  |  Mode: " + (dryRun ? "DRY-RUN (preview only, no deletions)" : "CLEAN (deleting safe targets)"));
            Console.WriteLine("======================================================================");
            if (freeBefore >= 0 && totalSize > 0)
            {
                Console.WriteLine(string.Format("C: Drive Total: {0}  |  Free Before: {1}",
                    FormatBytes(totalSize), FormatBytes(freeBefore)));
            }
            Console.WriteLine();

            long totalReclaimable = 0;
            long totalDeletedBytes = 0;
            long totalSkippedBytes = 0;
            int totalFiles = 0;
            int totalDeletedFiles = 0;
            int totalSkippedFiles = 0;

            foreach (CleanupTarget target in targets)
            {
                ScanStats stats = ProcessTarget(target, dryRun);
                totalReclaimable += stats.ReclaimableBytes;
                totalDeletedBytes += stats.DeletedBytes;
                totalSkippedBytes += stats.SkippedBytes;
                totalFiles += stats.FileCount;
                totalDeletedFiles += stats.DeletedFiles;
                totalSkippedFiles += stats.SkippedFiles;

                PrintTargetResult(target, stats, dryRun);
            }

            long freeAfter = GetCDriveFreeBytes();

            Console.WriteLine("----------------------------------------------------------------------");
            if (dryRun)
            {
                Console.WriteLine(string.Format("DRY-RUN SUMMARY: {0} files scanned, {1} estimated reclaimable.",
                    totalFiles, FormatBytes(totalReclaimable)));
                Console.WriteLine("No files were deleted. Run with --clean to delete safe targets.");
            }
            else
            {
                Console.WriteLine(string.Format("CLEANUP SUMMARY: Deleted {0} ({1} files), Skipped {2} ({3} locked/in-use files).",
                    FormatBytes(totalDeletedBytes), totalDeletedFiles,
                    FormatBytes(totalSkippedBytes), totalSkippedFiles));
                if (freeBefore >= 0 && freeAfter >= 0)
                {
                    long delta = freeAfter - freeBefore;
                    Console.WriteLine(string.Format("C: Free Before: {0}  ->  Free After: {1}  (Net Change: {2}{3})",
                        FormatBytes(freeBefore),
                        FormatBytes(freeAfter),
                        delta >= 0 ? "+" : "-",
                        FormatBytes(Math.Abs(delta))));
                }
            }
            Console.WriteLine("======================================================================");

            return 0;
        }

        private static void PrintHelp()
        {
            Console.WriteLine("c-drive-cleaner.exe - Safe C: drive cleanup utility");
            Console.WriteLine();
            Console.WriteLine("Usage:");
            Console.WriteLine("  c-drive-cleaner.exe [--dry-run] [--clean] [--no-recycle-bin] [--category <id>]");
            Console.WriteLine();
            Console.WriteLine("Options:");
            Console.WriteLine("  --dry-run, -n       Preview reclaimable space without deleting anything (default).");
            Console.WriteLine("  --clean, --execute  Delete strictly safe temp/cache files and skip locked files.");
            Console.WriteLine("  --no-recycle-bin    Skip emptying the C: Recycle Bin.");
            Console.WriteLine("  --category, -c <id> Run only for a specific category ID.");
            Console.WriteLine("  --help, -h          Show this help message.");
            Console.WriteLine();
            Console.WriteLine("Protected paths (hardcoded, unbypassable):");
            Console.WriteLine("  System32, SysWOW64, WinSxS, Boot, System Volume Information, Program Files,");
            Console.WriteLine("  pagefile.sys, hiberfil.sys, swapfile.sys, and user personal folders.");
        }

        private static List<CleanupTarget> BuildTargets(bool includeRecycleBin, string filterCategory)
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string userTemp = Path.GetTempPath();

            var all = new List<CleanupTarget>
            {
                new CleanupTarget("user-temp", "User Temp", userTemp, false),
                new CleanupTarget("windows-temp", "Windows Temp", @"C:\Windows\Temp", false),
                new CleanupTarget("wer-system", "Windows Error Reporting (System)", Path.Combine(programData, @"Microsoft\Windows\WER\ReportArchive"), false),
                new CleanupTarget("wer-queue", "Windows Error Reporting (Queue)", Path.Combine(programData, @"Microsoft\Windows\WER\ReportQueue"), false),
                new CleanupTarget("wer-user", "Windows Error Reporting (User)", Path.Combine(localAppData, @"Microsoft\Windows\WER"), false),
                new CleanupTarget("crash-dumps", "User Crash Dumps", Path.Combine(localAppData, "CrashDumps"), false),
                new CleanupTarget("minidump", "Windows Minidumps", @"C:\Windows\Minidump", false),
                new CleanupTarget("inet-cache", "Windows INetCache", Path.Combine(localAppData, @"Microsoft\Windows\INetCache"), false),
                new CleanupTarget("wu-download", "Windows Update Download Cache", @"C:\Windows\SoftwareDistribution\Download", false),
                new CleanupTarget("pip-cache", "Python pip Cache", Path.Combine(localAppData, @"pip\Cache"), false),
                new CleanupTarget("uv-cache", "Python uv Cache", Path.Combine(localAppData, @"uv\cache"), false),
                new CleanupTarget("npm-cache", "npm Cache (Local)", Path.Combine(localAppData, "npm-cache"), false),
                new CleanupTarget("npm-cache-roaming", "npm Cache (Roaming)", Path.Combine(appData, "npm-cache"), false),
                new CleanupTarget("nuget-cache", "NuGet v3 Cache", Path.Combine(localAppData, @"NuGet\v3-cache"), false),
                new CleanupTarget("yarn-cache", "Yarn Cache", Path.Combine(localAppData, @"Yarn\Cache"), false)
            };

            if (includeRecycleBin)
            {
                all.Add(new CleanupTarget("recycle-bin", "C: Recycle Bin", @"C:\$Recycle.Bin (Shell API)", true));
            }

            if (string.IsNullOrEmpty(filterCategory))
            {
                return all;
            }

            var filtered = new List<CleanupTarget>();
            foreach (CleanupTarget t in all)
            {
                if (string.Equals(t.CategoryId, filterCategory, StringComparison.OrdinalIgnoreCase))
                {
                    filtered.Add(t);
                }
            }
            return filtered;
        }

        private static ScanStats ProcessTarget(CleanupTarget target, bool dryRun)
        {
            var stats = new ScanStats();

            if (target.IsRecycleBin)
            {
                ProcessRecycleBin(stats, dryRun);
                return stats;
            }

            if (!SafetyGuard.IsSafeToCleanPath(target.Path))
            {
                stats.BlockedBySafety = true;
                stats.Note = "BLOCKED by hardcoded safety guard";
                return stats;
            }

            if (!Directory.Exists(target.Path))
            {
                stats.Exists = false;
                return stats;
            }

            stats.Exists = true;
            var rootDir = new DirectoryInfo(target.Path);
            if (SafetyGuard.IsReparsePoint(rootDir))
            {
                stats.BlockedBySafety = true;
                stats.Note = "Skipped reparse point/junction";
                return stats;
            }

            WalkDirectory(rootDir, dryRun, stats, isRoot: true);
            return stats;
        }

        private static void ProcessRecycleBin(ScanStats stats, bool dryRun)
        {
            stats.Exists = true;
            var info = new NativeShell.SHQUERYRBINFO();
            info.cbSize = Marshal.SizeOf(typeof(NativeShell.SHQUERYRBINFO));

            int hr = NativeShell.SHQueryRecycleBin(@"C:\", ref info);
            if (hr == 0)
            {
                stats.ReclaimableBytes = Math.Max(0, info.i64Size);
                stats.FileCount = (int)Math.Min(int.MaxValue, Math.Max(0, info.i64NumItems));
            }

            if (!dryRun && stats.ReclaimableBytes > 0)
            {
                uint flags = NativeShell.SHERB_NOCONFIRMATION |
                             NativeShell.SHERB_NOPROGRESSUI |
                             NativeShell.SHERB_NOSOUND;
                int emptyHr = NativeShell.SHEmptyRecycleBin(IntPtr.Zero, @"C:\", flags);
                if (emptyHr == 0)
                {
                    stats.DeletedBytes = stats.ReclaimableBytes;
                    stats.DeletedFiles = stats.FileCount;
                }
                else
                {
                    stats.SkippedBytes = stats.ReclaimableBytes;
                    stats.SkippedFiles = stats.FileCount;
                    stats.Note = string.Format("SHEmptyRecycleBin returned 0x{0:X8}", emptyHr);
                }
            }
        }

        private static void WalkDirectory(DirectoryInfo dir, bool dryRun, ScanStats stats, bool isRoot)
        {
            if (SafetyGuard.IsReparsePoint(dir))
            {
                return;
            }

            FileInfo[] files = null;
            try
            {
                files = dir.GetFiles();
            }
            catch (Exception ex)
            {
                if (IsExpectedAccessOrIoException(ex))
                {
                    return;
                }
                throw;
            }

            foreach (FileInfo file in files)
            {
                if (SafetyGuard.IsReparsePoint(file))
                {
                    continue;
                }
                if (!SafetyGuard.IsSafeToCleanPath(file.FullName))
                {
                    continue;
                }

                long length = 0;
                try
                {
                    length = file.Length;
                }
                catch
                {
                    length = 0;
                }

                stats.FileCount++;
                stats.ReclaimableBytes += length;

                if (!dryRun)
                {
                    try
                    {
                        if ((file.Attributes & FileAttributes.ReadOnly) == FileAttributes.ReadOnly)
                        {
                            file.Attributes &= ~FileAttributes.ReadOnly;
                        }
                        file.Delete();
                        stats.DeletedFiles++;
                        stats.DeletedBytes += length;
                    }
                    catch (Exception ex)
                    {
                        if (IsExpectedAccessOrIoException(ex))
                        {
                            stats.SkippedFiles++;
                            stats.SkippedBytes += length;
                        }
                        else
                        {
                            throw;
                        }
                    }
                }
            }

            DirectoryInfo[] subDirs = null;
            try
            {
                subDirs = dir.GetDirectories();
            }
            catch (Exception ex)
            {
                if (IsExpectedAccessOrIoException(ex))
                {
                    return;
                }
                throw;
            }

            foreach (DirectoryInfo subDir in subDirs)
            {
                if (SafetyGuard.IsReparsePoint(subDir))
                {
                    continue;
                }
                if (!SafetyGuard.IsSafeToCleanPath(subDir.FullName))
                {
                    continue;
                }
                WalkDirectory(subDir, dryRun, stats, isRoot: false);
            }

            if (!dryRun && !isRoot)
            {
                try
                {
                    if (dir.GetFileSystemInfos().Length == 0)
                    {
                        dir.Delete(false);
                        stats.DeletedDirs++;
                    }
                }
                catch (Exception ex)
                {
                    if (!IsExpectedAccessOrIoException(ex))
                    {
                        throw;
                    }
                }
            }
        }

        private static bool IsExpectedAccessOrIoException(Exception ex)
        {
            return ex is IOException ||
                   ex is UnauthorizedAccessException ||
                   ex is SecurityException ||
                   ex is PathTooLongException ||
                   ex is DirectoryNotFoundException;
        }

        private static void PrintTargetResult(CleanupTarget target, ScanStats stats, bool dryRun)
        {
            if (!stats.Exists && !stats.BlockedBySafety)
            {
                Console.WriteLine(string.Format("[{0}] {1}", target.CategoryId, target.DisplayName));
                Console.WriteLine(string.Format("  Path: {0}  (not present)", target.Path));
                return;
            }

            if (stats.BlockedBySafety)
            {
                Console.WriteLine(string.Format("[{0}] {1} -> {2}", target.CategoryId, target.DisplayName, stats.Note));
                Console.WriteLine(string.Format("  Path: {0}", target.Path));
                return;
            }

            Console.WriteLine(string.Format("[{0}] {1}", target.CategoryId, target.DisplayName));
            Console.WriteLine(string.Format("  Path: {0}", target.Path));
            if (dryRun)
            {
                Console.WriteLine(string.Format("  Preview: {0} across {1} files",
                    FormatBytes(stats.ReclaimableBytes), stats.FileCount));
            }
            else
            {
                Console.WriteLine(string.Format("  Cleaned: {0} ({1} files, {2} dirs) | Skipped: {3} ({4} files)",
                    FormatBytes(stats.DeletedBytes), stats.DeletedFiles, stats.DeletedDirs,
                    FormatBytes(stats.SkippedBytes), stats.SkippedFiles));
            }
            if (!string.IsNullOrEmpty(stats.Note))
            {
                Console.WriteLine("  Note: " + stats.Note);
            }
        }

        private static long GetCDriveFreeBytes()
        {
            try
            {
                var drive = new DriveInfo("C");
                return drive.AvailableFreeSpace;
            }
            catch
            {
                return -1;
            }
        }

        private static long GetCDriveTotalBytes()
        {
            try
            {
                var drive = new DriveInfo("C");
                return drive.TotalSize;
            }
            catch
            {
                return -1;
            }
        }

        private static string FormatBytes(long bytes)
        {
            if (bytes < 0)
            {
                return "0 B";
            }
            string[] units = new string[] { "B", "KB", "MB", "GB", "TB" };
            double value = bytes;
            int unitIndex = 0;
            while (value >= 1024.0 && unitIndex < units.Length - 1)
            {
                value /= 1024.0;
                unitIndex++;
            }
            return string.Format("{0:0.##} {1}", value, units[unitIndex]);
        }
    }
}
