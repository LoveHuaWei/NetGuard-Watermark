// ============================================================================
// NetGuard v2.28 统一存储路径 (StoragePaths.cs)
//
// 目的: 截图暂存写入当前用户可写的 LocalApplicationData；长期取证保管库
//       固定在 CommonApplicationData，服务日志/自愈备份仍保留安装目录语义。
//       普通用户 home 只保存待服务搬走的暂存密文，绝不作为长期 Vault。
//
// 安装目录解析优先级:
//   1) 环境变量 NG_INSTALL_ROOT (现场/调试可临时覆盖)
//   2) HKLM\SOFTWARE\NetGuard\InstallPath (安装器写入)
//   3) 当前 exe 所在目录 (手工运行/旧安装的兼容回退)
//
// 编译: 同时编入 WatermarkGuard.exe / WatermarkService.exe (csc .NET 3.5)。
// 无第三方依赖, 兼容 Windows XP SP3 + .NET 3.5。
// ============================================================================

using System;
using System.IO;
using System.Text;
using Microsoft.Win32;

public static class NgStorage
{
    public const string RegistryKeyPath = @"SOFTWARE\NetGuard";

    public static string InstallRoot()
    {
        try
        {
            string env = Environment.GetEnvironmentVariable("NG_INSTALL_ROOT");
            if (!string.IsNullOrEmpty(env)) return TrimDir(env);

            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(RegistryKeyPath, false))
            {
                if (k != null)
                {
                    string v = k.GetValue("InstallPath", "") as string;
                    if (!string.IsNullOrEmpty(v)) return TrimDir(v);
                }
            }
        }
        catch { }

        return TrimDir(AppDomain.CurrentDomain.BaseDirectory);
    }

    public static string DataRoot() { return Path.Combine(InstallRoot(), "data"); }

    public static string StagingDirForUser(string localAppData)
    {
        return Path.Combine(TrimDir(localAppData), @"NetGuard\Evidence\Staging");
    }

    public static string StagingDir()
    {
        try
        {
            return StagingDirForUser(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
        }
        catch { return ""; }
    }

    public static string VaultDir()
    {
        try
        {
            string b = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            return Path.Combine(Path.Combine(b, "NetGuard"), "Vault");
        }
        catch { return ""; }
    }

    public static string LogDir() { return Path.Combine(DataRoot(), "logs"); }
    public static string BackupDir() { return Path.Combine(InstallRoot(), "backup"); }

    public static string LegacyInstallStagingDir(string installRoot)
    {
        return Path.Combine(TrimDir(installRoot), @"data\screens");
    }

    public static string LegacyInstallVaultDir(string installRoot)
    {
        return Path.Combine(TrimDir(installRoot), @"data\Vault");
    }

    public static bool IsUserModeInstall(string hklmMode, string hkcuMode)
    {
        // Any authoritative HKLM value wins over a stale per-user HKCU marker.
        // In particular HKLM InstallMode=admin or the Installed marker must never
        // downgrade an admin installation to user mode. Unknown input fails admin.
        if (!string.IsNullOrEmpty(hklmMode) && hklmMode.Trim().Length > 0) return false;
        return hkcuMode != null && string.Equals(hkcuMode.Trim(), "user", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsUserModeInstall()
    {
        string hklmMode = "";
        string hkcuMode = "";
        try
        {
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(RegistryKeyPath, false))
            {
                if (k != null)
                {
                    object mode = k.GetValue("InstallMode", null);
                    if (mode != null) hklmMode = mode.ToString();
                    object installed = k.GetValue("Installed", null);
                    if (installed != null && installed.ToString() != "0") hklmMode = "Installed";
                }
            }
        }
        catch { }
        try
        {
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RegistryKeyPath, false))
            {
                if (k != null)
                {
                    object mode = k.GetValue("InstallMode", null);
                    if (mode != null) hkcuMode = mode.ToString();
                }
            }
        }
        catch { }
        return IsUserModeInstall(hklmMode, hkcuMode);
    }

    public static string LegacyVaultDir()
    {
        try
        {
            string b = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            return Path.Combine(Path.Combine(b, "NetGuard"), "Vault");
        }
        catch { return ""; }
    }

    // ════════ Final review Important: shared verified-copy + evidence path validators ════════
    // Extracted from WatermarkService.CopyNgsVerified so the SYSTEM service legacy
    // migration and the ScreenVault user-mode legacy merge run EXACTLY one algorithm:
    // temporary copy in the destination directory, SHA-256 verification, atomic
    // same-directory rename, handle-based (delete-on-close) source removal. Per-caller
    // source/destination chain checks stay with the callers (delegate injection keeps
    // the service's FileAttributesOverride seam in charge of its own reparse decisions).
    // Compiled into Guard AND Service (.NET 3.5, no System.Core): custom delegates only.

    internal delegate bool ReparsePointCheck(string path);
    internal delegate bool PathChainStableCheck(string root, string candidate);
    internal delegate void VerifiedCopyFileDelegate(string source, string temp);
    internal delegate void VerifiedDeleteFileDelegate(string source);
    internal delegate void SourcePinnedForDeleteDelegate(string source);

    /// <summary>yyyy\MM\dd\*.ngs evidence layout check (no traversal, legal names,
    /// no Windows reserved device names) shared by the service and user-mode merge.</summary>
    public static bool IsEvidenceRelativePath(string relativePath)
    {
        string normalized;
        return TryNormalizeEvidenceRelativePath(relativePath, out normalized);
    }

    internal static bool TryNormalizeEvidenceRelativePath(string relativePath, out string normalized)
    {
        normalized = "";
        try
        {
            if (string.IsNullOrEmpty(relativePath) || relativePath != relativePath.Trim()) return false;
            if (Path.IsPathRooted(relativePath)) return false;
            if (relativePath[0] == '\\' || relativePath[0] == '/' || relativePath.IndexOf('/') >= 0) return false;
            string candidate = relativePath;
            if (candidate.IndexOf("..", StringComparison.Ordinal) >= 0
                || candidate.IndexOf(':') >= 0 || candidate.IndexOf('\0') >= 0) return false;
            string[] parts = candidate.Split('\\');
            if (parts.Length != 4) return false;
            for (int i = 0; i < parts.Length; i++)
                if (parts[i].Length == 0 || parts[i] == "." || parts[i] == "..") return false;
            if (!IsDigits(parts[0], 4) || !IsDigits(parts[1], 2) || !IsDigits(parts[2], 2)) return false;
            int year = DecimalValue(parts[0]);
            int month = DecimalValue(parts[1]);
            int day = DecimalValue(parts[2]);
            if (year < 1 || month < 1 || month > 12 || day < 1 || day > DateTime.DaysInMonth(year, month)) return false;
            string name = parts[3];
            if (name.Length <= 4 || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return false;
            if (!string.Equals(Path.GetExtension(name), ".ngs", StringComparison.OrdinalIgnoreCase)) return false;
            // Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9, any
            // case, trailing-dot aliases) are never evidence.
            if (IsReservedDeviceName(Path.GetFileNameWithoutExtension(name))) return false;
            normalized = parts[0] + "\\" + parts[1] + "\\" + parts[2] + "\\" + name;
            return true;
        }
        catch { normalized = ""; return false; }
    }

    private static bool IsDigits(string value, int count)
    {
        if (value == null || value.Length != count) return false;
        for (int i = 0; i < value.Length; i++) if (value[i] < '0' || value[i] > '9') return false;
        return true;
    }

    /// <summary>Windows reserved DOS device names (CON/PRN/AUX/NUL/COM1-9/LPT1-9).</summary>
    private static bool IsReservedDeviceName(string name)
    {
        if (string.IsNullOrEmpty(name)) return false;
        string baseName = name.TrimEnd('.', ' ');
        if (baseName.Length == 0) return false;
        if (baseName.Equals("CON", StringComparison.OrdinalIgnoreCase)
            || baseName.Equals("PRN", StringComparison.OrdinalIgnoreCase)
            || baseName.Equals("AUX", StringComparison.OrdinalIgnoreCase)
            || baseName.Equals("NUL", StringComparison.OrdinalIgnoreCase))
            return true;
        if (baseName.Length == 4)
        {
            string head = baseName.Substring(0, 3);
            if (!string.Equals(head, "COM", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(head, "LPT", StringComparison.OrdinalIgnoreCase)) return false;
            return baseName[3] >= '1' && baseName[3] <= '9';
        }
        return false;
    }

    private static int DecimalValue(string value)
    {
        int result = 0;
        for (int i = 0; i < value.Length; i++) result = result * 10 + (value[i] - '0');
        return result;
    }

    internal static bool PathEquals(string a, string b)
    {
        try
        {
            return string.Equals(Path.GetFullPath(a).TrimEnd('\\'), Path.GetFullPath(b).TrimEnd('\\'),
                StringComparison.OrdinalIgnoreCase);
        }
        catch { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }
    }

    internal static bool IsPathWithinRoot(string root, string candidate)
    {
        try
        {
            string fullRoot = Path.GetFullPath(root).TrimEnd('\\', '/');
            string fullCandidate = Path.GetFullPath(candidate);
            string prefix = fullRoot + "\\";
            return fullCandidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    /// <summary>
    /// True when the candidate stays inside the root and NO component of the path
    /// between them is a reparse point (the reparse decision is injected so the
    /// service keeps its FileAttributesOverride test seam).
    /// </summary>
    internal static bool IsPathChainStable(string root, string candidate, ReparsePointCheck isReparsePoint)
    {
        try
        {
            string fullRoot = Path.GetFullPath(root).TrimEnd('\\', '/');
            string fullCandidate = Path.GetFullPath(candidate).TrimEnd('\\', '/');
            if (!PathEquals(fullRoot, fullCandidate) && !IsPathWithinRoot(fullRoot, fullCandidate)) return false;
            if (isReparsePoint != null && isReparsePoint(fullRoot)) return false;
            if (PathEquals(fullRoot, fullCandidate)) return true;
            string relative = fullCandidate.Substring(fullRoot.Length).TrimStart('\\', '/');
            string[] parts = relative.Split('\\');
            string current = fullRoot;
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i].Length == 0 || parts[i] == "." || parts[i] == "..") return false;
                current = Path.Combine(current, parts[i]);
                if (isReparsePoint != null && isReparsePoint(current)) return false;
            }
            return true;
        }
        catch { return false; }
    }

    /// <summary>
    /// The shared verified copy: source is only ever removed when the destination
    /// holds byte-identical content (length + SHA-256). A same-name different-hash
    /// destination preserves BOTH files for inspection (returns false). The final
    /// source deletion is HANDLE-BASED (delete-on-close pin) so a parent directory
    /// replaced by a junction can never redirect the deletion onto another target.
    /// </summary>
    internal static bool CopyVerifiedFile(string source, string destination, string sourceRoot,
        ReparsePointCheck isReparsePoint, PathChainStableCheck isPathChainStable,
        VerifiedCopyFileDelegate copyFile, VerifiedDeleteFileDelegate deleteFile,
        SourcePinnedForDeleteDelegate sourcePinnedForDelete)
    {
        string temp = "";
        try
        {
            if (string.IsNullOrEmpty(source) || string.IsNullOrEmpty(destination)) return false;
            string src = Path.GetFullPath(source);
            string dst = Path.GetFullPath(destination);
            if (PathEquals(src, dst)
                || (isReparsePoint != null && (isReparsePoint(src) || isReparsePoint(dst)))) return false;
            if (sourceRoot != null && isPathChainStable != null && !isPathChainStable(sourceRoot, src)) return false;
            string destDir = Path.GetDirectoryName(dst);
            if (string.IsNullOrEmpty(destDir)) return false;
            Directory.CreateDirectory(destDir);

            if (File.Exists(dst)) return DeleteSourceIfVerified(src, dst, sourceRoot,
                isReparsePoint, isPathChainStable, deleteFile, sourcePinnedForDelete);

            temp = Path.Combine(destDir, Path.GetFileName(dst) + "." + Guid.NewGuid().ToString("N") + ".tmp");
            if (copyFile != null) copyFile(src, temp);
            else File.Copy(src, temp, false);
            if (sourceRoot != null && isPathChainStable != null && !isPathChainStable(sourceRoot, src)) return false;
            if (!SameFileContent(src, temp)) return false;
            if (sourceRoot != null && isPathChainStable != null && !isPathChainStable(sourceRoot, src)) return false;

            // A racing destination is never overwritten. Identical bytes allow source
            // cleanup; different bytes preserve both files for a later retry/inspection.
            if (File.Exists(dst)) return DeleteSourceIfVerified(src, dst, sourceRoot,
                isReparsePoint, isPathChainStable, deleteFile, sourcePinnedForDelete);
            File.Move(temp, dst); // same-directory temporary file: atomic rename
            temp = "";
            // If source deletion fails, the verified destination remains. The next pass
            // takes the existing-destination Duplicate path and retries source cleanup.
            return DeleteSourceIfVerified(src, dst, sourceRoot,
                isReparsePoint, isPathChainStable, deleteFile, sourcePinnedForDelete);
        }
        catch { return false; }
        finally
        {
            if (!string.IsNullOrEmpty(temp)) { try { if (File.Exists(temp)) File.Delete(temp); } catch { } }
        }
    }

    private static bool DeleteSourceIfVerified(string source, string destination, string sourceRoot,
        ReparsePointCheck isReparsePoint, PathChainStableCheck isPathChainStable,
        VerifiedDeleteFileDelegate deleteFile, SourcePinnedForDeleteDelegate sourcePinnedForDelete)
    {
        FileStream probe = null;
        try
        {
            if (sourceRoot != null && isPathChainStable != null && !isPathChainStable(sourceRoot, source)) return false;
            if (isReparsePoint != null && (isReparsePoint(source) || isReparsePoint(destination))) return false;
            if (deleteFile != null)
            {
                // Test seam: legacy pre-verify by path, then delegate the delete.
                if (!SameFileContent(source, destination)) return false;
                if (sourceRoot != null && isPathChainStable != null && !isPathChainStable(sourceRoot, source)) return false;
                deleteFile(source);
                return !File.Exists(source);
            }
            // The final source deletion is HANDLE-BASED: a plain probe handle pins the
            // verified file WITHOUT arming any deletion (its directory cannot be renamed
            // or junction-replaced while it is open), the PINNED bytes are re-verified,
            // then a delete-on-close pin makes the OS delete exactly this file object.
            probe = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            if (sourceRoot != null && isPathChainStable != null && !isPathChainStable(sourceRoot, source)) return false;
            if (!StreamMatchesFile(probe, destination)) return false;
            if (sourceRoot != null && isPathChainStable != null && !isPathChainStable(sourceRoot, source)) return false;
            using (FileStream pin = new FileStream(source, FileMode.Open, FileAccess.Read,
                FileShare.Read | FileShare.Delete, 1, FileOptions.DeleteOnClose))
            {
                if (sourcePinnedForDelete != null) sourcePinnedForDelete(source);
            }
            probe.Dispose();
            probe = null;
            return !File.Exists(source);
        }
        catch { return false; }
        finally
        {
            if (probe != null) { try { probe.Dispose(); } catch { } }
        }
    }

    private static bool TryFileDigest(string path, out long length, out string sha256)
    {
        length = 0;
        sha256 = "";
        try
        {
            using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                length = stream.Length;
                using (System.Security.Cryptography.SHA256 sha =
                    System.Security.Cryptography.SHA256.Create())
                {
                    byte[] hash = sha.ComputeHash(stream);
                    StringBuilder text = new StringBuilder(hash.Length * 2);
                    for (int i = 0; i < hash.Length; i++) text.Append(hash[i].ToString("x2"));
                    sha256 = text.ToString();
                }
            }
            return true;
        }
        catch { length = 0; sha256 = ""; return false; }
    }

    private static bool SameFileContent(string left, string right)
    {
        long leftLength, rightLength;
        string leftSha, rightSha;
        return TryFileDigest(left, out leftLength, out leftSha)
            && TryFileDigest(right, out rightLength, out rightSha)
            && leftLength == rightLength
            && string.Equals(leftSha, rightSha, StringComparison.Ordinal);
    }

    /// <summary>
    /// True when the bytes reachable through an open source handle are exactly the
    /// bytes of the destination file (length + SHA-256). Hashing the HANDLE (never a
    /// fresh path lookup) is what makes the deletion below provably hit the verified
    /// file object.
    /// </summary>
    private static bool StreamMatchesFile(FileStream probe, string destination)
    {
        long probeLength, destinationLength;
        string probeSha, destinationSha;
        try
        {
            probe.Seek(0, SeekOrigin.Begin);
            using (System.Security.Cryptography.SHA256 sha =
                System.Security.Cryptography.SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(probe);
                StringBuilder text = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++) text.Append(hash[i].ToString("x2"));
                probeSha = text.ToString();
                probeLength = probe.Length;
            }
            if (!TryFileDigest(destination, out destinationLength, out destinationSha)) return false;
            return probeLength == destinationLength
                && string.Equals(probeSha, destinationSha, StringComparison.Ordinal);
        }
        catch { return false; }
    }

    public static string LegacyStagingDir()
    {
        try { return Path.Combine(TrimDir(AppDomain.CurrentDomain.BaseDirectory), "screens"); }
        catch { return ""; }
    }

    public static string LegacyServiceLog()
    {
        try
        {
            string b = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            return Path.Combine(Path.Combine(b, "NetGuard"), "service_log.txt");
        }
        catch { return ""; }
    }

    private static string TrimDir(string s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        s = s.Trim();
        while (s.Length > 1 && (s.EndsWith("\\") || s.EndsWith("/")))
            s = s.Substring(0, s.Length - 1);
        return s;
    }
}
