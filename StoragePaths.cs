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
