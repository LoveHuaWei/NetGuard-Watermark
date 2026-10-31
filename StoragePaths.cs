// ============================================================================
// NetGuard v2.28 统一存储路径 (StoragePaths.cs)
//
// 目的: 截图暂存/取证保管库/服务日志/自愈备份不再默认写 C:\ProgramData,
//       而是统一下沉到"安装目录\data"下。安装器优先把安装目录放到 D: 等
//       非系统固定盘, 因此截图、保管库和日志也随安装目录离开 C:。
//
// 解析优先级:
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
    public static string StagingDir() { return Path.Combine(DataRoot(), "screens"); }
    public static string VaultDir() { return Path.Combine(DataRoot(), "Vault"); }
    public static string LogDir() { return Path.Combine(DataRoot(), "logs"); }
    public static string BackupDir() { return Path.Combine(InstallRoot(), "backup"); }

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
