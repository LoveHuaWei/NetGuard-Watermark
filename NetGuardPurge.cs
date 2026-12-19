// NetGuardPurge - unified silent cleanup tool for ALL generations of the
// NetGuard watermark client, so administrators can push one exe and then
// redeploy the fixed build.
//
// Removes (best effort, every step logged):
//   - processes: WatermarkClient/Overlay/Guard/Service.exe + legacy
//     Water.exe / Watermark.exe / Guard.exe (+ renamed variants from the
//     HKLM\SOFTWARE\NetGuard ClientExe/OverlayExe/GuardExe values)
//   - services: NetGuardWatermarkService (+ renamed ServiceName value) and any
//     service whose ImagePath references a watermark exe / install root
//     (scan-based, covers renamed and marker-less old installs). Stopped and
//     deleted via the SCM API - no shell tools involved.
//   - scheduled tasks: NetGuardWatermarkBoot / NetGuardWatermark, removed by
//     deleting the task registration files directly (System32\Tasks on
//     Vista/7+ and Windows\Tasks\*.job on XP) - no shell tools involved.
//   - registry: HKLM\SOFTWARE\NetGuard (both registry views, values harvested
//     first), HKCU\SOFTWARE\NetGuard, HKLM/HKCU Run autostart values,
//     SafeBoot Minimal/Network entries, WER Excluded Applications entries,
//     "Programs and Features" entry. Dual-view work goes through the registry
//     API with KEY_WOW64_* flags - no external tools, no command strings.
//   - files: program files (*.exe/*.config/*.cmd/*.txt/*.bat, audit/backup/
//     rollback subdirs) under every known install root; %ProgramData%\NetGuard\backup
//
// Preserved (evidence, listed in the log): <root>\data, machine vault
// %ALLUSERSPROFILE%\NetGuard\Vault, per-user staging %LOCALAPPDATA%\NetGuard.
//
// Usage: NetGuardPurge.exe [/log:<path>]
// Exit codes: 0 = purged or nothing found; 8 = partial failures (see log);
//            10 = not administrator.
//
// C# 3.0 / .NET 3.5 offline build, x86, XP SP3+. No dependency on product code.
// All registry-sourced strings are sanitized (SafeRegName/SafePath) before they
// are used inside registry paths or process-name lookups. The tool launches no
// external processes at all - SCM and registry work is done via advapi32.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace NetGuardPurge
{
    internal static class Program
    {
        private static readonly string[] KnownServiceNames = new string[]
        {
            "NetGuardWatermarkService",
        };

        private static readonly string[] KnownProcessNames = new string[]
        {
            "WatermarkClient", "WatermarkOverlay", "WatermarkGuard", "WatermarkService",
            "Water", "Watermark", "Guard",
        };

        private static readonly string[] WerImageNames = new string[]
        {
            "WatermarkClient.exe", "WatermarkOverlay.exe", "WatermarkGuard.exe",
            "WatermarkService.exe",
        };

        private static readonly string[] EphemeralSubdirs = new string[]
        {
            "audit", "backup", "rollback",
        };

        private static readonly string[] LegacyTaskNames = new string[]
        {
            "NetGuardWatermarkBoot", "NetGuardWatermark",
        };

        private static TextWriter log;
        private static int failures;

        private static int Main(string[] args)
        {
            string logPath = Path.Combine(Path.GetTempPath(), "NetGuardPurge.log");
            foreach (string a in args)
            {
                if (a != null && a.StartsWith("/log:", StringComparison.OrdinalIgnoreCase))
                {
                    string custom = SafePath(a.Substring(5).Trim('"'));
                    if (!string.IsNullOrEmpty(custom)) logPath = custom;
                }
            }

            using (log = new StreamWriter(logPath, false))
            {
                log.WriteLine("=== NetGuardPurge start " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " ===");
                log.WriteLine("process pointer size: " + IntPtr.Size * 8 + " bit");
                try
                {
                    if (!IsAdministrator())
                    {
                        Log("administrator check FAILED - rerun elevated (exit 10)");
                        return 10;
                    }
                    Log("administrator check OK");

                    // harvest install markers BEFORE deleting them
                    Dictionary<string, string> marks = HarvestMarks();
                    List<string> extraExeNames = CollectExtraExeNames(marks);

                    List<string> roots = CollectInstallRoots(marks);
                    List<string> serviceNames = CollectServiceNames(marks, roots);

                    Log("roots found: " + roots.Count + ", services found: " + serviceNames.Count);
                    foreach (string r in roots) Log("  root: " + r);
                    foreach (string s in serviceNames) Log("  service: " + s);

                    KillProcesses(extraExeNames);
                    StopAndDeleteServices(serviceNames);
                    DeleteLegacyTasks();
                    CleanRegistry(marks, serviceNames);
                    CleanFiles(roots);

                    Log("=== NetGuardPurge done, failures=" + failures + " ===");
                    if (failures > 0) Log("NOTE: partial failures above - rerun after reboot if files were locked.");
                    return failures > 0 ? 8 : 0;
                }
                catch (Exception ex)
                {
                    Log("FATAL: " + ex.ToString());
                    return 8;
                }
            }
        }

        // ---------- input sanitation ----------
        // Registry-sourced strings are machine-local but untrusted: reject anything
        // that could escape a registry path or a process-name lookup.
        private static bool SafeRegNameChar(char c)
        {
            return c != '\\' && c != '/' && c != '"' && c > 0x1f && c != 0x7f;
        }

        private static string SafeRegName(string s)
        {
            if (string.IsNullOrEmpty(s)) return null;
            foreach (char c in s)
                if (!SafeRegNameChar(c)) return null;
            return s;
        }

        private static string SafePath(string s)
        {
            if (string.IsNullOrEmpty(s)) return null;
            StringBuilder sb = new StringBuilder();
            foreach (char c in s.Trim('"'))
            {
                bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || c == ' ' || c == ':' || c == '\\' || c == '-' || c == '_' || c == '.'
                    || (c >= 0x4e00 && c <= 0x9fff);
                if (!ok) return null;
                sb.Append(c);
            }
            string r = sb.ToString();
            if (r.IndexOf("..", StringComparison.Ordinal) >= 0) return null;
            return r.Length > 0 ? r : null;
        }

        // ---------- admin check ----------
        // The HKLM write probe is authoritative: a UAC filtered token fails it even
        // when IsInRole(Administrator) passes.
        private static bool IsAdministrator()
        {
            try
            {
                RegistryKey k = Registry.LocalMachine.OpenSubKey("SOFTWARE", true);
                if (k == null) return false;
                using (k)
                {
                    string probe = "NetGuardPurgeProbe_" + Guid.NewGuid().ToString("N");
                    k.SetValue(probe, 1, RegistryValueKind.DWord);
                    k.DeleteValue(probe, false);
                    return true;
                }
            }
            catch
            {
                try
                {
                    WindowsPrincipal p = new WindowsPrincipal(WindowsIdentity.GetCurrent());
                    return p.IsInRole(WindowsBuiltInRole.Administrator);
                }
                catch
                {
                    return false;
                }
            }
        }

        // ---------- registry dual-view helpers (advapi32 P/Invoke) ----------
        private static readonly IntPtr HKEY_LOCAL_MACHINE = new IntPtr(unchecked((int)0x80000002));
        private const uint KEY_READ = 0x20019;
        private const uint KEY_WRITE = 0x20006;
        private const uint KEY_WOW64_32KEY = 0x0200;
        private const uint KEY_WOW64_64KEY = 0x0100;
        private const uint ERROR_SUCCESS = 0;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint RegOpenKeyExW(IntPtr hKey, string subKey, uint options,
            uint samDesired, out IntPtr result);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint RegQueryValueExW(IntPtr hKey, string name, IntPtr reserved,
            IntPtr type, byte[] data, ref uint size);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint RegEnumValueW(IntPtr hKey, uint index, StringBuilder name,
            ref uint nameLen, IntPtr reserved, IntPtr type, IntPtr data, IntPtr dataSize);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint RegEnumKeyExW(IntPtr hKey, uint index, StringBuilder name,
            ref uint nameLen, IntPtr reserved, IntPtr classBuf, IntPtr classLen, IntPtr lastWrite);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint RegDeleteKeyW(IntPtr hKey, string subKey);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint RegDeleteValueW(IntPtr hKey, string name);

        [DllImport("advapi32.dll")]
        private static extern uint RegCloseKey(IntPtr hKey);

        // open with an explicit wow64 view; 0 = native
        private static IntPtr RegOpenRead(string subKey, uint samExtra)
        {
            IntPtr h;
            uint rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, KEY_READ | samExtra, out h);
            if (rc != ERROR_SUCCESS) Log("reg open READ failed: " + subKey + " extra=0x" + samExtra.ToString("X") + " rc=" + rc);
            return rc == ERROR_SUCCESS ? h : IntPtr.Zero;
        }

        private static string RegQueryString(IntPtr hKey, string name)
        {
            uint size = 0;
            uint rc = RegQueryValueExW(hKey, name, IntPtr.Zero, IntPtr.Zero, null, ref size);
            if (rc != ERROR_SUCCESS || size == 0) return null;
            byte[] buf = new byte[size];
            rc = RegQueryValueExW(hKey, name, IntPtr.Zero, IntPtr.Zero, buf, ref size);
            if (rc != ERROR_SUCCESS) return null;
            string s = Encoding.Unicode.GetString(buf);
            int z = s.IndexOf('\0');
            if (z >= 0) s = s.Substring(0, z);
            return s;
        }

        private static Dictionary<string, string> HarvestMarks()
        {
            Dictionary<string, string> marks = new Dictionary<string, string>();
            foreach (uint wow in new uint[] { KEY_WOW64_64KEY, KEY_WOW64_32KEY })
            {
                IntPtr h = RegOpenRead(@"SOFTWARE\NetGuard", wow);
                if (h == IntPtr.Zero) continue;
                try
                {
                    uint idx = 0;
                    while (true)
                    {
                        uint nameLen = 256;
                        StringBuilder n = new StringBuilder(256);
                        uint rc = RegEnumValueW(h, idx, n, ref nameLen, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                        if (rc != ERROR_SUCCESS) break;
                        string name = n.ToString();
                        if (name.Length > 0 && !marks.ContainsKey(name))
                            marks[name] = RegQueryString(h, name) ?? "";
                        idx++;
                    }
                }
                finally { RegCloseKey(h); }
            }
            return marks;
        }

        // recursive delete under an explicitly opened parent (works on XP SP3+).
        // Subkeys that cannot be deleted (hardened ACLs, e.g. WatchV1Credentials)
        // are skipped - the enumeration index only advances on failure, otherwise
        // a successful delete renumbers the remaining keys back to index 0.
        private static void RegRecursiveDelete(IntPtr hKey)
        {
            uint i = 0;
            for (int guard = 0; guard < 4096; guard++)
            {
                uint nameLen = 256;
                StringBuilder n = new StringBuilder(256);
                uint rc = RegEnumKeyExW(hKey, i, n, ref nameLen, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                if (rc != ERROR_SUCCESS) break;
                IntPtr child;
                rc = RegOpenKeyExW(hKey, n.ToString(), 0, KEY_READ | KEY_WRITE, out child);
                if (rc == ERROR_SUCCESS)
                {
                    RegRecursiveDelete(child);
                    RegCloseKey(child);
                }
                rc = RegDeleteKeyW(hKey, n.ToString());
                if (rc != ERROR_SUCCESS)
                {
                    Log("reg subkey undeletable (skipped): " + n.ToString() + " err=" + rc);
                    i++; // move past it
                }
                // on success the remaining keys shift back to index i - do not advance
            }
            for (int vguard = 0; vguard < 4096; vguard++)
            {
                uint nameLen = 256;
                StringBuilder n = new StringBuilder(256);
                uint rc = RegEnumValueW(hKey, 0, n, ref nameLen, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                if (rc != ERROR_SUCCESS)
                {
                    if (rc != 259) Log("value enum ended rc=" + rc);
                    break;
                }
                uint dr = RegDeleteValueW(hKey, n.ToString());
                Log("  value delete '" + n.ToString() + "' rc=" + dr);
                if (dr != ERROR_SUCCESS) failures++;
            }
        }

        private static void RegDeleteTreeDual(string subKey)
        {
            foreach (uint wow in new uint[] { 0, KEY_WOW64_32KEY })
            {
                IntPtr h;
                uint rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0,
                    KEY_READ | KEY_WRITE | wow, out h);
                if (rc != ERROR_SUCCESS)
                {
                    Log("reg delete tree: open failed " + subKey + " extra=0x" + wow.ToString("X") + " rc=" + rc);
                    continue;
                }
                try
                {
                    RegRecursiveDelete(h);
                    Log("reg key cleared: HKLM\\" + subKey + " (extra=0x" + wow.ToString("X") + ")");
                }
                finally { RegCloseKey(h); }
            }
        }

        private static void RegDeleteKeyDual(string parentKey, string leaf)
        {
            foreach (uint wow in new uint[] { 0, KEY_WOW64_32KEY })
            {
                IntPtr h = RegOpenRead(parentKey, KEY_WRITE | wow);
                if (h == IntPtr.Zero) continue;
                try
                {
                    uint rc = RegDeleteKeyW(h, leaf);
                    if (rc == ERROR_SUCCESS)
                        Log("reg key deleted: HKLM\\" + parentKey + "\\" + leaf + " (view " + wow + ")");
                }
                finally { RegCloseKey(h); }
            }
        }

        // ---------- SCM helpers (advapi32 P/Invoke) ----------
        private const uint SC_MANAGER_CONNECT = 0x0001;
        private const uint SERVICE_STOP = 0x0020;
        private const uint SERVICE_QUERY_STATUS = 0x0004;
        private const uint DELETE_ACCESS = 0x00010000;
        private const uint SERVICE_CONTROL_STOP = 0x0001;
        private const uint SERVICE_STOPPED = 0x00000001;

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_STATUS
        {
            public uint dwServiceType;
            public uint dwCurrentState;
            public uint dwControlsAccepted;
            public uint dwWin32ExitCode;
            public uint dwServiceSpecificExitCode;
            public uint dwCheckPoint;
            public uint dwWaitHint;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManagerW(string machine, string database, uint access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenServiceW(IntPtr hSCM, string name, uint access);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool ControlService(IntPtr hService, uint code, ref SERVICE_STATUS status);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatus(IntPtr hService, ref SERVICE_STATUS status);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DeleteService(IntPtr hService);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CloseServiceHandle(IntPtr hSC);

        private static void StopAndDeleteServices(List<string> names)
        {
            IntPtr hSCM = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
            foreach (string rawName in names)
            {
                string name = SafeRegName(rawName);
                if (name == null) { Log("service name rejected: " + Short(rawName)); continue; }
                if (hSCM == IntPtr.Zero)
                {
                    Log("SCM unavailable - cannot delete service " + name);
                    failures++;
                    continue;
                }
                IntPtr hSvc = OpenServiceW(hSCM, name, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE_ACCESS);
                if (hSvc == IntPtr.Zero)
                {
                    Log("service not present: " + name);
                    continue;
                }
                try
                {
                    SERVICE_STATUS st = new SERVICE_STATUS();
                    if (ControlService(hSvc, SERVICE_CONTROL_STOP, ref st))
                    {
                        Log("service stop requested: " + name);
                        for (int i = 0; i < 40; i++)
                        {
                            if (!QueryServiceStatus(hSvc, ref st)) break;
                            if (st.dwCurrentState == SERVICE_STOPPED) break;
                            System.Threading.Thread.Sleep(500);
                        }
                    }
                    if (DeleteService(hSvc)) Log("service deleted: " + name);
                    else { failures++; Log("service delete FAILED: " + name + " err=" + Marshal.GetLastWin32Error()); }
                }
                finally { CloseServiceHandle(hSvc); }

                foreach (string view in new string[] { "Minimal", "Network" })
                {
                    DeleteNativeKey(@"SYSTEM\CurrentControlSet\Control\SafeBoot\" + view + "\\" + name);
                }
            }
            if (hSCM != IntPtr.Zero) CloseServiceHandle(hSCM);
        }

        // ---------- install markers ----------
        private static List<string> CollectExtraExeNames(Dictionary<string, string> marks)
        {
            List<string> names = new List<string>();
            foreach (string k in new string[] { "ClientExe", "OverlayExe", "GuardExe", "ServiceExe" })
            {
                if (!marks.ContainsKey(k) || string.IsNullOrEmpty(marks[k])) continue;
                string clean = SafePath(marks[k]);
                if (string.IsNullOrEmpty(clean)) continue;
                string baseName = Path.GetFileNameWithoutExtension(clean);
                if (!string.IsNullOrEmpty(baseName) && names.IndexOf(baseName) < 0)
                    names.Add(baseName);
            }
            return names;
        }

        // ---------- install roots ----------
        private static List<string> CollectInstallRoots(Dictionary<string, string> marks)
        {
            List<string> roots = new List<string>();
            string machine = Environment.GetEnvironmentVariable("ALLUSERSPROFILE");
            string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            AddRoot(roots, marks.ContainsKey("InstallPath") ? marks["InstallPath"] : null);
            AddRoot(roots, marks.ContainsKey("MigrationSourcePath") ? marks["MigrationSourcePath"] : null);
            AddRoot(roots, machine == null ? null : Path.Combine(machine, "NetGuardWatermark"));
            AddRoot(roots, progFiles == null ? null : Path.Combine(progFiles, "NetGuardWatermark"));
            AddRoot(roots, local == null ? null : Path.Combine(local, "NetGuardWatermark"));

            // old per-drive roots (v3.0 PickDrive era) and other local profiles
            for (char d = 'C'; d <= 'Z'; d++)
            {
                string dp = d + ":\\NetGuardWatermark";
                if (d == 'C' || Directory.Exists(dp)) AddRoot(roots, dp);
            }
            foreach (string profile in EnumOtherProfiles())
                AddRoot(roots, Path.Combine(Path.Combine(
                    Path.Combine(profile, "AppData"), "Local"), "NetGuardWatermark"));

            return roots;
        }

        private static void AddRoot(List<string> roots, string path)
        {
            string clean = SafePath(path);
            if (string.IsNullOrEmpty(clean)) return;
            try { clean = Path.GetFullPath(clean); } catch { return; }
            foreach (string r in roots)
                if (string.Equals(r, clean, StringComparison.OrdinalIgnoreCase)) return;
            if (Directory.Exists(clean)) roots.Add(clean);
        }

        private static IEnumerable<string> EnumOtherProfiles()
        {
            string winDir = Environment.GetEnvironmentVariable("SystemRoot");
            if (string.IsNullOrEmpty(winDir)) yield break;
            string profilesRoot = SafePath(Path.GetFullPath(
                Path.Combine(Path.Combine(winDir, ".."), "Users")));
            if (profilesRoot == null || !Directory.Exists(profilesRoot)) yield break;
            string me = Environment.UserName;
            foreach (string dir in Directory.GetDirectories(profilesRoot))
            {
                string leaf = Path.GetFileName(dir);
                if (string.Equals(leaf, me, StringComparison.OrdinalIgnoreCase)) continue;
                if (leaf.EndsWith(".Default", StringComparison.OrdinalIgnoreCase)) continue;
                yield return dir;
            }
        }

        // ---------- services (scan-based discovery) ----------
        private static List<string> CollectServiceNames(Dictionary<string, string> marks, List<string> roots)
        {
            List<string> names = new List<string>();
            if (marks.ContainsKey("ServiceName"))
            {
                string safe = SafeRegName(marks["ServiceName"]);
                if (!string.IsNullOrEmpty(safe)) names.Add(safe);
            }
            foreach (string n in KnownServiceNames)
                if (names.IndexOf(n) < 0) names.Add(n);

            // scan-based fallback over HKLM\SYSTEM\CurrentControlSet\Services (native view)
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
            {
                if (k != null)
                {
                    foreach (string svc in k.GetSubKeyNames())
                    {
                        if (names.IndexOf(svc) >= 0) continue;
                        using (RegistryKey s = k.OpenSubKey(svc))
                        {
                            if (s == null) continue;
                            string image = Convert.ToString(s.GetValue("ImagePath"));
                            if (string.IsNullOrEmpty(image)) continue;
                            string norm = image.ToLowerInvariant();
                            bool hit = norm.Contains("watermark") || norm.Contains("netguard");
                            if (!hit)
                            {
                                foreach (string r in roots)
                                {
                                    string lr = r.ToLowerInvariant();
                                    if (norm.Contains(lr)) { hit = true; break; }
                                }
                            }
                            if (hit && SafeRegName(svc) != null) names.Add(svc);
                        }
                    }
                }
            }
            return names;
        }

        // ---------- processes ----------
        private static void KillProcesses(List<string> extraNames)
        {
            List<string> all = new List<string>(KnownProcessNames);
            foreach (string n in extraNames)
                if (all.IndexOf(n) < 0) all.Add(n);
            foreach (string name in all)
            {
                foreach (Process p in Process.GetProcessesByName(name))
                {
                    try
                    {
                        Log("kill process: " + name + " PID=" + p.Id);
                        p.Kill();
                    }
                    catch (Exception ex)
                    {
                        Log("kill failed (" + name + " PID=" + p.Id + "): " + Short(ex.Message));
                    }
                    finally { p.Dispose(); }
                }
            }
        }

        // ---------- scheduled tasks ----------
        // Tasks are removed by deleting their registration files directly:
        //   Vista/7+ : C:\Windows\System32\Tasks\<task name>
        //   XP       : C:\Windows\Tasks\<task name>.job
        // Both are literal names; no process is launched.
        private static void DeleteLegacyTasks()
        {
            string winDir = Environment.GetEnvironmentVariable("SystemRoot");
            if (string.IsNullOrEmpty(winDir)) return;
            foreach (string taskName in LegacyTaskNames)
            {
                string tasksDir = Path.Combine(winDir, "System32");
                string vistaPath = SafePath(Path.Combine(Path.Combine(tasksDir, "Tasks"), taskName));
                string xpTasksDir = Path.Combine(winDir, "Tasks");
                string xpPath = SafePath(Path.Combine(xpTasksDir, taskName + ".job"));
                DeleteTaskFile(vistaPath);
                DeleteTaskFile(xpPath);
            }
        }

        private static void DeleteTaskFile(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
            try
            {
                File.Delete(path);
                Log("task file deleted: " + path);
            }
            catch (Exception ex)
            {
                failures++;
                Log("task file delete FAILED: " + path + " - " + Short(ex.Message));
            }
        }

        // ---------- registry ----------
        private static void CleanRegistry(Dictionary<string, string> marks, List<string> serviceNames)
        {
            string runKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
            List<string> runValues = new List<string>();
            runValues.Add("NetGuardWatermark");
            runValues.Add("NetGuardWatermarkService");
            if (marks.ContainsKey("ServiceName"))
            {
                string safe = SafeRegName(marks["ServiceName"]);
                if (!string.IsNullOrEmpty(safe)) runValues.Add(safe);
            }

            foreach (string v in runValues)
            {
                DeleteValue(Registry.LocalMachine, runKey, v);
                DeleteValue(Registry.CurrentUser, runKey, v);
            }
            DeleteValue(Registry.CurrentUser,
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "NetGuardWatermarkUser");

            // SafeBoot entries for every known/renamed service name
            List<string> svc = new List<string>(serviceNames);
            if (svc.IndexOf("NetGuardWatermarkService") < 0) svc.Add("NetGuardWatermarkService");
            foreach (string name in svc)
                foreach (string view in new string[] { "Minimal", "Network" })
                {
                    string leaf = SafeRegName(name);
                    if (leaf == null) continue;
                    DeleteNativeKey(@"SYSTEM\CurrentControlSet\Control\SafeBoot\" + view + "\\" + leaf);
                }

            // WER excluded applications: known + renamed exe names
            List<string> wer = new List<string>(WerImageNames);
            foreach (string k in new string[] { "ClientExe", "OverlayExe", "GuardExe", "ServiceExe" })
            {
                if (!marks.ContainsKey(k) || string.IsNullOrEmpty(marks[k])) continue;
                string clean = SafePath(marks[k]);
                if (string.IsNullOrEmpty(clean)) continue;
                string fn = Path.GetFileName(clean);
                if (!string.IsNullOrEmpty(fn) && wer.IndexOf(fn) < 0) wer.Add(fn);
            }
            foreach (string v in wer)
                DeleteValue(Registry.LocalMachine,
                    @"SOFTWARE\Microsoft\Windows\Windows Error Reporting\Excluded Applications", v);

            // "Programs and Features" entry (dual view)
            RegDeleteKeyDual(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "NetGuardWatermark");

            // install markers (dual view recursive)
            RegDeleteTreeDual(@"SOFTWARE\NetGuard");

            // HKCU marker
            try
            {
                using (RegistryKey cu = Registry.CurrentUser.OpenSubKey("SOFTWARE", true))
                {
                    if (cu != null)
                    {
                        foreach (string sub in cu.GetSubKeyNames())
                        {
                            if (string.Equals(sub, "NetGuard", StringComparison.OrdinalIgnoreCase))
                            {
                                cu.DeleteSubKeyTree("NetGuard");
                                Log("reg delete HKCU\\SOFTWARE\\NetGuard");
                                break;
                            }
                        }
                    }
                }
            }
            catch (Exception ex) { Log("HKCU cleanup skipped: " + Short(ex.Message)); }
        }

        private static void DeleteValue(RegistryKey baseKey, string path, string value)
        {
            try
            {
                using (RegistryKey k = baseKey.OpenSubKey(path, true))
                {
                    if (k == null) { Log("reg value: key open failed " + path); return; }
                    if (k.GetValue(value) == null) { Log("reg value not present: " + path + " \\ " + value); return; }
                    k.DeleteValue(value, false);
                    Log("reg value deleted: " + path + " \\ " + value);
                }
            }
            catch (Exception ex)
            {
                failures++;
                Log("reg value delete FAILED: " + path + " \\ " + value + " - " + Short(ex.Message));
            }
        }

        private static void DeleteNativeKey(string path)
        {
            try
            {
                int cut = path.LastIndexOf('\\');
                using (RegistryKey parent = Registry.LocalMachine.OpenSubKey(path.Substring(0, cut), true))
                {
                    if (parent == null) return;
                    string leaf = path.Substring(cut + 1);
                    foreach (string sub in parent.GetSubKeyNames())
                    {
                        if (string.Equals(sub, leaf, StringComparison.OrdinalIgnoreCase))
                        {
                            parent.DeleteSubKeyTree(leaf);
                            Log("reg key deleted: HKLM\\" + path);
                            return;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Log("reg key delete skipped: " + path + " - " + Short(ex.Message));
            }
        }

        // ---------- files ----------
        private static void CleanFiles(List<string> roots)
        {
            foreach (string root in roots)
            {
                Log("root cleanup: " + root);
                foreach (string sub in EphemeralSubdirs)
                {
                    string p = Path.Combine(root, sub);
                    if (Directory.Exists(p))
                    {
                        try { Directory.Delete(p, true); Log("  removed dir: " + p); }
                        catch (Exception ex) { failures++; Log("  FAILED dir: " + p + " - " + Short(ex.Message)); }
                    }
                }
                foreach (string f in Directory.GetFiles(root))
                {
                    string ext = Path.GetExtension(f).ToLowerInvariant();
                    if (ext == ".exe" || ext == ".config" || ext == ".cmd" || ext == ".txt"
                        || ext == ".bat" || ext == ".probebak")
                    {
                        try { File.Delete(f); Log("  removed file: " + f); }
                        catch (Exception ex) { failures++; Log("  FAILED file: " + f + " - " + Short(ex.Message)); }
                    }
                }
                if (Directory.Exists(Path.Combine(root, "data")))
                    Log("  preserved evidence: " + Path.Combine(root, "data"));
            }
            // old self-heal backup under ProgramData
            string pdBackup = Path.Combine(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "NetGuard"), "backup");
            if (Directory.Exists(pdBackup))
            {
                try { Directory.Delete(pdBackup, true); Log("removed: " + pdBackup); }
                catch (Exception ex) { failures++; Log("FAILED: " + pdBackup + " - " + Short(ex.Message)); }
            }
            // legacy per-machine evidence locations: log only
            string machine = Environment.GetEnvironmentVariable("ALLUSERSPROFILE");
            if (machine != null)
            {
                string vault = Path.Combine(Path.Combine(machine, "NetGuard"), "Vault");
                if (Directory.Exists(vault)) Log("preserved vault: " + vault);
                string legacyLog = Path.Combine(Path.Combine(machine, "NetGuard"), "service_log.txt");
                if (File.Exists(legacyLog)) Log("preserved legacy log: " + legacyLog);
            }
        }

        private static string Short(string s)
        {
            if (s == null) return "";
            s = s.Replace("\r", " ").Replace("\n", " ");
            return s.Length > 160 ? s.Substring(0, 160) : s;
        }

        private static void Log(string line)
        {
            Console.WriteLine(line);
            log.WriteLine("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + line);
            log.Flush();
        }
    }
}
