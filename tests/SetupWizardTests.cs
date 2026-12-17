// ============================================================================
// NetGuard visual installer test bundle (tests/SetupWizardTests.cs)
//
// Task 1 shared destination validator contract (docs/superpowers/specs/
// 2026-11-20-visual-installer-validation-design.md): DestValidator.Validate(
// destination, vault, staging, out error) and the NetGuardSetup
// --validate-dest CLI entry read NG_INSTALL_DEST/NG_VAULT/NG_STAG and return
// 0 = valid, 11 = rejected, 12 = cannot safely validate.
//
// Task 3 wizard orchestration (docs/superpowers/specs/
// 2026-11-19-visual-installer-design.md section 3/4/5): the pure helpers
// behind the single-page WinForms wizard - mode defaults and evidence
// explanations, the user-mode HKLM precheck through a fake store, the
// install.cmd start construction (destination ONLY through NG_INSTALL_DEST,
// never on the command line), the one-shot runas self-restart arguments, the
// UAC-cancel classification, the single-instance mutex, the tail-only log
// reader, the exit-code-plus-SUCCESS-line double gate (the ALREADY_ADMIN
// exit 0 never counts as success) and the secret/environment-dump log
// sanitization. The form itself is never instantiated: the real UI, UAC
// prompt, runas elevation, XP/Win7 and high-DPI behavior is not_run.
//
// Task 3 fix 1 adds three evidence layers on top: the PRODUCTION
// InstallOrchestrator (the exact object the wizard form delegates to) is
// driven end to end with injected fakes so the real call sequence is
// observed (one runas restart for unelevated admin, one /silent /elevated
// child with NG_INSTALL_DEST injection for the elevated continuation and
// for an already-elevated admin, zero processes plus no user-mode fallback
// on UAC cancel 1223, the HKLM precheck before the one /silent /user child,
// zero processes on a rejected destination 11, and never Kill or any
// rollback/delete on the close path); the single-instance mutex is proven
// by spawning this test exe as a REAL second process through the test-only
// --mutex-probe mode (exclusion, release-then-acquire and abandoned-mutex
// recovery - the cross-thread test stays as same-process reentrancy evidence
// only); and any secret-marker log line is redacted as the whole fixed
// [REDACTED] marker (no prefix preserved, the raw secret substring never
// appears). Evidence-explanation expectations are computed independently
// through Environment.GetFolderPath, never from the production
// VaultPath/StagingPath helpers.
//
// The fixture NEVER runs install.cmd, NEVER touches the real machine Vault
// (%ALLUSERSPROFILE%\NetGuard\Vault), the per-user Staging evidence tree,
// System32, logs, services or the registry, and NEVER creates or executes a
// temporary PowerShell or other temporary script file. All destinations,
// junctions (cmd builtin `mklink /J`, invoked through an absolute
// %SystemRoot%\system32\cmd.exe path) and SUBST drive letters (DefineDosDevice)
// live in isolated %TEMP% roots and are removed again; every mapping is
// reserved from a currently-free drive letter and released in a finally block.
// The same-volume alias fixture maps a SECOND free drive letter with
// DefineDosDeviceW directly to the raw \Device\HarddiskVolumeN target of the
// %TEMP% volume (not a \??\ SUBST alias) and removes the definition again in
// its finally block; the global runner finally re-checks every reserved
// letter, so no drive mapping can leak out of a run.
// Pure-text rejection cases (relative/UNC/device/root/newline/metacharacter/
// traversal/dot-space/8.3) are rejected before any filesystem access, so they
// never probe a real directory. Real XP/Win7, UAC and full install/migration
// behavior is not_run - this bundle covers the shared core only.
//
// Task 4 build/docs contract: build_all.bat must compile the visual setup
// wizard NetGuardSetup.exe into release\client with /platform:anycpu (on x64
// the elevated process must read the native HKLM view and launch System32
// cmd.exe exactly like the interactive install.cmd; an x86 build would split
// InstallMode across Wow6432Node), /main:NetGuard.Setup.NetGuardSetup,
// /target:winexe and the dual-runtime same-name .config, and the artifact
// verification must include it because install.cmd requires it beside the
// scripts. The manual must document the visual installer, directory
// selection, unchanged evidence paths, single UAC, existing-admin block,
// shared validation, metacharacter limits, the dual exit-code 11/12 meanings,
// the caret limitation of a direct /dest, the missing-exe rejection and the
// not_run boundary, and must drop the stale "v3.0 no setup" claims while
// keeping the install.cmd /silent and UNC instructions. build_all.bat is
// ANSI/GBK and is read explicitly as GBK so its Chinese artifact-count
// comment is checked without machine-codepage dependence; the manual is
// UTF-8. These are text contracts on the checked-in sources only - no
// build, install, real UI or UAC runs here.
//
// Single-exe build/docs contract: Step 7 hashes WatermarkClient.exe,
// its CLR config, NetGuardSetup.exe, WatermarkServer.exe, start_server.sh,
// and netguard-server.service (six SHA256 entries). README.md's delivery
// sections must describe the 1 exe + 1 config client payload, exclude the
// visual wizard from standard delivery, and keep optional /dest validation.
// README.md is UTF-8 and is read as UTF-8.
//
// Compiled by tests/run_setup_tests.cmd with the real product source
// (SetupWizard.cs) into one .NET 3.5 / C# 3 test exe - no Task/async/await,
// no LINQ, no post-3.5 APIs. The test exe re-invokes ITSELF with
// --validate-dest to exercise the production CLI entry end to end.
// ============================================================================

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using NetGuard.Setup;

internal static class SetupWizardTests
{
    // ---- Win32 used by the FIXTURE only (the validator has its own P/Invokes) ----
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool DefineDosDeviceW(int dwFlags, string lpDeviceName, string lpTargetPath);

    private const int DddRemoveDefinition = 2;
    private const int DddRawTargetPath = 1; // DDD_RAW_TARGET_PATH: map the letter directly to an NT device object

    private static readonly List<string> TempRoots = new List<string>();
    private static readonly List<char> ReservedDrives = new List<char>();
    private static int leftoverDrives;
    private static int leftoverRoots;
    private static string lastError;

    // ---- tiny assertion helpers ----
    private static void Check(bool condition, string what)
    {
        if (!condition) throw new Exception("check failed: " + what);
    }

    private static void Expect(int expected, int got, string label)
    {
        if (got != expected)
            throw new Exception(label + ": expected exit " + expected + " but got " + got +
                (lastError == null || lastError.Length == 0 ? "" : " (" + lastError + ")"));
    }

    private static int ValidateDest(string destination, string vault, string staging)
    {
        string err;
        int rc = DestValidator.Validate(destination, vault, staging, out err);
        lastError = err;
        return rc;
    }

    // ---- isolated temp fixtures ----
    private static string NewTempRoot(string name)
    {
        string root = Path.Combine(Path.GetTempPath(),
            "ng_setup_wiz_" + name + "_" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(root);
        TempRoots.Add(root);
        return root;
    }

    private static string EvidenceVault(string name)
    {
        return Path.Combine(Path.Combine(NewTempRoot(name), "V"), "Vault");
    }

    private static string EvidenceStaging(string name)
    {
        return Path.Combine(Path.Combine(NewTempRoot(name), "S"), "Staging");
    }

    // ---- cmd builtin mklink /J through an absolute cmd.exe path ----
    private static void CreateJunction(string link, string target)
    {
        string cmd = Environment.GetEnvironmentVariable("SystemRoot");
        if (cmd == null || cmd.Length == 0) throw new Exception("SystemRoot is not set");
        cmd = Path.Combine(Path.Combine(cmd, "system32"), "cmd.exe");
        ProcessStartInfo psi = new ProcessStartInfo(cmd, "/c mklink /J \"" + link + "\" \"" + target + "\"");
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        using (Process p = Process.Start(psi))
        {
            p.WaitForExit();
            if (p.ExitCode != 0) throw new Exception("mklink failed rc=" + p.ExitCode + " link=" + link);
        }
        if (!Directory.Exists(link)) throw new Exception("junction was not created: " + link);
    }

    // ---- SUBST fixtures: reserve a currently-free letter, release it in Main ----
    private static bool DriveInUse(char letter)
    {
        StringBuilder sb = new StringBuilder(2048);
        uint n = QueryDosDeviceW(letter + ":", sb, 2048);
        return n != 0;
    }

    private static char ReserveSubstDrive()
    {
        for (char c = 'D'; c <= 'Z'; c++)
        {
            if (DriveInUse(c)) continue;
            string target = Path.Combine(NewTempRoot("subst"), "target");
            Directory.CreateDirectory(target);
            if (!DefineDosDeviceW(0, c + ":", target))
                throw new Exception("DefineDosDevice failed for " + c + ": err=" + Marshal.GetLastWin32Error());
            ReservedDrives.Add(c);
            return c;
        }
        throw new Exception("no free drive letter available for the SUBST fixture");
    }

    private static void ReleaseSubstDrives()
    {
        for (int i = 0; i < ReservedDrives.Count; i++)
        {
            char c = ReservedDrives[i];
            int guard = 0;
            while (DriveInUse(c) && guard < 8)
            {
                if (!DefineDosDeviceW(DddRemoveDefinition, c + ":", null)) break;
                guard++;
            }
            if (DriveInUse(c)) leftoverDrives++;
        }
    }

    // ---- same-volume alias fixture: raw \Device\HarddiskVolumeN target ----
    // Returns the temp volume's harddisk device target (first QueryDosDevice
    // target of the drive), or null when the temp drive is not a local
    // harddisk volume (the sub-check is then skipped with a NOTE).
    private static string FindHarddiskVolumeTarget(string driveWithColon)
    {
        StringBuilder sb = new StringBuilder(2048);
        uint n = QueryDosDeviceW(driveWithColon, sb, 2048);
        if (n == 0) return null;
        string target = sb.ToString(); // first NUL-separated target of the drive
        const string HarddiskPrefix = "\\Device\\HarddiskVolume";
        if (!target.StartsWith(HarddiskPrefix)) return null;
        string digits = target.Substring(HarddiskPrefix.Length);
        if (digits.Length == 0) return null;
        for (int i = 0; i < digits.Length; i++)
            if (digits[i] < '0' || digits[i] > '9') return null;
        return target;
    }

    private static char FindFreeDriveLetter()
    {
        for (char c = 'D'; c <= 'Z'; c++)
            if (!DriveInUse(c)) return c;
        throw new Exception("no free drive letter available for the volume-alias fixture");
    }

    // ---- production CLI entry, end to end, through a child of this test exe ----
    private static int RunCli(string arg, string destination, string vault, string staging)
    {
        Assembly entry = Assembly.GetEntryAssembly();
        if (entry == null || entry.Location == null || entry.Location.Length == 0)
            throw new Exception("cannot locate the test exe for the child CLI run");
        ProcessStartInfo psi = new ProcessStartInfo(entry.Location, arg);
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.EnvironmentVariables.Remove("NG_INSTALL_DEST");
        psi.EnvironmentVariables.Remove("NG_VAULT");
        psi.EnvironmentVariables.Remove("NG_STAG");
        if (destination != null) psi.EnvironmentVariables["NG_INSTALL_DEST"] = destination;
        if (vault != null) psi.EnvironmentVariables["NG_VAULT"] = vault;
        if (staging != null) psi.EnvironmentVariables["NG_STAG"] = staging;
        using (Process p = Process.Start(psi))
        {
            p.WaitForExit();
            return p.ExitCode;
        }
    }

    // =====================================================================
    // accept cases
    // =====================================================================

    private static void Dest_AcceptsPlainDirectory()
    {
        string root = NewTempRoot("acc1");
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(root, "NetGuard"),
            EvidenceVault("evacc1"), EvidenceStaging("seacc1")), "plain nonexistent destination");
    }

    private static void Dest_AcceptsExistingDirectoryTree()
    {
        string root = NewTempRoot("acc2");
        Directory.CreateDirectory(Path.Combine(Path.Combine(Path.Combine(root, "Existing"), "NetGuard"), "data"));
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(Path.Combine(root, "Existing"), "NetGuard"),
            EvidenceVault("evacc2"), EvidenceStaging("seacc2")), "existing destination tree");
    }

    private static void Dest_AcceptsSpacesAndParentheses()
    {
        string root = NewTempRoot("acc3");
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(root, "NetGuard (Watermark)"),
            EvidenceVault("evacc3"), EvidenceStaging("seacc3")), "spaces and parentheses destination");
    }

    private static void Dest_AcceptsChineseDirectory()
    {
        string root = NewTempRoot("acc4");
        string chinese = Path.Combine(root, "水印防护目录");
        Directory.CreateDirectory(chinese);
        Expect(DestValidator.Valid, ValidateDest(chinese,
            EvidenceVault("evacc4"), EvidenceStaging("seacc4")), "existing Chinese destination");
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(chinese, "新子目录"),
            EvidenceVault("evacc4"), EvidenceStaging("seacc4")), "nonexistent Chinese tail");
    }

    private static void Dest_AcceptsSingleTrailingSeparator()
    {
        string root = NewTempRoot("acc5");
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(root, "NetGuard") + "\\",
            EvidenceVault("evacc5"), EvidenceStaging("seacc5")), "single trailing backslash is normalized");
    }

    private static void Dest_AcceptsMixedSeparatorInput()
    {
        string root = NewTempRoot("acc6");
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(root, "NetGuard") + "/Sub",
            EvidenceVault("evacc6"), EvidenceStaging("seacc6")), "single forward separator mid-path is normalized");
    }

    private static void Dest_AcceptsTildeWithoutDigit()
    {
        string root = NewTempRoot("acc7");
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(root, "Dest~"),
            EvidenceVault("evacc7"), EvidenceStaging("seacc7")), "tilde without a following digit is not an 8.3 alias");
    }

    private static void Dest_AcceptsMissingTailUnderExistingRoot()
    {
        string root = NewTempRoot("acc8");
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(Path.Combine(Path.Combine(Path.Combine(root, "A"), "B"), "C"), "D"),
            EvidenceVault("evacc8"), EvidenceStaging("seacc8")), "missing tail falls back to the existing ancestor");
    }

    // =====================================================================
    // reject cases (pure text: no filesystem access happens for these)
    // =====================================================================

    private static void Dest_RejectsEmptyAndWhitespaceDestination()
    {
        string vault = EvidenceVault("evrej1");
        string stag = EvidenceStaging("serej1");
        Expect(DestValidator.Rejected, ValidateDest("", vault, stag), "empty destination");
        Expect(DestValidator.Rejected, ValidateDest(null, vault, stag), "null destination");
        Expect(DestValidator.Rejected, ValidateDest("   ", vault, stag), "whitespace-only destination");
    }

    private static void Dest_RejectsRelativePaths()
    {
        string vault = EvidenceVault("evrej2");
        string stag = EvidenceStaging("serej2");
        Expect(DestValidator.Rejected, ValidateDest("NetGuard", vault, stag), "bare relative path");
        Expect(DestValidator.Rejected, ValidateDest(".\\NetGuard", vault, stag), "dot-prefixed relative path");
        Expect(DestValidator.Rejected, ValidateDest("NetGuard\\Sub", vault, stag), "nested relative path");
        Expect(DestValidator.Rejected, ValidateDest("\\NetGuard", vault, stag), "rooted path without a drive letter");
    }

    private static void Dest_RejectsUncPaths()
    {
        Expect(DestValidator.Rejected, ValidateDest("\\\\server\\share\\NetGuard",
            EvidenceVault("evrej3"), EvidenceStaging("serej3")), "UNC destination");
    }

    private static void Dest_RejectsDevicePaths()
    {
        string vault = EvidenceVault("evrej4");
        string stag = EvidenceStaging("serej4");
        Expect(DestValidator.Rejected, ValidateDest("\\\\.\\C:\\NetGuard", vault, stag), "win32 device namespace path");
        Expect(DestValidator.Rejected, ValidateDest("\\\\?\\C:\\NetGuard", vault, stag), "extended-length prefix path");
        Expect(DestValidator.Rejected, ValidateDest("\\\\.\\COM1", vault, stag), "dos device path");
    }

    private static void Dest_RejectsDriveRoot()
    {
        string vault = EvidenceVault("evrej5");
        string stag = EvidenceStaging("serej5");
        Expect(DestValidator.Rejected, ValidateDest("C:\\", vault, stag), "drive root with backslash");
        Expect(DestValidator.Rejected, ValidateDest("C:", vault, stag), "drive letter alone (drive-relative)");
        Expect(DestValidator.Rejected, ValidateDest("C:/", vault, stag), "drive root with forward slash");
    }

    private static void Dest_RejectsNewlineInPath()
    {
        string vault = EvidenceVault("evrej6");
        string stag = EvidenceStaging("serej6");
        Expect(DestValidator.Rejected, ValidateDest("C:\\Dest" + "\n" + "X", vault, stag), "embedded line feed");
        Expect(DestValidator.Rejected, ValidateDest("C:\\Dest" + "\r" + "X", vault, stag), "embedded carriage return");
    }

    private static void Dest_RejectsShellMetaCharacters()
    {
        string vault = EvidenceVault("evrej7");
        string stag = EvidenceStaging("serej7");
        char[] metas = new char[] { '"', '\'', '`', '&', '<', '>', '|', '%', '!', '^' };
        for (int i = 0; i < metas.Length; i++)
            Expect(DestValidator.Rejected, ValidateDest("C:\\De" + metas[i] + "st", vault, stag),
                "metacharacter " + metas[i] + " in destination");
    }

    private static void Dest_RejectsParentTraversal()
    {
        string vault = EvidenceVault("evrej8");
        string stag = EvidenceStaging("serej8");
        string root = NewTempRoot("rej8");
        Expect(DestValidator.Rejected, ValidateDest("C:\\A\\..\\B", vault, stag), "embedded .. component");
        Expect(DestValidator.Rejected, ValidateDest("C:\\..", vault, stag), "terminal .. component");
        Expect(DestValidator.Rejected, ValidateDest("C:\\A\\B\\..", vault, stag), "trailing .. component");
        Expect(DestValidator.Rejected, ValidateDest(root + "\\A\\..\\B", vault, stag), ".. component under a real root");
    }

    private static void Dest_RejectsTrailingDotAndSpaceComponents()
    {
        string vault = EvidenceVault("evrej9");
        string stag = EvidenceStaging("serej9");
        string root = NewTempRoot("rej9");
        Expect(DestValidator.Rejected, ValidateDest("C:\\Dest.", vault, stag), "terminal trailing dot");
        Expect(DestValidator.Rejected, ValidateDest("C:\\Dest ", vault, stag), "terminal trailing space");
        Expect(DestValidator.Rejected, ValidateDest("C:\\Dest. ", vault, stag), "terminal dot then space");
        Expect(DestValidator.Rejected, ValidateDest(root + "\\Sub.\\Next", vault, stag), "mid-path component trailing dot");
        Expect(DestValidator.Rejected, ValidateDest("C:\\A\\B .", vault, stag), "component-final space then dot");
    }

    private static void Dest_RejectsDotComponents()
    {
        string vault = EvidenceVault("evrej10");
        string stag = EvidenceStaging("serej10");
        Expect(DestValidator.Rejected, ValidateDest("C:\\.\\Dest", vault, stag), "leading dot component");
        Expect(DestValidator.Rejected, ValidateDest("C:\\A\\.\\B", vault, stag), "mid-path dot component");
    }

    private static void Dest_RejectsDoubledSeparators()
    {
        string vault = EvidenceVault("evrej11");
        string stag = EvidenceStaging("serej11");
        string root = NewTempRoot("rej11");
        Expect(DestValidator.Rejected, ValidateDest("C:" + "\\" + "\\" + "Dest", vault, stag), "doubled separator after the drive");
        Expect(DestValidator.Rejected, ValidateDest(root + "\\Dest" + "\\" + "\\Sub", vault, stag), "doubled separator mid-path");
        Expect(DestValidator.Rejected, ValidateDest(root + "\\Dest/\\" + "Sub", vault, stag), "mixed doubled separator");
    }

    private static void Dest_Rejects83ShortNameAliases()
    {
        string vault = EvidenceVault("evrej12");
        string stag = EvidenceStaging("serej12");
        Expect(DestValidator.Rejected, ValidateDest("C:\\PROGRA~1\\NetGuard", vault, stag), "classic PROGRA~1 alias");
        Expect(DestValidator.Rejected, ValidateDest("C:\\Dest\\NETGU~1", vault, stag), "terminal 8.3 alias component");
        Expect(DestValidator.Rejected, ValidateDest("C:\\Dest~12", vault, stag), "two-digit 8.3 alias");
        Expect(DestValidator.Rejected, ValidateDest("C:\\Dest\\LONGFI~1.X", vault, stag), "8.3 alias with extension");

        // a REAL on-disk short name of an existing long directory
        string root = NewTempRoot("rej12real");
        string longDir = Path.Combine(root, "AVeryLongDirectoryNameForShortAliasTesting");
        Directory.CreateDirectory(longDir);
        StringBuilder sb = new StringBuilder(2048);
        uint n = GetShortPathNameW(longDir, sb, 2048);
        if (n == 0) throw new Exception("GetShortPathName failed err=" + Marshal.GetLastWin32Error());
        string shortName = sb.ToString(0, (int)n);
        if (string.Compare(shortName, longDir, StringComparison.OrdinalIgnoreCase) != 0)
            Expect(DestValidator.Rejected, ValidateDest(shortName, vault, stag), "real on-disk 8.3 short-name alias");
        else
            Console.WriteLine("NOTE 8.3 short names are disabled on this volume (on-disk alias sub-check skipped)");
    }

    private static void Dest_RejectsReservedDosDeviceNames()
    {
        string vault = EvidenceVault("evres");
        string stag = EvidenceStaging("seres");
        string[] reserved = new string[]
        {
            "NUL", "CON", "PRN", "AUX",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
        };
        for (int i = 0; i < reserved.Length; i++)
        {
            // pure-text rejections: no filesystem access happens for these
            Expect(DestValidator.Rejected, ValidateDest("C:\\Dest\\" + reserved[i], vault, stag),
                "reserved device name " + reserved[i] + " as a path component");
            Expect(DestValidator.Rejected, ValidateDest("C:\\Dest\\" + reserved[i].ToLowerInvariant() + ".log", vault, stag),
                "reserved device name " + reserved[i] + " with an extension, lowercase");
        }
        Expect(DestValidator.Rejected, ValidateDest("C:\\Dest\\CoN", vault, stag), "mixed-case reserved name");
        string root = NewTempRoot("res");
        // the parent exists here, proving the rejection happens textually
        // before any GetFileAttributesW probe of a device path
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(root, "CON"), vault, stag),
            "reserved name directly under an existing root");
        // discriminating accepts: only the exact base name is reserved
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(root, "console"), vault, stag),
            "console is not a reserved name");
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(root, "COM10"), vault, stag),
            "COM10 is not a reserved name");
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(root, "contemporary.txt"), vault, stag),
            "a prefix match is not reserved");
        Expect(DestValidator.Valid, ValidateDest(Path.Combine(root, "NULifier"), vault, stag),
            "a NUL prefix is not reserved");
        // evidence roots are covered by the same rule
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(root, "NetGuard"), vault, "C:\\S\\COM1"),
            "reserved device name in the staging root");
    }

    // =====================================================================
    // filesystem-backed rejects: junctions, SUBST, overlap, evidence roots
    // =====================================================================

    private static void Dest_RejectsJunctionOnDestinationPath()
    {
        string root = NewTempRoot("junc1");
        string target = Path.Combine(root, "jtarget");
        string link = Path.Combine(root, "jlink");
        Directory.CreateDirectory(target);
        CreateJunction(link, target);
        try
        {
            string vault = EvidenceVault("evjunc1");
            string stag = EvidenceStaging("sejunc1");
            Expect(DestValidator.Rejected, ValidateDest(Path.Combine(link, "NetGuard"), vault, stag),
                "destination path passes through a junction");
            Expect(DestValidator.Rejected, ValidateDest(link, vault, stag),
                "destination itself is a junction");
        }
        finally
        {
            try { Directory.Delete(link); } catch { }
        }
    }

    private static void Dest_RejectsJunctionOnEvidenceRoots()
    {
        string root = NewTempRoot("junc2");
        string vaultLink = Path.Combine(root, "jvault");
        string vaultTarget = Path.Combine(root, "jvtarget");
        string stagLink = Path.Combine(root, "jstag");
        string stagTarget = Path.Combine(root, "jstarget");
        Directory.CreateDirectory(vaultTarget);
        Directory.CreateDirectory(stagTarget);
        CreateJunction(vaultLink, vaultTarget);
        CreateJunction(stagLink, stagTarget);
        try
        {
            string dest = Path.Combine(root, "NetGuard");
            string stag = EvidenceStaging("sejunc2");
            Expect(DestValidator.Rejected, ValidateDest(dest, Path.Combine(vaultLink, "Vault"), stag),
                "junction on the vault evidence root");
            string vault = EvidenceVault("evjunc2");
            Expect(DestValidator.Rejected, ValidateDest(dest, vault, Path.Combine(stagLink, "Staging")),
                "junction on the staging evidence root");
        }
        finally
        {
            try { Directory.Delete(vaultLink); } catch { }
            try { Directory.Delete(stagLink); } catch { }
        }
    }

    private static void Dest_RejectsSubstDestinationDrive()
    {
        char drive = ReserveSubstDrive();
        string vault = EvidenceVault("evsub1");
        string stag = EvidenceStaging("sesub1");
        Expect(DestValidator.Rejected, ValidateDest(drive + ":\\NetGuard", vault, stag),
            "SUBST destination drive is rejected");
    }

    private static void Dest_RejectsSubstVaultDrive()
    {
        char drive = ReserveSubstDrive();
        string root = NewTempRoot("sub2");
        string stag = EvidenceStaging("sesub2");
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(root, "NetGuard"),
            drive + ":\\Vault", stag), "SUBST vault drive is rejected");
    }

    private static void Dest_RejectsSubstStagingDrive()
    {
        char drive = ReserveSubstDrive();
        string root = NewTempRoot("sub3");
        string vault = EvidenceVault("evsub3");
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(root, "NetGuard"),
            vault, drive + ":\\Staging"), "SUBST staging drive is rejected");
    }

    private static void Dest_RejectsSameVolumeSecondLetterOverlap()
    {
        // volume identity: a second drive letter mapped with DefineDosDeviceW
        // DIRECTLY to the raw \Device\HarddiskVolumeN target of the temp
        // volume (not a \??\ SUBST alias) must not be able to hide the
        // destination inside the real Vault/Staging just because the drive
        // LETTER text differs from the evidence roots' letter
        string tempRoot = NewTempRoot("volalias");
        string volumeTarget = FindHarddiskVolumeTarget(tempRoot.Substring(0, 2));
        if (volumeTarget == null)
        {
            Console.WriteLine("NOTE the temp drive is not a \\Device\\HarddiskVolumeN volume (same-volume alias sub-check skipped)");
            return;
        }
        char letter = FindFreeDriveLetter();
        // DDD_RAW_TARGET_PATH maps the letter DIRECTLY to the NT device object
        // (flags 0 would wrap the target into a \??\ SUBST alias instead)
        if (!DefineDosDeviceW(DddRawTargetPath, letter + ":", volumeTarget))
            throw new Exception("DefineDosDevice failed for the volume alias " + letter +
                ": err=" + Marshal.GetLastWin32Error() + " target=" + volumeTarget);
        ReservedDrives.Add(letter); // the global finally releases it if this test fails early
        try
        {
            string vault = Path.Combine(Path.Combine(tempRoot, "V"), "Vault");
            string stag = EvidenceStaging("sevolalias");
            // the same physical directories spelled through the second letter
            string vaultViaAlias = letter + ":" + vault.Substring(2);
            string stagViaAlias = letter + ":" + stag.Substring(2);
            Expect(DestValidator.Rejected, ValidateDest(vaultViaAlias, vault, stag),
                "second letter equal to the vault is rejected by volume identity");
            Expect(DestValidator.Rejected, ValidateDest(Path.Combine(vaultViaAlias, "Sub"), vault, stag),
                "second letter inside the vault is rejected by volume identity");
            Expect(DestValidator.Rejected, ValidateDest(vaultViaAlias.Substring(0, vaultViaAlias.LastIndexOf('\\')), vault, stag),
                "second letter above the vault is rejected by volume identity");
            Expect(DestValidator.Rejected, ValidateDest(stagViaAlias, vault, stag),
                "second letter equal to the staging root is rejected by volume identity");
            // discriminating: a second-letter destination that does NOT overlap
            // the evidence roots on the same volume is still accepted
            string destViaAlias = letter + ":" + Path.Combine(tempRoot, "NetGuardDest").Substring(2);
            Expect(DestValidator.Valid, ValidateDest(destViaAlias, vault, stag),
                "second letter with no overlap is still accepted");
        }
        finally
        {
            int guard = 0;
            while (DriveInUse(letter) && guard < 8)
            {
                if (!DefineDosDeviceW(DddRemoveDefinition, letter + ":", null)) break;
                guard++;
            }
        }
    }

    private static void Dest_RejectsDestinationEqualVault()
    {
        string root = NewTempRoot("ovl1");
        string vault = Path.Combine(Path.Combine(root, "V"), "Vault");
        string stag = EvidenceStaging("seovl1");
        Expect(DestValidator.Rejected, ValidateDest(vault, vault, stag), "destination equals the vault");
        Expect(DestValidator.Rejected, ValidateDest(root + "\\v\\vAULT", vault, stag),
            "destination equals the vault case-insensitively");
    }

    private static void Dest_RejectsDestinationInsideVault()
    {
        string root = NewTempRoot("ovl2");
        string vault = Path.Combine(Path.Combine(root, "V"), "Vault");
        string stag = EvidenceStaging("seovl2");
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(vault, "Sub"), vault, stag),
            "destination is inside the vault");
    }

    private static void Dest_RejectsDestinationAboveVault()
    {
        string root = NewTempRoot("ovl3");
        string vault = Path.Combine(Path.Combine(root, "V"), "Vault");
        string stag = EvidenceStaging("seovl3");
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(root, "V"), vault, stag),
            "destination is above the vault");
    }

    private static void Dest_RejectsDestinationEqualStaging()
    {
        string root = NewTempRoot("ovl4");
        string stag = Path.Combine(Path.Combine(root, "S"), "Staging");
        string vault = EvidenceVault("evovl4");
        Expect(DestValidator.Rejected, ValidateDest(stag, vault, stag), "destination equals the staging root");
        Expect(DestValidator.Rejected, ValidateDest(stag + "\\", vault, stag),
            "destination equals the staging root with a trailing separator");
    }

    private static void Dest_RejectsDestinationInsideStaging()
    {
        string root = NewTempRoot("ovl5");
        string stag = Path.Combine(Path.Combine(root, "S"), "Staging");
        string vault = EvidenceVault("evovl5");
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(stag, "Sub"), vault, stag),
            "destination is inside the staging root");
    }

    private static void Dest_RejectsDestinationAboveStaging()
    {
        string root = NewTempRoot("ovl6");
        string stag = Path.Combine(Path.Combine(root, "S"), "Staging");
        string vault = EvidenceVault("evovl6");
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(root, "S"), vault, stag),
            "destination is above the staging root");
    }

    private static void Dest_RejectsInvalidEvidenceRoots()
    {
        string root = NewTempRoot("rej13");
        string stag = EvidenceStaging("serej13");
        string vault = EvidenceVault("evrej13");
        string dest = Path.Combine(root, "NetGuard");
        Expect(DestValidator.Rejected, ValidateDest(dest, "\\\\srv\\v", stag), "UNC vault is rejected");
        Expect(DestValidator.Rejected, ValidateDest(dest, "", stag), "empty vault is rejected");
        Expect(DestValidator.Rejected, ValidateDest(dest, "relpath", stag), "relative vault is rejected");
        Expect(DestValidator.Rejected, ValidateDest(dest, vault, "C:\\S\\..\\T"), "traversal staging is rejected");
        Expect(DestValidator.Rejected, ValidateDest(dest, vault, "C:\\Stag."), "trailing-dot staging is rejected");
    }

    private static void Dest_AcceptsProfileCharactersInEvidenceRoots()
    {
        // Vault/Staging are system-derived values that are passed through
        // environment variables and never spliced into a command line, so
        // legitimate Windows profile-name characters (apostrophe, backtick)
        // must NOT be rejected on evidence roots - only the user-chosen
        // destination keeps the metacharacter restriction
        string root = NewTempRoot("evprof");
        string vault = Path.Combine(root, "O'Brien Vault");
        string stag = Path.Combine(root, "Stag`Evidence");
        Directory.CreateDirectory(vault);
        Directory.CreateDirectory(stag);
        string dest = Path.Combine(Path.Combine(root, "Install"), "NetGuard");
        Expect(DestValidator.Valid, ValidateDest(dest, vault, stag),
            "apostrophe and backtick in the evidence roots are accepted");
        // discriminating: the same characters stay rejected in the destination
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(root, "O'Brien"), vault, stag),
            "apostrophe in the destination is still rejected");
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(root, "Stag`dir"), vault, stag),
            "backtick in the destination is still rejected");
    }

    private static void Dest_RejectsFileComponentOnDestination()
    {
        string root = NewTempRoot("rej14");
        string file = Path.Combine(root, "leaf.txt");
        File.WriteAllText(file, "x");
        string vault = EvidenceVault("evrej14");
        string stag = EvidenceStaging("serej14");
        Expect(DestValidator.Rejected, ValidateDest(file, vault, stag), "destination is an existing file");
        Expect(DestValidator.Rejected, ValidateDest(Path.Combine(file, "Sub"), vault, stag),
            "destination passes through an existing file");
    }

    // =====================================================================
    // fail-closed cases (cannot safely validate)
    // =====================================================================

    private static void Dest_WildcardFailsClosed()
    {
        string root = NewTempRoot("uns1");
        Expect(DestValidator.Unsafe, ValidateDest(Path.Combine(root, "Sub?dir"),
            EvidenceVault("evuns1"), EvidenceStaging("seuns1")),
            "wildcard in the destination cannot be normalized safely");
    }

    private static void Dest_MidColonFailsClosed()
    {
        string root = NewTempRoot("uns2");
        Expect(DestValidator.Unsafe, ValidateDest(Path.Combine(root, "Su:b"),
            EvidenceVault("evuns2"), EvidenceStaging("seuns2")),
            "second colon in the destination cannot be normalized safely");
    }

    /// <summary>
    /// Final review fix (v3.3.1): a QueryDosDevice return that does not fit the
    /// buffer must FAIL CLOSED (12) - a truncated target list could hide a
    /// second volume identity from the overlap comparison and let a same-volume
    /// alias slip through. Behavioral part: the real P/Invoke runs through the
    /// internal buffer-size seam with a buffer smaller than any real device
    /// target list (2 chars against the real SystemDrive targets), which must
    /// surface as 12 on every Windows variant (n == 0 with
    /// ERROR_INSUFFICIENT_BUFFER, or n above the buffer). Static part: the
    /// product source neither truncates the return to the buffer size nor
    /// trusts a partial target list.
    /// </summary>
    private static void Dest_QueryDosDeviceOverflowFailsClosed()
    {
        // behavioral: the real kernel call, deliberately undersized buffer
        string systemDrive = Environment.GetEnvironmentVariable("SystemDrive");
        if (systemDrive == null || systemDrive.Length < 2) systemDrive = "C:";
        string overflowError;
        List<string> overflowVolumes;
        int overflowRc = DestValidator.CheckDrive(systemDrive + "\\dest", "destination", 2,
            out overflowVolumes, out overflowError);
        Check(overflowRc == DestValidator.Unsafe,
            "a QueryDosDevice buffer smaller than the device target list must fail closed as 12, got " +
            overflowRc + " (" + overflowError + ")");
        Check(overflowVolumes.Count == 0,
            "a failed drive check must not return volume identities");

        // static: no truncation of an oversized return, the overflow branch
        // fails closed instead
        string source = File.ReadAllText(RepoPath("SetupWizard.cs"), Encoding.UTF8);
        Check(source.IndexOf("n = (uint)BufferChars", StringComparison.Ordinal) < 0,
            "CheckDrive still truncates a QueryDosDevice return that exceeds the buffer - it must fail closed");
        int overflowAt = source.IndexOf("n > (uint)bufferChars", StringComparison.Ordinal);
        Check(overflowAt >= 0, "the QueryDosDevice overflow check is missing from CheckDrive");
        int truncErrAt = source.IndexOf("the target list would be truncated", StringComparison.Ordinal);
        Check(truncErrAt > overflowAt,
            "the QueryDosDevice overflow comparison does not name the truncated target list");
        int truncReturnAt = source.IndexOf("return Unsafe;", truncErrAt, StringComparison.Ordinal);
        Check(truncReturnAt > truncErrAt && truncReturnAt - truncErrAt < 60,
            "the QueryDosDevice overflow does not fail closed with Unsafe (12) right after its error message");
    }

    // =====================================================================
    // production CLI entry end to end
    // =====================================================================

    private static void Cli_ValidatesThroughEnvironmentVariables()
    {
        string root = NewTempRoot("cli1");
        string dest = Path.Combine(root, "NetGuard");
        string vault = EvidenceVault("evcli1");
        string stag = EvidenceStaging("secli1");
        Expect(DestValidator.Valid, RunCli("--validate-dest", dest, vault, stag), "cli accepts a valid destination");
        Expect(DestValidator.Rejected, RunCli("--validate-dest", "\\\\server\\share\\NetGuard", vault, stag),
            "cli rejects a UNC destination");
        Expect(DestValidator.Unsafe, RunCli("--validate-dest", Path.Combine(root, "Sub?dir"), vault, stag),
            "cli fails closed on a wildcard destination");
        Expect(DestValidator.Rejected, RunCli("--validate-dest", null, vault, stag),
            "cli rejects a missing destination variable");
        Expect(DestValidator.Rejected, RunCli("--validate-dest", dest, null, stag),
            "cli rejects a missing vault variable");
        Expect(2, RunCli("--bogus", dest, vault, stag), "cli usage exit for an unknown argument");
    }

    // =====================================================================
    // Task 3: wizard UI/orchestration. Pure/fake state only - nothing here
    // shows a window, elevates, runs install.cmd or touches the real
    // HKLM NetGuard key, the real install log, the real services or the
    // real install directory. The real UI, UAC prompt, runas restart, XP and
    // high-DPI behavior is not_run.
    // =====================================================================

    private sealed class FakeAdminStore : IAdminInstallStore
    {
        private string mode;
        private int installed;
        public int ModeQueries;
        public int InstalledQueries;
        public FakeAdminStore(string mode, int installed)
        {
            this.mode = mode;
            this.installed = installed;
        }
        public void Configure(string mode, int installed)
        {
            this.mode = mode;
            this.installed = installed;
        }
        public string GetInstallMode() { ModeQueries++; return mode; }
        public int GetInstalled() { InstalledQueries++; return installed; }
    }

    private static void Wizard_DefaultDestinationsMatchMode()
    {
        string expectedAdmin = Path.Combine(Environment.GetEnvironmentVariable("ALLUSERSPROFILE"), "NetGuardWatermark");
        string expectedUser = Path.Combine(Environment.GetEnvironmentVariable("LOCALAPPDATA"), "NetGuardWatermark");
        Check(SetupFlow.DefaultDestination(SetupFlow.ModeAdmin) == expectedAdmin,
            "admin-mode default destination is %ALLUSERSPROFILE%\\NetGuardWatermark");
        Check(SetupFlow.DefaultDestination(SetupFlow.ModeUser) == expectedUser,
            "user-mode default destination is %LOCALAPPDATA%\\NetGuardWatermark");
    }

    private static void Wizard_EvidenceExplanationShowsRealPaths()
    {
        // the expected paths are built INDEPENDENTLY through
        // Environment.GetFolderPath, never from the production
        // VaultPath/StagingPath helpers, so a self-generated expectation
        // cannot rubber-stamp itself
        string expectedAdminVault = Path.Combine(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "NetGuard"), "Vault");
        string expectedUserStaging = Path.Combine(Path.Combine(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NetGuard"), "Evidence"), "Staging");
        string adminText = SetupFlow.EvidenceExplanation(SetupFlow.ModeAdmin);
        Check(adminText != null && adminText.IndexOf(expectedAdminVault) >= 0,
            "admin evidence explanation shows the machine Vault path computed independently, expected: " + expectedAdminVault);
        Check(adminText != null && adminText.IndexOf("SYSTEM") >= 0,
            "admin evidence explanation names the SYSTEM protection");
        Check(adminText != null && adminText.IndexOf("Administrators") >= 0,
            "admin evidence explanation names the Administrators protection");
        string userText = SetupFlow.EvidenceExplanation(SetupFlow.ModeUser);
        Check(userText != null && userText.IndexOf(expectedUserStaging) >= 0,
            "user evidence explanation shows the staging path computed independently, expected: " + expectedUserStaging);
        Check(userText != null && userText.IndexOf("当前用户") >= 0,
            "user evidence explanation names the current-user ownership");
    }

    private static void Wizard_PrecheckUsesSharedValidator()
    {
        // all three inputs are ISOLATED temp roots: the precheck delegate is
        // the shared core, but the fixture never probes the real machine
        // Vault (which is deliberately unreadable for normal users on a
        // machine with an admin install - probing it would be machine-state
        // dependent, not a contract test)
        string root = NewTempRoot("wizpre");
        string vault = Path.Combine(Path.Combine(root, "V"), "Vault");
        string stag = EvidenceStaging("sewizpre");
        string err;
        int rc = SetupFlow.PrecheckDestination("C:\\De^st", vault, stag, out err);
        Expect(DestValidator.Rejected, rc,
            "wizard precheck rejects a metacharacter destination through the shared core");
        rc = SetupFlow.PrecheckDestination(vault, vault, stag, out err);
        Expect(DestValidator.Rejected, rc,
            "wizard precheck rejects the Vault itself as destination through the shared core");
        rc = SetupFlow.PrecheckDestination(Path.Combine(root, "NetGuard"), vault, stag, out err);
        Expect(DestValidator.Valid, rc,
            "wizard precheck accepts a fresh destination through the shared core");
    }

    private static void Wizard_UserPrecheckBlocksExistingAdminInstall()
    {
        Check(UserModePrecheck.IsBlockedByAdminInstall(new FakeAdminStore("admin", 0)),
            "HKLM InstallMode=admin blocks the user-mode install");
        Check(UserModePrecheck.IsBlockedByAdminInstall(new FakeAdminStore("ADMIN", 0)),
            "the InstallMode check is case-insensitive like install.cmd");
        Check(UserModePrecheck.IsBlockedByAdminInstall(new FakeAdminStore(null, 1)),
            "HKLM Installed=1 alone blocks the user-mode install");
        Check(UserModePrecheck.IsBlockedByAdminInstall(new FakeAdminStore("user", 1)),
            "Installed=1 blocks even when InstallMode says user");
        Check(!UserModePrecheck.IsBlockedByAdminInstall(new FakeAdminStore("user", 0)),
            "a clean user install is not blocked");
        Check(!UserModePrecheck.IsBlockedByAdminInstall(new FakeAdminStore(null, -1)),
            "a machine without any NetGuard install is not blocked");
    }

    private static void Log_SanitizesSecretsAndEnvDumps()
    {
        string s = InstallLog.SanitizeLine("NG_WATCH_DEVICE_SECRET=0123456789abcdef");
        Check(s == "[REDACTED]", "a secret-marker line is replaced by the fixed marker, got: " + s);
        Check(s.IndexOf("0123456789abcdef") < 0, "the raw device secret never appears in the display");
        s = InstallLog.SanitizeLine("WatchDeviceSecret=1122334455");
        Check(s == "[REDACTED]" && s.IndexOf("1122334455") < 0, "a registry secret is never displayed");
        s = InstallLog.SanitizeLine("password=hunter2");
        Check(s == "[REDACTED]" && s.IndexOf("hunter2") < 0, "a password is never displayed");
        s = InstallLog.SanitizeLine("device NG_WATCH_KEY_ID=k-9");
        Check(s == "[REDACTED]" && s.IndexOf("k-9") < 0, "watch credential material is never displayed");
        s = InstallLog.SanitizeLine("Token: abc");
        Check(s == "[REDACTED]", "a secret line without '=' is fully redacted, got: " + s);
        s = InstallLog.SanitizeLine("PATH=C:\\Windows;C:\\Windows\\System32");
        Check(s == "[REDACTED environment value]", "an environment dump line is not displayed, got: " + s);
        s = InstallLog.SanitizeLine("COMMONPROGRAMFILES(x86)=C:\\Program Files (x86)\\Common Files");
        Check(s == "[REDACTED environment value]", "an env dump with a parenthesized name is redacted, got: " + s);
        s = InstallLog.SanitizeLine(new string('A', 5000));
        Check(s.Length == 2015 && s.EndsWith("[truncated]"),
            "an oversized log line is truncated for display");
        string[] batch = InstallLog.SanitizeLines(new string[] { "NG_WATCH_DEVICE_SECRET=aa", "plain line" });
        Check(batch.Length == 2 && batch[0] == "[REDACTED]" && batch[1] == "plain line",
            "SanitizeLines redacts each line independently");
    }

    private static void Log_RedactsEntireLineOnSecretMarkers()
    {
        // the secret appears BEFORE the first equals sign: a prefix-preserving
        // redaction would keep (and display) the value
        string s = InstallLog.SanitizeLine("Token: hunter2 phase=complete");
        Check(s == "[REDACTED]", "a secret line becomes the fixed marker only, got: " + s);
        Check(s.IndexOf("hunter2") < 0, "the raw secret never appears in the displayed output");
        // the secret appears after normal keys
        s = InstallLog.SanitizeLine("phase=done TOKEN=abc123");
        Check(s == "[REDACTED]" && s.IndexOf("abc123") < 0,
            "a secret after normal keys redacts the whole line, got: " + s);
        // multiple equals signs on the line
        s = InstallLog.SanitizeLine("a=1 password=hunter2 b=2");
        Check(s == "[REDACTED]" && s.IndexOf("hunter2") < 0,
            "a secret line with multiple equals is fully redacted, got: " + s);
        // markers match case-insensitively anywhere in the line
        s = InstallLog.SanitizeLine("watch credential = sekrit");
        Check(s == "[REDACTED]" && s.IndexOf("sekrit") < 0,
            "marker matching is case-insensitive, got: " + s);
        // discriminating accept: lines without a secret marker flow unchanged
        Check(InstallLog.SanitizeLine("phase=pre mode=silent") == "phase=pre mode=silent",
            "a line without secret markers is displayed unchanged");
    }

    private static void Log_KeepsNormalInstallLines()
    {
        string[] normal = new string[]
        {
            "===== NetGuard install log =====",
            "phase=pre src=\"C:\\Program Files\\NetGuard\\install.cmd\" args=/silent mode=silent time=2026-11-20 user=Administrator",
            "phase=dest value=\"D:\\NetGuard Watermark\"",
            "----- body start -----",
            "  [1/7] Stopping the old watermark processes ...",
            "dest=D:\\NetGuardWatermark",
            "[RESULT] SUCCESS rc=0",
            "[RESULT] FAILED rc=11"
        };
        for (int i = 0; i < normal.Length; i++)
            Check(InstallLog.SanitizeLine(normal[i]) == normal[i],
                "a normal install log line is displayed unchanged: " + normal[i]);
    }

    private static void Log_SuccessNeedsExitCodeAndResultLine()
    {
        string[] ok = new string[] { "phase=pre ...", "[RESULT] SUCCESS rc=0" };
        Check(InstallLog.ParseSuccess(0, ok), "exit code 0 plus this run's SUCCESS line is success");
        Check(!InstallLog.ParseSuccess(1, ok), "a non-zero exit code is not success");
        Check(!InstallLog.ParseSuccess(0, new string[] { "phase=pre ..." }),
            "exit 0 without the SUCCESS line is the ALREADY_ADMIN shape and is not success");
        Check(!InstallLog.ParseSuccess(0, new string[0]), "exit 0 with no log lines is not success");
        Check(!InstallLog.ParseSuccess(0, null), "exit 0 with a null log is not success");
        Check(!InstallLog.ParseSuccess(0, new string[] { "[RESULT] SUCCESS rc=1" }), "SUCCESS rc=1 is not success");
        Check(!InstallLog.ParseSuccess(0, new string[] { "[RESULT] FAILED rc=11" }), "FAILED is not success");
        Check(InstallLog.ParseSuccess(0, new string[] { " ", "[RESULT] SUCCESS rc=0 ", "x" }),
            "the SUCCESS line matches with surrounding whitespace");
    }

    private static void Launch_AdminBuildsElevatedSilentStart()
    {
        string installCmd = "C:\\Program Files\\NetGuard\\install.cmd";
        string dest = Path.Combine(NewTempRoot("launch1"), "NetGuard (Watermark)");
        ProcessStartInfo psi = InstallLauncher.BuildInstallStart(SetupFlow.ModeAdmin, installCmd, dest);
        Check(string.Compare(psi.FileName, Path.Combine(Environment.SystemDirectory, "cmd.exe"), StringComparison.OrdinalIgnoreCase) == 0,
            "the admin install runs through cmd.exe");
        Check(psi.Arguments == "/c \"\"C:\\Program Files\\NetGuard\\install.cmd\" /silent /elevated\"",
            "admin install uses /silent /elevated with a quoted script path, got: " + psi.Arguments);
        Check(!psi.UseShellExecute, "environment injection requires UseShellExecute=false");
        Check(psi.EnvironmentVariables["NG_INSTALL_DEST"] == dest,
            "the destination travels through NG_INSTALL_DEST only");
        Check(psi.EnvironmentVariables["NG_INSTALL_UI"] == "1",
            "NG_INSTALL_UI=1 keeps the post-install launch behavior");
    }

    private static void Launch_RetiredUserModeIsRejected()
    {
        string installCmd = "C:\\ng\\install.cmd";
        string root = NewTempRoot("launch2");
        string dest = Path.Combine(root, "NetGuard");
        bool rejected = false;
        try
        {
            InstallLauncher.BuildInstallStart(SetupFlow.ModeUser, installCmd, dest);
        }
        catch (ArgumentException ex)
        {
            rejected = ex.ParamName == "mode";
        }
        Check(rejected, "retired user mode must be rejected before an install child can be constructed");
    }

    private static void Wizard_UiExposesOnlyAdminInstall()
    {
        string source = File.ReadAllText(RepoPath("SetupWizard.cs"), Encoding.UTF8);
        Check(source.IndexOf("rbUser", StringComparison.Ordinal) < 0 &&
            source.IndexOf("new RadioButton", StringComparison.Ordinal) < 0,
            "the wizard must not expose a retired user-mode radio option");
        Check(source.IndexOf("get { return SetupFlow.ModeAdmin; }", StringComparison.Ordinal) >= 0,
            "the wizard mode must be fixed to administrator installation");
        Check(source.IndexOf("/silent /user", StringComparison.Ordinal) < 0,
            "no wizard routing path may emit the retired /user installer flag");
    }

    private static void Launch_DestinationNeverEntersCommandLine()
    {
        string installCmd = "C:\\ng\\install.cmd";
        string root = NewTempRoot("launch3");
        string dest = Path.Combine(root, "NGDestToken Dir");
        ProcessStartInfo psi = InstallLauncher.BuildInstallStart(SetupFlow.ModeAdmin, installCmd, dest);
        Check(psi.Arguments.IndexOf("NGDestToken") < 0,
            "the chosen destination never appears on the child command line");
        Check(psi.Arguments.IndexOf(dest) < 0,
            "the raw destination string never appears on the child command line");
    }

    private static void Launch_RunasRestartQuotesDestination()
    {
        ProcessStartInfo psi = InstallLauncher.BuildRunasRestart("C:\\App Dir\\NetGuardSetup.exe", "D:\\Dest Dir\\NetGuard");
        Check(psi.FileName == "C:\\App Dir\\NetGuardSetup.exe", "runas restarts the wizard itself");
        Check(psi.Verb == "runas", "the restart asks for elevation exactly once through runas");
        Check(psi.UseShellExecute, "runas requires UseShellExecute=true");
        Check(psi.Arguments == "/install-admin \"D:\\Dest Dir\\NetGuard\"",
            "the destination is passed as a quoted argument of the wizard itself, got: " + psi.Arguments);
    }

    private static void Uac_ClassifiesCancelError()
    {
        Check(UacResult.IsCancelled(1223), "1223 is the UAC cancel error");
        Check(!UacResult.IsCancelled(5), "access denied is not a cancel");
        Check(!UacResult.IsCancelled(0), "zero is not a cancel");
    }

    private static void Mutex_SingleInstanceGuardRoundTrip()
    {
        // SAME-PROCESS reentrancy evidence only: a second acquisition attempt
        // from another THREAD of this process is rejected because the same
        // thread would re-enter the same mutex recursively and hide the
        // semantics. This is NOT cross-process evidence - the true
        // second-instance behavior (a different PROCESS) is proven by
        // Mutex_CrossProcessProbeExcludesSecondProcess through the
        // --mutex-probe child process below.
        string name = "Local\\ng_setup_wiz_test_" + Guid.NewGuid().ToString("N");
        SingleInstanceGuard a = new SingleInstanceGuard(name);
        Check(a.TryAcquire(), "the first wizard instance acquires the single-instance mutex");
        Check(a.TryAcquire(), "an acquired guard stays acquired");

        bool secondAccepted = true;
        Thread secondThread = new Thread(new ThreadStart(delegate
        {
            SingleInstanceGuard b = new SingleInstanceGuard(name);
            secondAccepted = b.TryAcquire();
        }));
        secondThread.Start();
        secondThread.Join();
        Check(!secondAccepted, "a second acquisition from another thread of this process is rejected");
        a.Release();

        bool thirdAccepted = false;
        Thread thirdThread = new Thread(new ThreadStart(delegate
        {
            SingleInstanceGuard c = new SingleInstanceGuard(name);
            thirdAccepted = c.TryAcquire();
            c.Release(); // the owning thread releases what it acquired
        }));
        thirdThread.Start();
        thirdThread.Join();
        Check(thirdAccepted, "after the release, another thread acquires");
    }

    // ---- test-only mutex probe: a REAL second process ----

    // Exit codes: 0 the guard was acquired (mode "try": then released;
    // mode "hold": the process exits while still holding, so the OS marks
    // the mutex abandoned), 3 the guard could NOT be acquired, 2 usage.
    // This mode exists only in the test exe - production behavior is
    // untouched and there is no production backdoor.
    private static int RunMutexProbe(string[] args)
    {
        if (args == null || args.Length < 2 || args.Length > 3) return 2;
        string mode = args.Length == 3 ? args[2] : "try";
        if (mode != "try" && mode != "hold") return 2;
        SingleInstanceGuard guard = new SingleInstanceGuard(args[1]);
        if (!guard.TryAcquire()) return 3;
        if (mode == "hold") return 0; // exit while holding: abandons the mutex
        guard.Release();
        return 0;
    }

    private static int RunProbeProcess(string name, string mode)
    {
        Assembly entry = Assembly.GetEntryAssembly();
        if (entry == null || entry.Location == null || entry.Location.Length == 0)
            throw new Exception("cannot locate the test exe for the probe run");
        ProcessStartInfo psi = new ProcessStartInfo(entry.Location,
            "--mutex-probe " + name + " " + mode);
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        using (Process p = Process.Start(psi))
        {
            p.WaitForExit();
            return p.ExitCode;
        }
    }

    private static void Mutex_CrossProcessProbeExcludesSecondProcess()
    {
        string name = "Local\\ng_setup_wiz_xproc_" + Guid.NewGuid().ToString("N");

        // a real first instance in THIS process holds the mutex
        SingleInstanceGuard first = new SingleInstanceGuard(name);
        Check(first.TryAcquire(), "the first instance acquires the mutex in this process");

        // true cross-process exclusion: the probe is a REAL second process
        Expect(3, RunProbeProcess(name, "try"),
            "a real second process cannot acquire the mutex while the first instance holds it");

        // release then acquire: once the holder releases, a second process acquires
        first.Release();
        Expect(0, RunProbeProcess(name, "try"),
            "after the holder releases, a second process acquires and releases the mutex");

        // abandoned mutex: a process that exits while holding abandons it
        Expect(0, RunProbeProcess(name, "hold"),
            "the hold probe acquires the mutex and exits while holding it");
        bool abandoned = false;
        using (Mutex raw = new Mutex(false, name))
        {
            try { raw.WaitOne(TimeSpan.Zero, false); }
            catch (AbandonedMutexException) { abandoned = true; }
            Check(abandoned, "the hold probe's exit left the mutex really abandoned");
            raw.ReleaseMutex(); // the abandoned wait completed and gave us ownership
        }
        // the production guard itself recovers an abandonment
        Expect(0, RunProbeProcess(name, "hold"),
            "another probe acquires and exits while holding it");
        Check(first.TryAcquire(), "SingleInstanceGuard recovers the abandoned mutex after the previous holder died");
        first.Release();
        Expect(0, RunProbeProcess(name, "try"),
            "a fresh process acquires the mutex after the abandonment was recovered");
    }

    private static void LogTail_ReadsOnlyAppendedLines()
    {
        string logPath = Path.Combine(NewTempRoot("tail1"), "NetGuard_install.log");
        File.WriteAllText(logPath, "old line 1\r\n");
        InstallLogTail tail = InstallLogTail.Begin(logPath);
        string[] none = tail.ReadNewLines();
        Check(none != null && none.Length == 0, "pre-existing log content is not this run's output");
        File.AppendAllText(logPath, "line A\r\nline B\r\n");
        string[] appended = tail.ReadNewLines();
        Check(appended.Length == 2 && appended[0] == "line A" && appended[1] == "line B",
            "only the appended region is returned");
        string[] again = tail.ReadNewLines();
        Check(again.Length == 0, "already-read lines are not returned twice");
        File.AppendAllText(logPath, "partial-witho");
        string[] none2 = tail.ReadNewLines();
        Check(none2.Length == 0, "a line without its newline is held back");
        File.AppendAllText(logPath, "ut-newline\r\n");
        string[] completed = tail.ReadNewLines();
        Check(completed.Length == 1 && completed[0] == "partial-without-newline",
            "the completed line is returned whole once written");
        File.AppendAllText(logPath, "tail-no-newline");
        string[] fin = tail.ReadFinalLines();
        Check(fin.Length == 1 && fin[0] == "tail-no-newline",
            "the final read includes the unterminated tail");
    }

    private static void Plan_DecidesElevationAndBlocking()
    {
        Check(InstallPlan.Decide(SetupFlow.ModeAdmin, false, false) == InstallPlan.PlanRunasRestart,
            "unelevated admin mode restarts itself once through runas");
        Check(InstallPlan.Decide(SetupFlow.ModeAdmin, true, false) == InstallPlan.PlanRunInstall,
            "an already elevated admin mode runs the install without a second UAC");
        Check(InstallPlan.Decide(SetupFlow.ModeAdmin, true, true) == InstallPlan.PlanRunInstall,
            "admin mode may upgrade an existing admin install");
        Check(InstallPlan.Decide(SetupFlow.ModeUser, false, false) == InstallPlan.PlanRunInstall,
            "user mode needs no elevation");
        Check(InstallPlan.Decide(SetupFlow.ModeUser, false, true) == InstallPlan.PlanBlockedAdminExists,
            "user mode is blocked when an admin install already exists");
        Check(InstallPlan.Decide(SetupFlow.ModeUser, true, true) == InstallPlan.PlanBlockedAdminExists,
            "elevation does not unblock a user-mode double install");
    }

    private static void Plan_GatesDestinationAfterPrecheck()
    {
        Check(InstallPlan.DecideAfterPrecheck(SetupFlow.ModeAdmin, false, DestValidator.Valid) == InstallPlan.PlanRunInstall,
            "a valid destination proceeds");
        Check(InstallPlan.DecideAfterPrecheck(SetupFlow.ModeAdmin, false, DestValidator.Rejected) == InstallPlan.PlanInvalidDestination,
            "a rejected destination is a hard stop even before elevation");
        Check(InstallPlan.DecideAfterPrecheck(SetupFlow.ModeAdmin, false, DestValidator.Unsafe) == InstallPlan.PlanIndeterminateElevation,
            "an unelevated admin precheck that cannot validate (hardened Vault) is re-checked elevated, not blocked");
        Check(InstallPlan.DecideAfterPrecheck(SetupFlow.ModeAdmin, true, DestValidator.Unsafe) == InstallPlan.PlanInvalidDestination,
            "an elevated context stays fail-closed on 12");
        Check(InstallPlan.DecideAfterPrecheck(SetupFlow.ModeAdmin, true, DestValidator.Rejected) == InstallPlan.PlanInvalidDestination,
            "an elevated context still rejects 11");
        Check(InstallPlan.DecideAfterPrecheck(SetupFlow.ModeUser, false, DestValidator.Unsafe) == InstallPlan.PlanInvalidDestination,
            "user mode cannot escalate, so 12 is a stop");
        Check(InstallPlan.DecideAfterPrecheck(SetupFlow.ModeUser, false, DestValidator.Valid) == InstallPlan.PlanRunInstall,
            "a valid user-mode destination proceeds");
        Check(InstallPlan.DecideAfterPrecheck(SetupFlow.ModeUser, false, DestValidator.Rejected) == InstallPlan.PlanInvalidDestination,
            "user mode rejects 11");
    }

    private static void Elevate_ReportsCurrentProcessState()
    {
        bool elevated = ElevationCheck.IsCurrentProcessElevated();
        Console.WriteLine("NOTE current test process elevated=" + elevated);
        Check(true, "the elevation check completes without throwing");
    }

    // =====================================================================
    // Task 3 fix 1: production orchestration sequences. The tests drive the
    // PRODUCTION InstallOrchestrator (the exact object the wizard form
    // delegates to) with injected fakes - fake process launcher, fake
    // elevation, fake HKLM store, fake single-instance lock, isolated
    // install-site/log paths and a fake destination precheck - and observe
    // the real call sequence. No UI, no elevation, no real install.cmd, no
    // real HKLM NetGuard key and no production install log is ever touched.
    // =====================================================================

    private sealed class FakeChildHandle : IChildProcessHandle
    {
        private readonly object gate = new object();
        private bool exited;
        private int exitCode;
        public bool KillCalled;

        public void SignalExit(int code)
        {
            lock (gate) { exitCode = code; exited = true; }
        }

        public bool HasExited { get { lock (gate) { return exited; } } }
        public int ExitCode { get { lock (gate) { return exitCode; } } }
        public void Kill() { lock (gate) { KillCalled = true; } }
        public void Dispose() { }
    }

    private sealed class FakeProcessLauncher : IProcessLauncher
    {
        private readonly object gate = new object();
        public readonly List<string> Calls = new List<string>();
        public readonly List<ProcessStartInfo> InstallStarts = new List<ProcessStartInfo>();
        public readonly List<ProcessStartInfo> RunasStarts = new List<ProcessStartInfo>();
        public readonly ManualResetEvent ChildStarted = new ManualResetEvent(false);
        public FakeChildHandle NextChild;
        public Win32Exception RunasError;
        public Exception RunasFailure;

        public IChildProcessHandle StartInstallChild(ProcessStartInfo psi)
        {
            FakeChildHandle child = NextChild;
            if (child == null)
                throw new Exception("test bug: no fake child configured for the install start");
            lock (gate)
            {
                InstallStarts.Add(psi);
                Calls.Add("install " + psi.FileName + " " + psi.Arguments);
                ChildStarted.Set();
            }
            return child;
        }

        public void StartElevatedRestart(ProcessStartInfo psi)
        {
            lock (gate)
            {
                RunasStarts.Add(psi);
                Calls.Add("runas " + psi.FileName + " " + psi.Arguments);
                Win32Exception cancel = RunasError;
                if (cancel != null) throw cancel;
                Exception failure = RunasFailure;
                if (failure != null) throw failure;
            }
        }
    }

    private sealed class FakeElevation : IElevationSource
    {
        public bool Value;
        public int Queries;
        public bool IsElevated() { Queries++; return Value; }
    }

    private sealed class FakeSingleInstanceLock : ISingleInstanceLock
    {
        public int Releases;
        public int Acquires;
        public bool TryAcquire() { Acquires++; return true; }
        public void Release() { Releases++; }
    }

    private sealed class FakeInstallSite : IInstallSite
    {
        public string CmdPath = "C:\\fake site\\install.cmd";
        public bool CmdExists = true;
        public string LogFile;
        public string InstallCmdPath { get { return CmdPath; } }
        public bool InstallCmdExists() { return CmdExists; }
        public string InstallLogPath { get { return LogFile; } }
    }

    private sealed class FakePrecheck : IDestinationPrecheck
    {
        public int Result = DestValidator.Valid;
        public string ErrorText = "fake precheck error";
        public int Queries;
        public int Check(string destination, out string error)
        {
            Queries++;
            error = ErrorText;
            return Result;
        }
    }

    private sealed class RecordingProgress : IInstallProgress
    {
        private readonly object gate = new object();
        public readonly List<string> Logs = new List<string>();
        public readonly List<string> Statuses = new List<string>();
        public readonly ManualResetEvent FinishedSignal = new ManualResetEvent(false);
        public bool FinishedCalled;
        public bool FinishedSuccess;
        public int FinishedCode;

        public void Log(string line) { lock (gate) { Logs.Add(line); } }
        public void Status(string text) { lock (gate) { Statuses.Add(text); } }
        public void Finished(bool success, int exitCode)
        {
            lock (gate)
            {
                FinishedCalled = true;
                FinishedSuccess = success;
                FinishedCode = exitCode;
            }
            FinishedSignal.Set();
        }
    }

    private sealed class SequenceFixture
    {
        public readonly FakeProcessLauncher Launcher = new FakeProcessLauncher();
        public readonly FakeElevation Elevation = new FakeElevation();
        public readonly FakeAdminStore Store = new FakeAdminStore(null, -1);
        public readonly FakeSingleInstanceLock Lock = new FakeSingleInstanceLock();
        public readonly FakeInstallSite Site = new FakeInstallSite();
        public readonly RecordingProgress Progress = new RecordingProgress();
        public readonly FakePrecheck Precheck = new FakePrecheck();
        public readonly FakeChildHandle Child = new FakeChildHandle();
        public InstallOrchestrator Orchestrator;

        public static SequenceFixture Create(string rootName)
        {
            // the install log is an ISOLATED temp file, never the production
            // %TEMP%\NetGuard_install.log
            SequenceFixture f = new SequenceFixture();
            f.Site.LogFile = Path.Combine(NewTempRoot(rootName), "NetGuard_install.log");
            f.Launcher.NextChild = f.Child;
            f.Orchestrator = new InstallOrchestrator(f.Launcher, f.Elevation, f.Store, f.Lock,
                f.Site, f.Progress, f.Precheck, "C:\\fake\\NetGuardSetup.exe", 5);
            return f;
        }

        /// <summary>
        /// Completes one install run: waits for the real child start, appends
        /// this run's log tail, then lets the child exit. The append always
        /// happens AFTER InstallLogTail.Begin captured the file length (the
        /// child-start event fires later), so the lines are this run's.
        /// </summary>
        public void CompleteRun(string logTail, int exitCode)
        {
            if (!Launcher.ChildStarted.WaitOne(5000))
                throw new Exception("the install child was never started");
            File.AppendAllText(Site.LogFile, logTail);
            Child.SignalExit(exitCode);
        }
    }

    private static void Sequence_UnelevatedAdminRestartsOnceViaRunas()
    {
        SequenceFixture f = SequenceFixture.Create("seqrunas");
        f.Elevation.Value = false;
        string dest = "D:\\Install Dest\\NetGuard";
        StartResult r = f.Orchestrator.StartInstall(SetupFlow.ModeAdmin, dest, false);
        Check(r == StartResult.ElevationRestarted, "unelevated admin mode restarts itself elevated");
        Check(f.Launcher.RunasStarts.Count == 1, "runas restart is requested exactly once");
        Check(f.Launcher.InstallStarts.Count == 0, "the unelevated instance never starts install.cmd");
        Check(f.Launcher.Calls.Count == 1, "no other process is started");
        Check(f.Launcher.RunasStarts[0].Verb == "runas", "the restart carries the runas verb");
        Check(f.Launcher.RunasStarts[0].Arguments.IndexOf(dest) >= 0,
            "the restart carries the already-validated destination");
        Check(f.Launcher.RunasStarts[0].Arguments.IndexOf(InstallLauncher.ContinueAdminArg) == 0,
            "the restart uses the /install-admin continuation argument");
        Check(f.Lock.Releases == 1, "the single-instance lock is released for the elevated continuation");
        Check(f.Lock.Acquires == 0, "a successful restart does not re-acquire the lock");
        Check(f.Progress.FinishedCalled == false, "no install result is reported by the unelevated instance");
    }

    private static void Sequence_ElevatedContinuationRunsOneSilentElevatedInstall()
    {
        SequenceFixture f = SequenceFixture.Create("seqcont");
        f.Elevation.Value = true;
        string dest = "D:\\Cont Dest\\NetGuard";
        StartResult r = f.Orchestrator.StartInstall(SetupFlow.ModeAdmin, dest, true);
        Check(r == StartResult.InstallRunning, "the elevated continuation runs the install directly");
        f.CompleteRun("phase=install\r\n[RESULT] SUCCESS rc=0\r\n", 0);
        Check(f.Progress.FinishedSignal.WaitOne(5000), "the install completed");
        Check(f.Progress.FinishedSuccess, "the double gate reports success");
        Check(f.Launcher.RunasStarts.Count == 0, "the elevated continuation never asks for runas again");
        Check(f.Launcher.InstallStarts.Count == 1, "the continuation starts exactly one install.cmd");
        Check(f.Launcher.Calls.Count == 1, "no other process is started");
        ProcessStartInfo psi = f.Launcher.InstallStarts[0];
        Check(psi.Arguments.IndexOf("/silent /elevated") >= 0,
            "the continuation runs /silent /elevated, got: " + psi.Arguments);
        Check(psi.EnvironmentVariables["NG_INSTALL_DEST"] == dest,
            "the destination is injected through NG_INSTALL_DEST");
    }

    private static void Sequence_AlreadyElevatedAdminRunsInstallDirectly()
    {
        SequenceFixture f = SequenceFixture.Create("seqdir");
        f.Elevation.Value = true;
        string dest = "D:\\Direct Dest\\NetGuard";
        StartResult r = f.Orchestrator.StartInstall(SetupFlow.ModeAdmin, dest, false);
        Check(r == StartResult.InstallRunning, "an already elevated admin runs the install directly");
        Check(f.Launcher.RunasStarts.Count == 0, "an already elevated admin never requests runas");
        f.CompleteRun("[RESULT] SUCCESS rc=0\r\n", 0);
        Check(f.Progress.FinishedSignal.WaitOne(5000), "the install completed");
        Check(f.Progress.FinishedSuccess, "success is the double-gated result");
        Check(f.Launcher.InstallStarts.Count == 1, "install.cmd starts exactly once");
        Check(f.Launcher.Calls.Count == 1, "no other process is started");
        Check(f.Launcher.InstallStarts[0].Arguments.IndexOf("/silent /elevated") >= 0,
            "the admin install runs /silent /elevated");
    }

    private static void Sequence_UacCancelStartsNothingAndNeverFallsBack()
    {
        SequenceFixture f = SequenceFixture.Create("seqcancel");
        f.Elevation.Value = false;
        f.Launcher.RunasError = new Win32Exception(1223); // UAC cancel
        string dest = "D:\\Cancel Dest\\NetGuard";
        StartResult r = f.Orchestrator.StartInstall(SetupFlow.ModeAdmin, dest, false);
        Check(r == StartResult.NotStarted, "a cancelled UAC leaves nothing running");
        Check(f.Launcher.RunasStarts.Count == 1, "the UAC prompt was requested exactly once");
        Check(f.Launcher.InstallStarts.Count == 0, "a cancelled UAC starts zero install processes");
        Check(f.Launcher.Calls.Count == 1, "no fallback process of any kind is started");
        for (int i = 0; i < f.Launcher.InstallStarts.Count; i++)
            Check(f.Launcher.InstallStarts[i].Arguments.IndexOf("/user") < 0,
                "the cancelled run never falls back to user mode");
        Check(f.Lock.Releases == 1, "the lock was released for the elevation attempt");
        Check(f.Lock.Acquires == 1, "the cancelled instance re-acquires the single-instance lock");
        Check(f.Progress.Statuses.Count > 0, "the cancellation is reported to the user");
        Check(f.Progress.FinishedCalled == false, "no install result is reported after a cancel");
    }

    private static void Sequence_RetiredUserModeStartsNothing()
    {
        SequenceFixture f = SequenceFixture.Create("sequser");
        f.Elevation.Value = false;
        string dest = "D:\\User Dest\\NetGuard";
        StartResult r = f.Orchestrator.StartInstall(SetupFlow.ModeUser, dest, false);
        Check(r == StartResult.NotStarted, "retired user mode does not start an install");
        Check(f.Store.ModeQueries == 0 && f.Store.InstalledQueries == 0,
            "retired user mode is rejected before the legacy HKLM precheck");
        Check(f.Precheck.Queries == 0, "retired user mode is rejected before destination validation");
        Check(f.Launcher.RunasStarts.Count == 0 && f.Launcher.InstallStarts.Count == 0 &&
            f.Launcher.Calls.Count == 0, "retired user mode starts zero processes of any kind");
        Check(f.Progress.FinishedCalled == false, "retired user mode reports no install result");
    }

    private static void Sequence_RejectedPrecheckStartsZeroProcesses()
    {
        SequenceFixture f = SequenceFixture.Create("seqrej");
        f.Elevation.Value = false;
        f.Precheck.Result = DestValidator.Rejected;
        f.Precheck.ErrorText = "destination: shell/PowerShell metacharacters are rejected";
        StartResult r = f.Orchestrator.StartInstall(SetupFlow.ModeAdmin, "D:\\Bad^Dest", false);
        Check(r == StartResult.NotStarted, "a rejected destination is a hard stop");
        Check(f.Launcher.Calls.Count == 0, "a rejected precheck starts zero processes of any kind");
        Check(f.Launcher.RunasStarts.Count == 0, "not even the runas restart happens");
        Check(f.Launcher.InstallStarts.Count == 0, "no install child starts");
        Check(f.Store.ModeQueries == 0, "the HKLM precheck is never reached after a rejection");
        Check(f.Progress.Statuses.Count > 0, "the rejection is reported");
        Check(f.Progress.FinishedCalled == false, "no install result is reported");
    }

    private static void Sequence_ClosingNeverKillsOrRollsBack()
    {
        SequenceFixture f = SequenceFixture.Create("seqclose");
        f.Elevation.Value = true;
        string dest = "D:\\Close Dest\\NetGuard";
        StartResult r = f.Orchestrator.StartInstall(SetupFlow.ModeAdmin, dest, false);
        Check(r == StartResult.InstallRunning, "the install is running");
        Check(f.Launcher.ChildStarted.WaitOne(5000), "the install child is running");
        // the wizard is closed mid-run: production does nothing to the child
        // (the worker is a background thread), so dwell through poll cycles
        // while "closed" and prove the child is left entirely alone
        Thread.Sleep(30);
        Check(f.Child.KillCalled == false, "the closed wizard never kills the child");
        // the child finishes on its own afterwards and its outcome is reported
        File.AppendAllText(f.Site.LogFile, "[RESULT] SUCCESS rc=0\r\n");
        f.Child.SignalExit(0);
        Check(f.Progress.FinishedSignal.WaitOne(5000), "the child's own outcome is reported after the close");
        Check(f.Progress.FinishedSuccess, "the child completed successfully on its own");
        Check(f.Child.KillCalled == false, "the child was never killed");
        Check(f.Launcher.Calls.Count == 1,
            "no rollback/delete process is ever started in addition to the install");
    }

    // =====================================================================
    // Final review fix (v3.3.1): the deferred rc 12 sequences. On a machine with
    // an existing admin install the hardened machine Vault (SYSTEM+Administrators
    // only) is unreadable while unelevated, so the shared precheck returns 12.
    // The orchestrator routes that 12 by context: user mode consults the HKLM
    // existing-admin block BEFORE the destination precheck (the block message and
    // zero processes win even over a deferred 12), an unelevated admin mode
    // defers to the ONE runas restart carrying the destination (the elevated
    // instance re-checks through the same orchestrator and install.cmd
    // re-validates), and the elevated continuation re-runs the precheck and
    // starts ZERO processes on a 12 there. All observed with the same fakes.
    // =====================================================================

    private static void Sequence_RetiredUserModeRejectsBeforePrecheck()
    {
        SequenceFixture f = SequenceFixture.Create("sequserblk");
        f.Elevation.Value = false;
        f.Store.Configure("admin", -1);
        f.Precheck.Result = DestValidator.Unsafe;
        f.Precheck.ErrorText = "vault: cannot read the path attributes (error 5)";
        StartResult r = f.Orchestrator.StartInstall(SetupFlow.ModeUser, "D:\\User Dest\\NetGuard", false);
        Check(r == StartResult.NotStarted, "retired user mode starts nothing even when the old block would apply");
        Check(f.Launcher.Calls.Count == 0, "retired user mode starts zero processes of any kind");
        Check(f.Store.ModeQueries == 0 && f.Store.InstalledQueries == 0,
            "the removed user-mode HKLM block is not consulted");
        Check(f.Precheck.Queries == 0,
            "the destination precheck does not run for the retired mode");
        bool hasRetiredMessage = false;
        for (int i = 0; i < f.Progress.Logs.Count; i++)
            if (f.Progress.Logs[i].IndexOf("用户模式安装已停用") >= 0) hasRetiredMessage = true;
        Check(hasRetiredMessage, "the user receives an honest retired-mode message");
        Check(f.Progress.Statuses.Count > 0, "the retired mode is reported in the status line");
        Check(f.Progress.FinishedCalled == false, "no install result is reported");
    }

    private static void Sequence_UnelevatedAdminDeferred12RestartsOnce()
    {
        SequenceFixture f = SequenceFixture.Create("seqadm12");
        f.Elevation.Value = false;
        f.Precheck.Result = DestValidator.Unsafe;
        f.Precheck.ErrorText = "vault: cannot read the path attributes (error 5)";
        string dest = "D:\\Upgrade Dest\\NetGuard";
        StartResult r = f.Orchestrator.StartInstall(SetupFlow.ModeAdmin, dest, false);
        Check(r == StartResult.ElevationRestarted,
            "a deferred 12 in unelevated admin mode continues into the single runas restart");
        Check(f.Launcher.RunasStarts.Count == 1, "the runas restart is requested exactly once");
        Check(f.Launcher.InstallStarts.Count == 0,
            "the unelevated instance never starts install.cmd while the destination is undecided");
        Check(f.Launcher.Calls.Count == 1, "no other process is started");
        Check(f.Launcher.RunasStarts[0].Verb == "runas", "the restart carries the runas verb");
        Check(f.Launcher.RunasStarts[0].Arguments.IndexOf(dest) >= 0,
            "the restart carries the destination so the elevated instance re-validates it");
        Check(f.Launcher.RunasStarts[0].Arguments.IndexOf(InstallLauncher.ContinueAdminArg) == 0,
            "the restart uses the /install-admin continuation argument");
        bool hasDeferredNote = false;
        for (int i = 0; i < f.Progress.Logs.Count; i++)
            if (f.Progress.Logs[i].IndexOf("重新校验") >= 0) hasDeferredNote = true;
        Check(hasDeferredNote,
            "the deferral to the elevated re-validation is reported to the user");
        Check(f.Progress.FinishedCalled == false, "no install result is reported by the unelevated instance");
    }

    private static void Sequence_ElevatedContinuation12StartsNothing()
    {
        SequenceFixture f = SequenceFixture.Create("seqcont12");
        f.Elevation.Value = true;
        f.Precheck.Result = DestValidator.Unsafe;
        f.Precheck.ErrorText = "vault: cannot read the path attributes (error 5)";
        StartResult r = f.Orchestrator.StartInstall(SetupFlow.ModeAdmin, "D:\\Cont Dest\\NetGuard", true);
        Check(r == StartResult.NotStarted, "a 12 in the elevated continuation is a hard stop");
        Check(f.Precheck.Queries == 1, "the elevated continuation re-runs the destination precheck");
        Check(f.Launcher.Calls.Count == 0,
            "the elevated continuation with a deferred 12 starts zero processes");
        Check(f.Launcher.RunasStarts.Count == 0, "no second UAC is requested");
        Check(f.Launcher.InstallStarts.Count == 0, "install.cmd is never started");
        bool hasFailureMessage = false;
        for (int i = 0; i < f.Progress.Logs.Count; i++)
            if (f.Progress.Logs[i].IndexOf("安装目录未通过校验") >= 0) hasFailureMessage = true;
        Check(hasFailureMessage, "the failure is reported to the user");
        Check(f.Progress.Statuses.Count > 0, "the failure is reported in the status line");
        Check(f.Progress.FinishedCalled == false, "no install result is reported");
    }

    // =====================================================================
    // Task 4 build/docs contract helpers and tests
    // =====================================================================

    // The test exe lives at <repo>\tests\bin, so the repo root is ..\...
    private static string RepoPath(string name)
    {
        string dir = Path.GetFullPath(Path.Combine(
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."), ".."));
        return Path.Combine(dir, name);
    }

    // build_all.bat is ANSI/GBK: decode it explicitly so the Chinese
    // artifact-count comment is tested without depending on the machine
    // codepage. The file remains byte-preserving GBK with LF-only endings.
    private static string ReadBuildScript()
    {
        return File.ReadAllText(RepoPath("build_all.bat"), Encoding.GetEncoding(936));
    }

    // templates/install.cmd is ANSI/GBK like build_all.bat.
    private static string ReadInstallTemplate()
    {
        return File.ReadAllText(RepoPath("templates\\install.cmd"), Encoding.GetEncoding(936));
    }

    // 使用手册.md is UTF-8 without BOM.
    private static string ReadManual()
    {
        return File.ReadAllText(RepoPath("使用手册.md"), Encoding.UTF8);
    }

    // README.md is UTF-8 without BOM.
    private static string ReadReadme()
    {
        return File.ReadAllText(RepoPath("README.md"), Encoding.UTF8);
    }

    private static bool HasText(string haystack, string needle)
    {
        return haystack.IndexOf(needle, StringComparison.Ordinal) >= 0;
    }

    private static string DocumentSection(string readme, string startHeading, string endHeading)
    {
        int start = readme.IndexOf(startHeading, StringComparison.Ordinal);
        Check(start >= 0, "README section heading must exist: " + startHeading);
        int end = readme.IndexOf(endHeading, start + startHeading.Length, StringComparison.Ordinal);
        Check(end > start, "README section must end at: " + endHeading);
        return readme.Substring(start, end - start);
    }

    private static void Build_SetupCompileLineContract()
    {
        string build = ReadBuildScript();
        string[] lines = build.Split('\n');
        List<string> setupLines = new List<string>();
        for (int i = 0; i < lines.Length; i++)
        {
            string t = lines[i].Trim();
            if (HasText(t, "/out:") && HasText(t, "NetGuardSetup.exe"))
                setupLines.Add(t);
        }
        Check(setupLines.Count == 1,
            "build_all.bat must contain exactly one NetGuardSetup.exe compile line, found " +
            setupLines.Count);
        string line = setupLines[0];
        Check(HasText(line, "/platform:anycpu"),
            "NetGuardSetup.exe must compile /platform:anycpu so the x64 process reads the native " +
            "HKLM view and runs System32 cmd.exe, got: " + line);
        Check(!HasText(line, "/platform:x86"),
            "NetGuardSetup.exe must NOT be x86 (a Wow6432Node HKLM view would split InstallMode " +
            "and allow a user-mode overlay on an admin install), got: " + line);
        Check(HasText(line, "/main:NetGuard.Setup.NetGuardSetup"),
            "NetGuardSetup.exe entry point must be /main:NetGuard.Setup.NetGuardSetup, got: " + line);
        Check(HasText(line, "/target:winexe"),
            "NetGuardSetup.exe must use the GUI subsystem /target:winexe, got: " + line);
        Check(!HasText(line, "/target:exe"),
            "NetGuardSetup.exe must not use the console subsystem, got: " + line);
        Check(HasText(line, "release\\client\\NetGuardSetup.exe"),
            "NetGuardSetup.exe must output into release\\client beside install.cmd, got: " + line);
        Check(HasText(line, "SetupWizard.cs"),
            "NetGuardSetup.exe must compile the product source SetupWizard.cs, got: " + line);
    }

    private static void Build_SetupCompilePositionAndNumbering()
    {
        string build = ReadBuildScript();
        int client = build.IndexOf("/out:\"release\\client\\bin\\WatermarkClient.exe\"", StringComparison.Ordinal);
        int setup = build.IndexOf("/out:\"release\\client\\NetGuardSetup.exe\"", StringComparison.Ordinal);
        int server = build.IndexOf("/out:\"release\\server\\WatermarkServer.exe\"", StringComparison.Ordinal);
        Check(client >= 0, "build_all.bat must compile WatermarkClient.exe into release\\client\\bin");
        Check(setup >= 0, "build_all.bat must compile NetGuardSetup.exe");
        Check(server >= 0, "build_all.bat must still compile WatermarkServer.exe");
        Check(client < setup && setup < server,
            "build order must be WatermarkClient, NetGuardSetup, WatermarkServer");
        Check(HasText(build, "[1/3] Compiling WatermarkClient.exe"),
            "the merged client compile step must be numbered [1/3]");
        Check(!HasText(build, "Compiling WatermarkGuard.exe") &&
            !HasText(build, "Compiling WatermarkOverlay.exe") &&
            !HasText(build, "Compiling WatermarkService.exe"),
            "the retired three-exe compile steps must be removed");
        Check(HasText(build, "[2/3] Compiling NetGuardSetup.exe"),
            "the NetGuardSetup.exe compile step must be labeled [2/3]");
        Check(HasText(build, "[3/3] Compiling WatermarkServer.exe"),
            "the server compile step must be numbered [3/3]");
    }

    private static void Build_SetupConfigAndArtifactChecks()
    {
        string build = ReadBuildScript();
        string[] lines = build.Split('\n');
        int configLines = 0, clr2 = 0, clr4 = 0, legacy = 0;
        bool artifactVerified = false;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            if (HasText(line, "NetGuardSetup.exe.config"))
            {
                configLines++;
                if (HasText(line, "supportedRuntime version=\"v2.0.50727\"")) clr2++;
                if (HasText(line, "supportedRuntime version=\"v4.0\"")) clr4++;
                if (HasText(line, "legacyUnhandledExceptionPolicy")) legacy++;
            }
            if (HasText(line, "for %%F") && HasText(line, "WatermarkClient.exe") &&
                HasText(line, "NetGuardSetup.exe") && !HasText(line, "NG_SERVICE!"))
                artifactVerified = true;
        }
        Check(configLines >= 10,
            "build_all.bat must write the dual-runtime release\\client\\NetGuardSetup.exe.config " +
            "beside the exe, found " + configLines + " lines");
        Check(clr2 == 1 && clr4 == 1,
            "NetGuardSetup.exe.config must prefer CLR 2.0.50727 and fall back to v4.0");
        Check(legacy == 1,
            "NetGuardSetup.exe.config must set legacyUnhandledExceptionPolicy like the other client exes");
        Check(artifactVerified,
            "the artifact verification for-loop must include release\\client\\NetGuardSetup.exe " +
            "(install.cmd requires it beside the scripts)");
    }

    private static void Build_SetupManifestHashesVisualSetup()
    {
        string build = ReadBuildScript();
        Check(HasText(build, "call :NG_SHA256 \"release\\client\\NetGuardSetup.exe\""),
            "Step 7 must hash release\\client\\NetGuardSetup.exe for the VERSION.txt manifest");
        Check(HasText(build, "set \"NG_SHA_SETUP=!NG_HASH!\""),
            "the NetGuardSetup.exe hash must be captured in NG_SHA_SETUP");
        Check(HasText(build,
            "if not defined NG_SHA_SETUP set \"NG_SHA_MISS=!NG_SHA_MISS! [NetGuardSetup.exe]\""),
            "a missing NetGuardSetup.exe hash must abort the manifest like every other artifact");
        Check(HasText(build,
            ">> \"release\\VERSION.txt\" echo !NG_SHA_SETUP!  release\\client\\NetGuardSetup.exe"),
            "VERSION.txt must list the NetGuardSetup.exe SHA256 manifest line");
        Check(HasText(build, ", 6 SHA256 entries]"),
            "the final manifest echo must count 6 SHA256 entries including the client CLR config");
        Check(!HasText(build, ", 7 SHA256 entries]") && !HasText(build, ", 5 SHA256 entries]"),
            "the stale 5/7 SHA256 entry counts must be gone");
        Check(HasText(build, "call :NG_SHA256 \"release\\client\\bin\\WatermarkClient.exe.config\"") &&
            HasText(build, "set \"NG_SHA_CLIENT_CONFIG=!NG_HASH!\"") &&
            HasText(build, "if not defined NG_SHA_CLIENT_CONFIG set \"NG_SHA_MISS=!NG_SHA_MISS! [WatermarkClient.exe.config]\"") &&
            HasText(build, ">> \"release\\VERSION.txt\" echo !NG_SHA_CLIENT_CONFIG!  release\\client\\bin\\WatermarkClient.exe.config"),
            "Step 7 must hash, fail-close and list WatermarkClient.exe.config");
        int client = build.IndexOf("call :NG_SHA256 \"release\\client\\bin\\WatermarkClient.exe\"", StringComparison.Ordinal);
        int clientConfig = build.IndexOf("call :NG_SHA256 \"release\\client\\bin\\WatermarkClient.exe.config\"", StringComparison.Ordinal);
        int setup = build.IndexOf("call :NG_SHA256 \"release\\client\\NetGuardSetup.exe\"", StringComparison.Ordinal);
        int server = build.IndexOf("call :NG_SHA256 \"release\\server\\WatermarkServer.exe\"", StringComparison.Ordinal);
        Check(client >= 0 && clientConfig > client && setup > clientConfig && server > setup,
            "hash order must be WatermarkClient, its CLR config, NetGuardSetup, then the server");
        Check(!HasText(build, "NG_SHA_SVC"), "the retired standalone service hash must be gone");
    }

    private static void Build_ArtifactCommentCountsThreeClientExes()
    {
        string build = ReadBuildScript();
        Check(HasText(build, "::   2 个客户端 exe 必须大于 4KB"),
            "the Step 6 FIX BLD-05 comment must count WatermarkClient.exe plus NetGuardSetup.exe");
        Check(!HasText(build, "::   4 个客户端 exe") && !HasText(build, "::   3 个客户端 exe"),
            "the stale three/four-client-exe artifact comments must be gone");
    }

    // The wizard entry point must be [STAThread]: FolderBrowserDialog (the
    // Browse button) on an MTA UI thread creates its #32770 dialog window
    // but never shows it, freezing the wizard (the Win11 repro). Source
    // contract: [STAThread] sits on the line directly above
    // NetGuardSetup.Main with only whitespace between.
    private static void Startup_WizardMainIsStaThread()
    {
        string source = File.ReadAllText(RepoPath("SetupWizard.cs"), Encoding.UTF8);
        int cls = source.IndexOf("public static class NetGuardSetup", StringComparison.Ordinal);
        Check(cls >= 0, "SetupWizard.cs must contain the NetGuardSetup class");
        int main = source.IndexOf("public static int Main(string[] args)", cls, StringComparison.Ordinal);
        Check(main >= 0,
            "the NetGuardSetup class must contain the wizard entry point Main(string[] args)");
        int mainLine = source.LastIndexOf('\n', main) + 1;
        string head = source.Substring(cls, mainLine - cls);
        string trimmed = head.TrimEnd();
        Check(trimmed.EndsWith("[STAThread]", StringComparison.Ordinal),
            "NetGuardSetup.Main must be marked [STAThread] on the line directly above it - " +
            "FolderBrowserDialog deadlocks the wizard UI on an MTA thread");
        Check(head.Substring(trimmed.Length).IndexOf('\n') >= 0,
            "[STAThread] must sit on its own line directly above Main, not beside it");
    }

    // The bin\ layout contract (commit 2): the client runtime files (2
    // watermark exes + 2 configs + _version.cmd + _names.cmd +
    // uninstall/diagnose/export_shots) build into release\client\bin\, and
    // only NetGuardSetup.exe + NetGuardSetup.exe.config + install.cmd stay at
    // the release\client root beside each other. The INSTALLED destination
    // layout stays flat - only the source SRCDIR changes.
    private static void Build_ClientRuntimeFilesLiveInBin()
    {
        string build = ReadBuildScript();
        // bin\ must exist before the first watermark compile (csc /out: does
        // not create output directories)
        int mkdirBin = build.IndexOf(
            "if not exist \"release\\client\\bin\" mkdir \"release\\client\\bin\"", StringComparison.Ordinal);
        Check(mkdirBin >= 0,
            "build_all.bat must mkdir release\\client\\bin before the [1/5] compile (csc /out: does not create directories)");
        int clientCompile = build.IndexOf("/out:\"release\\client\\bin\\WatermarkClient.exe\"", StringComparison.Ordinal);
        Check(clientCompile >= 0,
            "the merged client exe must compile into release\\client\\bin\\");
        Check(!HasText(build, "/out:\"release\\client\\bin\\!NG_GUARD!\"") &&
            !HasText(build, "/out:\"release\\client\\bin\\!NG_OVERLAY!\"") &&
            !HasText(build, "/out:\"release\\client\\bin\\!NG_SERVICE!\""),
            "the retired Overlay, Guard and Service exes must no longer compile as separate artifacts");
        Check(mkdirBin >= 0 && mkdirBin < clientCompile,
            "the release\\client\\bin mkdir must precede the first watermark compile");
        // the two remaining configs are written beside their exes in bin\
        Check(HasText(build, "> \"release\\client\\bin\\WatermarkClient.exe.config\""),
            "WatermarkClient.exe.config must be written into release\\client\\bin\\");
        Check(HasText(build, ">> \"release\\client\\bin\\WatermarkClient.exe.config\" echo     ^<supportedRuntime version=\"v2.0.50727\"/^>") &&
            HasText(build, ">> \"release\\client\\bin\\WatermarkClient.exe.config\" echo     ^<supportedRuntime version=\"v4.0\" sku=\".NETFramework,Version=v4.0\"/^>") &&
            HasText(build, ">> \"release\\client\\bin\\WatermarkClient.exe.config\" echo     ^<legacyUnhandledExceptionPolicy enabled=\"1\"/^>"),
            "the client CLR config must keep dual-CLR preference and legacy unhandled-exception policy");
        Check(!HasText(build, "> \"release\\client\\bin\\!NG_GUARD!.config\"") &&
            !HasText(build, "> \"release\\client\\bin\\!NG_SERVICE!.config\""),
            "retired Guard/Service configs must no longer be generated");
        // NetGuardSetup.exe stays at the release\client root (beside install.cmd)
        Check(HasText(build, "/out:\"release\\client\\NetGuardSetup.exe\""),
            "NetGuardSetup.exe must stay at the release\\client root (install.cmd resolves it via %~dp0)");
        Check(!HasText(build, "/out:\"release\\client\\bin\\NetGuardSetup.exe\""),
            "NetGuardSetup.exe must NOT move into bin\\ (install.cmd and the wizard expect it at the root)");
        // _version.cmd / _names.cmd are generated into bin\
        Check(HasText(build, "> \"release\\client\\bin\\_version.cmd\""),
            "build_all.bat must generate _version.cmd into release\\client\\bin\\");
        Check(HasText(build, "> \"release\\client\\bin\\_names.cmd\""),
            "build_all.bat must generate _names.cmd into release\\client\\bin\\ (custom-name builds)");
        // the three template scripts are copied into bin\, install.cmd stays at the root
        Check(HasText(build, "copy /y \"templates\\uninstall.cmd\" \"release\\client\\bin\\uninstall.cmd\""),
            "uninstall.cmd must be copied into release\\client\\bin\\");
        Check(HasText(build, "copy /y \"templates\\diagnose.cmd\" \"release\\client\\bin\\diagnose.cmd\""),
            "diagnose.cmd must be copied into release\\client\\bin\\");
        Check(HasText(build, "copy /y \"templates\\export_shots.cmd\" \"release\\client\\bin\\export_shots.cmd\""),
            "export_shots.cmd must be copied into release\\client\\bin\\");
        Check(HasText(build, "copy /y \"templates\\install.cmd\" \"release\\client\\install.cmd\""),
            "install.cmd must stay at the release\\client root (beside NetGuardSetup.exe)");
        // Step 2b cleanup: an incremental rebuild over an old flat tree must
        // never ship the ten stale root-level runtime files beside bin\
        Check(HasText(build, "call :NG_DEL_FILE \"release\\client\\!NG_OVERLAY!\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\!NG_GUARD!\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\!NG_SERVICE!\""),
            "the Step 2b cleanup must delete the old flat root-level watermark exes");
        Check(HasText(build, "call :NG_DEL_FILE \"release\\client\\!NG_OVERLAY!.config\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\!NG_GUARD!.config\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\!NG_SERVICE!.config\""),
            "the Step 2b cleanup must delete the old flat root-level configs");
        Check(HasText(build, "call :NG_DEL_FILE \"release\\client\\_version.cmd\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\_names.cmd\""),
            "the Step 2b cleanup must delete the old flat _version.cmd and _names.cmd");
        Check(HasText(build, "call :NG_DEL_FILE \"release\\client\\uninstall.cmd\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\diagnose.cmd\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\export_shots.cmd\""),
            "the Step 2b cleanup must delete the old flat uninstall/diagnose/export_shots.cmd");
        Check(HasText(build, "call :NG_DEL_FILE \"release\\client\\bin\\!NG_OVERLAY!\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\bin\\!NG_OVERLAY!.config\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\bin\\!NG_GUARD!\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\bin\\!NG_GUARD!.config\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\bin\\!NG_SERVICE!\"") &&
            HasText(build, "call :NG_DEL_FILE \"release\\client\\bin\\!NG_SERVICE!.config\""),
            "an incremental rebuild must remove every dropped standalone Overlay, Guard and Service artifact from bin\\");
        // Step 6 verifies WatermarkClient.exe in bin\ and NetGuardSetup.exe at the root,
        // and separately requires a non-empty WatermarkClient.exe.config.
        Check(HasText(build, "for %%F in (\"release\\client\\bin\\WatermarkClient.exe\" " +
            "\"release\\client\\NetGuardSetup.exe\")"),
            "the Step 6 executable loop must verify exactly the merged client and NetGuardSetup.exe");
        Check(HasText(build, "if exist \"release\\client\\bin\\WatermarkClient.exe.config\" for %%F in (\"release\\client\\bin\\WatermarkClient.exe.config\") do set \"NG_CLIENT_CONFIG_SIZE=%%~zF\"") &&
            HasText(build, "if !NG_CLIENT_CONFIG_SIZE! LEQ 0"),
            "Step 6 must reject a missing or empty WatermarkClient.exe.config");
        // Step 7 hashes and the manifest list the bin\ paths; the hash count is now 6
        Check(HasText(build, "call :NG_SHA256 \"release\\client\\bin\\WatermarkClient.exe\"") &&
            !HasText(build, "call :NG_SHA256 \"release\\client\\bin\\!NG_GUARD!\""),
            "Step 7 must hash the merged client without the removed guard");
        Check(!HasText(build, "call :NG_SHA256 \"release\\client\\bin\\!NG_SERVICE!\""),
            "Step 7 must not hash the retired standalone service");
        Check(HasText(build, "!NG_SHA_CLIENT!  release\\client\\bin\\WatermarkClient.exe"),
            "the VERSION.txt manifest must list the merged client hash at its bin\\ path");
        Check(!HasText(build, "!NG_SHA_GRD!") && !HasText(build, "!NG_SHA_SVC!"),
            "the VERSION.txt manifest must not retain guard/service hash variables");
        Check(HasText(build, "!NG_SHA_SETUP!  release\\client\\NetGuardSetup.exe"),
            "the VERSION.txt manifest line for NetGuardSetup.exe stays at the release\\client root");
    }

    // install.cmd stays at the release\client root beside NetGuardSetup.exe but
    // sources the runtime files from bin\ (the six pinned line edits).
    private static void Install_SourcesRuntimeFilesFromBin()
    {
        string install = ReadInstallTemplate();
        Check(HasText(install, "if exist \"%~dp0bin\\_version.cmd\" call \"%~dp0bin\\_version.cmd\""),
            "install.cmd must read _version.cmd from bin\\");
        Check(HasText(install, "if exist \"%~dp0bin\\_names.cmd\" (") &&
            HasText(install, "findstr /b /c:\"set\" \"%~dp0bin\\_names.cmd\" >nul 2>&1") &&
            HasText(install, "if not errorlevel 1 call \"%~dp0bin\\_names.cmd\""),
            "install.cmd must find, sanity-check and call _names.cmd from bin\\");
        Check(!HasText(install, "%~dp0_version.cmd") && !HasText(install, "%~dp0_names.cmd"),
            "install.cmd must no longer reference the flat root-level _version.cmd/_names.cmd");
        Check(HasText(install, "set \"SRCDIR=%~dp0bin\\\""),
            "both the admin-mode and user-mode copy sources must point at bin\\");
        Check(!HasText(install, "set \"SRCDIR=%~dp0\""),
            "no SRCDIR may remain at the delivery root (the runtime files live in bin\\)");
        Check(HasText(install, "\"%~dp0NetGuardSetup.exe\" --validate-dest"),
            "install.cmd must still resolve the NetGuardSetup.exe validator at its own root");
    }

    // The destination ACL tighten must be ONE atomic icacls call. A split
    // /inheritance:r followed by a separate /grant leaves a freshly created
    // directory stripped of every ACE between the two calls; when the second
    // call then fails the directory stays locked and the [2/7] deploy copy is
    // denied with rc 11 while the error message blames the SOURCE directory
    // (field report 2026-11-21: elevated silent install to a fresh directory;
    // installs into a pre-existing directory never hit it because explicit
    // ACEs survive /inheritance:r). The same script already uses the atomic
    // form for the backup folder and the machine Vault.
    private static void Install_DestTightenIsSingleAtomicIcaclsCall()
    {
        string install = ReadInstallTemplate();
        Check(HasText(install,
            "icacls \"%DEST%\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX >nul 2>&1"),
            "the destination tighten must strip inheritance and grant in ONE icacls call");
        Check(!HasText(install, "icacls \"%DEST%\" /inheritance:r >nul"),
            "no standalone /inheritance:r line may remain: it locks a fresh directory before the grant runs");
    }

    // A pre-existing destination directory whose ACL is unusable (field case 2026-11-21:
    // D:\111meichen was owned by a deleted account - after the tighten stripped its
    // inherited ACEs NO live account could repair it and every later install failed at
    // [2/7] with the misleading "source directory lacks the 3 exes" error) must fail
    // FAST at [1/7] with an explicit destination error and repair hint, before any
    // deployment is attempted.
    private static void Install_DestWriteProbeFailsFast()
    {
        string install = ReadInstallTemplate();
        Check(HasText(install, "copy /y nul \"%DEST%\\~ng_probe.tmp\" >nul 2>&1"),
            "the destination write probe must run before [2/7] deployment");
        int probe = install.IndexOf("copy /y nul \"%DEST%\\~ng_probe.tmp\"", StringComparison.Ordinal);
        int deploy = install.IndexOf("echo [2/7]", StringComparison.Ordinal);
        Check(probe >= 0 && deploy >= 0 && probe < deploy,
            "the write probe must precede the [2/7] deploy step");
        Check(HasText(install, "takeown /f \"%DEST%\" /r /d y"),
            "the fail-fast error must carry the takeown repair hint");
        int badMsg = install.IndexOf("~ng_probe.tmp", StringComparison.Ordinal);
        int exitIdx = badMsg < 0 ? -1 : install.IndexOf("exit /b 11", badMsg, StringComparison.Ordinal);
        Check(badMsg >= 0 && exitIdx >= 0,
            "a failed probe must exit 11");
    }

    // The [RESULT] SUCCESS line must be written by the install bodies themselves
    // (their stdout runs through the call redirection handle). The wrapper's own
    // ">> %LOG%" append re-opens the log file, and that open fails with "file in
    // use" once the started overlay/guard children inherit and hold the log handle
    // - which made every real successful install look like "rc 0 but no SUCCESS
    // line" to the wizard (field cases 2026-11-21 13:47 and the isolated repro).
    private static void Install_SuccessLineWrittenInsideBody()
    {
        string install = ReadInstallTemplate();
        int first = install.IndexOf("echo [RESULT] SUCCESS rc=0", StringComparison.Ordinal);
        int body = install.IndexOf("\r\n:BODY\r\n", StringComparison.Ordinal);
        int rollback = install.IndexOf("\r\n:ROLLBACK\r\n", StringComparison.Ordinal);
        Check(body >= 0 && first > body && rollback > first,
            "the admin BODY must write the [RESULT] SUCCESS line through the call redirection");
        int second = first < 0 ? -1 : install.IndexOf("echo [RESULT] SUCCESS rc=0", first + 1, StringComparison.Ordinal);
        Check(second < 0,
            "the retired user body must not add a second SUCCESS path");
        Check(!install.Contains(">> \"%LOG%\" echo [RESULT] SUCCESS rc=0"),
            "the wrapper must no longer re-open the log for the SUCCESS line (started children hold the handle)");
    }

    // Selecting a drive root or any folder in the wizard always lands inside a
    // dedicated NetGuardWatermark folder under the selection (never a bare drive
    // root, which the shared validator rejects).
    private static void SetupFlow_AppendDefaultFolderTest()
    {
        Check(SetupFlow.AppendDefaultFolder("D:\\") == "D:\\NetGuardWatermark",
            "a drive root gets the dedicated subfolder");
        Check(SetupFlow.AppendDefaultFolder("D:") == "D:\\NetGuardWatermark",
            "a drive without a slash gets the dedicated subfolder");
        Check(SetupFlow.AppendDefaultFolder("D:\\11") == "D:\\11\\NetGuardWatermark",
            "a folder gets the dedicated subfolder");
        Check(SetupFlow.AppendDefaultFolder("D:\\111meichen\\\\") == "D:\\111meichen\\NetGuardWatermark",
            "trailing slashes are normalized before appending");
        Check(SetupFlow.AppendDefaultFolder("D:\\NetGuardWatermark") == "D:\\NetGuardWatermark",
            "a folder already named NetGuardWatermark is used as-is");
        Check(SetupFlow.AppendDefaultFolder("D:\\netguardwatermark") == "D:\\netguardwatermark",
            "the name comparison is case-insensitive");
        Check(SetupFlow.AppendDefaultFolder(null) == null && SetupFlow.AppendDefaultFolder("") == "" &&
            SetupFlow.AppendDefaultFolder("   ") == "   ",
            "null/empty/blank selections pass through unchanged");
    }

    private static void Wizard_AutoClosesAfterSuccess()
    {
        string source = File.ReadAllText(RepoPath("SetupWizard.cs"), Encoding.UTF8);
        Check(HasText(source, "private System.Windows.Forms.Timer successCloseTimer;"),
            "the wizard must own a UI-thread success countdown timer");
        Check(HasText(source, "private int successCloseSeconds;"),
            "the wizard must keep the success countdown state");
        Check(HasText(source, "btnInstall.Enabled = false;"),
            "a real success must disable the install button against a second install");
        Check(HasText(source, "successCloseSeconds = 5;"),
            "the success countdown must start at five seconds");
        Check(HasText(source, "successCloseTimer.Interval = 1000;"),
            "the success countdown must tick once per second");
        Check(HasText(source, "\"安装完成,{n} 秒后自动关闭\".Replace(\"{n}\", successCloseSeconds.ToString())"),
            "each success countdown tick must update the exact status text");
        Check(HasText(source, "if (successCloseSeconds <= 0)"),
            "the countdown must have a zero-second terminal branch");
        Check(HasText(source, "Close(); // auto-close only after the real successful install"),
            "the zero-second branch must close the wizard");
        Check(HasText(source, "StopSuccessCloseTimer();"),
            "form closing must stop the success timer");
        Check(HasText(source, "if (success) StartSuccessCloseCountdown();"),
            "only the successful InstallFinished branch may start the countdown");
    }

    private static void Policy_ServerEndpointSourceContracts()
    {
        string console = File.ReadAllText(RepoPath("console\\index.html"), Encoding.UTF8);
        Check(HasText(console, "id=\"f_serverEndpoint\""), "the console must contain the server endpoint input");
        Check(HasText(console, "serverEndpoint: readServerEndpointControl()"),
            "the save policy object must read the server endpoint control");
        Check(HasText(console, "serverEndpoint: readServerEndpointForPreview()"),
            "the dual preview must carry the server endpoint");
        Check(HasText(console, "setServerEndpointControl(flat.serverEndpoint);"),
            "flat hydration must populate the server endpoint control");
        string cache = File.ReadAllText(RepoPath("WatermarkClient.PolicyCacheV1.cs"), Encoding.UTF8);
        Check(HasText(cache, "\"server_endpoint=\\n\" +"),
            "the Watch SafeBaseline must reset server_endpoint to the empty no-change value");
        Check(HasText(cache, "public static class ServerEndpointOverride"),
            "the shared strict server endpoint override helper must exist");
    }

    // The wizard's browse handler routes the folder selection through the append
    // logic so the destination textbox shows the real install directory.
    private static void Wizard_BrowseAppendsDefaultFolder()
    {
        string source = File.ReadAllText(RepoPath("SetupWizard.cs"), Encoding.UTF8);
        Check(source.Contains("txtDest.Text = SetupFlow.AppendDefaultFolder(dialog.SelectedPath);"),
            "BrowseClick must run the selection through SetupFlow.AppendDefaultFolder");
    }

    // README documents the root + bin\ client layout.
    private static void Docs_InPlaceDeliveryExcludesWizardAndKeepsOptionalDest()
    {
        string readme = ReadReadme();
        string quick = DocumentSection(readme, "### 第二步：客户端安装（两种方式）", "### 第三步：服务端启动");
        Check(HasText(quick, "原地安装") && HasText(quick, "install.cmd"),
            "README quick start must document in-place install.cmd from the extracted folder");
        Check(!HasText(quick, "双击 `NetGuardSetup.exe`"),
            "README quick start still recommends the removed setup wizard");
        Check(HasText(quick, "UNC 共享目录不可原地安装") && HasText(quick, "本地磁盘"),
            "README must reject UNC in-place and require copying the package locally first");
        Check(HasText(quick, "/dest") && HasText(quick, "本地目录"),
            "README must preserve explicit /dest to a LOCAL directory from a UNC package");
        string inventory = DocumentSection(readme, "### 客户端 (release/client/)", "### 服务端 (release/server/)");
        Check(HasText(inventory, "1 个 exe + 1 个 config"),
            "README delivery inventory must contain only the single client exe and config");
        Check(!HasText(inventory, "| NetGuardSetup.exe |") &&
            !HasText(inventory, "| NetGuardSetup.exe.config |"),
            "README delivery inventory still ships the wizard or its config");
        Check(!HasText(readme, "默认优先安装到 `D:\\NetGuardWatermark`"),
            "README still documents the retired D-drive default");

        string manual = ReadManual();
        string install = DocumentSection(manual, "#### 8.1.1", "### 8.2 卸载");
        Check(HasText(install, "原地安装") && HasText(install, "不再包含 NetGuardSetup.exe"),
            "manual install section must document in-place install and wizard exclusion");
        Check(HasText(install, "UNC 共享目录不可原地安装") && HasText(install, "本地磁盘"),
            "manual must reject UNC in-place and require a local copy first");
        Check(HasText(install, "/dest") && HasText(install, "本地目录"),
            "manual must preserve explicit /dest to a LOCAL directory");
        Check(!HasText(install, "双击 `NetGuardSetup.exe`"),
            "manual still recommends the removed setup wizard");
        Check(!HasText(manual, "管理员模式程序目录才默认 D 盘优先"),
            "manual still documents the retired D-drive default");
    }

    private static void Readme_DocumentsBinLayout()
    {
        string readme = ReadReadme();
        // quick-start build output list names the single bin\ client path
        string quick = DocumentSection(readme, "### 第二步：客户端安装（两种方式）", "### 第三步：服务端启动");
        Check(HasText(readme, "release/client/bin/WatermarkClient.exe"),
            "README quick start must list WatermarkClient.exe at release/client/bin/");
        Check(!HasText(quick, "release/client/bin/WatermarkOverlay.exe") &&
            !HasText(quick, "release/client/bin/WatermarkGuard.exe") &&
            !HasText(quick, "release/client/bin/WatermarkService.exe"),
            "README quick start must not list the retired three client exes");
        Check(HasText(quick, "--service") && HasText(quick, "--session") &&
            HasText(quick, "剪贴板取证"),
            "README quick start must describe both single-exe roles");
        Check(HasText(quick, "不做进程隐藏") && HasText(quick, "666888"),
            "README quick start must state the no-hiding boundary and current uninstall password");
        Check(HasText(readme, "release/client/bin/_version.cmd"),
            "README quick start must list _version.cmd under bin\\");
        // the pipeline diagram shows the split
        Check(HasText(readme, "release/client/bin/*.exe"),
            "the README pipeline diagram must show the exes landing in release/client/bin/");
        // client inventory keeps the pinned count but documents the split
        string clientInventory = DocumentSection(readme,
            "### 客户端 (release/client/)", "### 服务端 (release/server/)");
        Check(HasText(clientInventory, "1 个 exe + 1 个 config"),
            "README client inventory must state the wizard-free 1 exe + 1 config delivery");
        Check(HasText(clientInventory, "根目录（`release/client/`）") &&
            HasText(clientInventory, "运行时目录（`release/client/bin/`）"),
            "README client inventory must split into a root group and a bin\\ runtime group");
        // silent uninstall runs from the delivery bin\ subfolder
        Check(HasText(readme, "bin\\uninstall.cmd /silent /key:"),
            "README silent uninstall must run bin\\uninstall.cmd from the delivery folder");
        // the delivery description still ships the whole folder, now with bin\
        string delivery = DocumentSection(readme,
            "## 十六、v2.28 补充：单安装包、日志 90 天、审计历史查询", "## 十七、v2.29：");
        Check(HasText(delivery, "1 个 exe + 1 个 config"),
            "README delivery description must state the wizard-free 1 exe + 1 config count");
        Check(HasText(delivery, "bin\\"),
            "README delivery description must tell operators the folder now contains a bin\\ subfolder");
    }

    // 使用手册 documents the root + bin\ client layout.
    private static void Manual_DocumentsBinLayout()
    {
        string manual = ReadManual();
        // overview keeps the pinned phrase and notes the bin\ location
        string overview = DocumentSection(manual, "## 一、系统由三部分组成", "## 二、十分钟上手");
        Check(HasText(overview, "1 个常驻 exe") && !HasText(overview, "安装向导"),
            "the manual overview must list only the single client exe, not a setup wizard");
        Check(HasText(overview, "bin\\"),
            "the manual overview must note the resident exes ship under bin\\");
        // section 十 documents the root + bin\ split
        string clientFiles = DocumentSection(manual, "## 十、文件清单", "## 十一、");
        Check(HasText(clientFiles, "### 客户端 `release/client/`"),
            "the manual client inventory heading must stay");
        Check(HasText(clientFiles, "`bin\\` 子目录"),
            "the manual client inventory must keep the bin\\ runtime folder");
        Check(HasText(clientFiles, "把 `_names.cmd` 一并生成到 `bin\\`"),
            "the manual custom-name note must state _names.cmd lands in bin\\");
        // uninstall runs from the delivery bin\ folder, not the install directory
        string uninstall = DocumentSection(manual, "### 8.2 卸载", "### 8.3 诊断");
        Check(HasText(uninstall, "bin\\uninstall.cmd /silent /key:"),
            "the manual silent uninstall must run bin\\uninstall.cmd");
        Check(HasText(uninstall, "不会复制进安装目录") || HasText(uninstall, "交付包"),
            "the manual must say uninstall.cmd runs from the delivery package, not the install directory");
        // the delivery section keeps the whole-folder rule with bin\
        string delivery = DocumentSection(manual, "## 十六、可视化安装器与单文件安装包历史", "## 十七、");
        Check(HasText(delivery, "右键\"以管理员身份运行\" `install.cmd`"),
            "the manual delivery section must recommend in-place install.cmd instead of the wizard");
        Check(HasText(delivery, "bin\\"),
            "the manual delivery section must document the bin\\ subfolder in the whole-folder delivery");
    }

    // =====================================================================
    // Code signing pipeline contract (sign_all.cmd)
    // =====================================================================

    // sign_all.cmd is pure ASCII; read it with the same GBK decoder used for
    // the other batch files so any accidental non-ASCII byte still decodes.
    private static string ReadSignScript()
    {
        return File.ReadAllText(RepoPath("sign_all.cmd"), Encoding.GetEncoding(936));
    }

    private static void Sign_ScriptExistsAtRepoRoot()
    {
        Check(File.Exists(RepoPath("sign_all.cmd")),
            "sign_all.cmd must exist at the repo root as the code signing pipeline entry");
        string script = ReadSignScript();
        Check(script.Length > 0, "sign_all.cmd must not be empty");
        Check(script.StartsWith("@echo off", StringComparison.Ordinal),
            "sign_all.cmd must start with @echo off");
    }

    private static void Sign_TargetsExactlyFourReleaseArtifacts()
    {
        string script = ReadSignScript();
        string[] targets = new string[]
        {
            "release\\client\\NetGuardClientSetup.exe",
            "release\\client\\NetGuardSetup.exe",
            "release\\client\\bin\\WatermarkClient.exe",
            "release\\server\\WatermarkServer.exe"
        };
        for (int i = 0; i < targets.Length; i++)
        {
            int n = 0, at = script.IndexOf(targets[i], StringComparison.Ordinal);
            while (at >= 0)
            {
                n++;
                at = script.IndexOf(targets[i], at + 1, StringComparison.Ordinal);
            }
            Check(n >= 2,
                "sign_all.cmd must target " + targets[i] + " in BOTH the sign and the verify pass, found " + n);
        }
        // exactly these four: scrub the known paths, nothing else under
        // release\client or release\server may be targeted
        string scrubbed = script;
        for (int i = 0; i < targets.Length; i++) scrubbed = scrubbed.Replace(targets[i], "");
        Check(!HasText(scrubbed, "release\\client"),
            "sign_all.cmd must not target anything else under release\\client");
        Check(!HasText(scrubbed, "release\\server"),
            "sign_all.cmd must not target anything else under release\\server");
        // a missing CLIENT file is a hard failure, a missing SERVER file warns
        Check(HasText(script, "missing CLIENT file") && HasText(script, "missing SERVER file"),
            "sign_all.cmd must fail hard on a missing client file and only warn on the server file");
    }

    private static void Sign_UsesAuthenticodeSha256WithCertInputs()
    {
        string script = ReadSignScript();
        Check(HasText(script, "Set-AuthenticodeSignature"),
            "sign_all.cmd must sign through PowerShell Set-AuthenticodeSignature");
        Check(HasText(script, "-Hash SHA256"),
            "sign_all.cmd must sign with the SHA256 hash algorithm");
        Check(!HasText(script, "signtool.exe"),
            "sign_all.cmd must not invoke signtool.exe (the build machine has no Windows SDK)");
        // thumbprint input: exact lookup in the user store then the machine store
        Check(HasText(script, "NG_SIGN_THUMBPRINT") &&
            HasText(script, "Cert:\\CurrentUser\\My") &&
            HasText(script, "Cert:\\LocalMachine\\My"),
            "sign_all.cmd must resolve NG_SIGN_THUMBPRINT in Cert:\\CurrentUser\\My then Cert:\\LocalMachine\\My");
        // PFX input: loaded into an ephemeral key set, never installed persistently
        Check(HasText(script, "NG_SIGN_PFX") && HasText(script, "EphemeralKeySet"),
            "sign_all.cmd must load NG_SIGN_PFX into an in-memory ephemeral key set, never install it persistently");
        Check(HasText(script, "$env:NG_SIGN_PFX_PASS"),
            "sign_all.cmd must read the PFX password from the environment inside PowerShell");
    }

    private static void Sign_VerifyModeRequiresValidStatus()
    {
        string script = ReadSignScript();
        Check(HasText(script, "/verify"),
            "sign_all.cmd must support a /verify-only mode");
        Check(HasText(script, "Get-AuthenticodeSignature"),
            "the verify pass must use Get-AuthenticodeSignature");
        Check(HasText(script, "-ne 'Valid'"),
            "the verify pass must require Status Valid on every signed file");
        Check(HasText(script, "NG_SIGN_PUBLISHER") && HasText(script, "SignerCertificate"),
            "the verify pass must also check NG_SIGN_PUBLISHER against the signer Subject when set");
        Check(HasText(script, "exit /b 1"),
            "any signing or verification failure must exit 1");
        Check(HasText(script, "exit /b 0"),
            "the all-valid path must exit 0");
        Check(HasText(script, "exit /b 2"),
            "usage errors (no certificate input) must exit 2");
    }

    private static void Sign_OptionalTimestampPassthrough()
    {
        string script = ReadSignScript();
        Check(HasText(script, "NG_SIGN_TSA") && HasText(script, "-TimestampServer"),
            "sign_all.cmd must pass NG_SIGN_TSA through as -TimestampServer when set");
        Check(HasText(script, "-TimestampServer $env:NG_SIGN_TSA"),
            "the timestamp server URL must flow from NG_SIGN_TSA into -TimestampServer");
        Check(HasText(script, "if($env:NG_SIGN_TSA)"),
            "the sign call must still work with NG_SIGN_TSA unset (isolated intranet)");
    }

    private static void Sign_NeverEchoesPfxPassword()
    {
        string script = ReadSignScript();
        Check(!HasText(script, "echo %NG_SIGN_PFX_PASS%"),
            "sign_all.cmd must never echo the PFX password through cmd expansion");
        Check(!HasText(script, "NG_SIGN_PFX_PASS!"),
            "sign_all.cmd must never echo the PFX password through delayed expansion");
        // the password value is read from the environment exactly once, as a
        // bare constructor argument - never spliced into printed text
        int n = 0, at = script.IndexOf("$env:NG_SIGN_PFX_PASS", StringComparison.Ordinal);
        while (at >= 0)
        {
            n++;
            at = script.IndexOf("$env:NG_SIGN_PFX_PASS", at + 1, StringComparison.Ordinal);
        }
        Check(n == 1, "the PFX password must be read from the environment exactly once, found " + n);
        at = script.IndexOf("$env:NG_SIGN_PFX_PASS", StringComparison.Ordinal);
        Check(script[at - 1] == ',' && script[at + 21] == ',',
            "the password read must be a bare constructor argument, never concatenated into output");
        // every other mention of the variable NAME must be a comment, a usage
        // echo or the definition check - none of those can print the value
        string scrubbed = script.Replace("$env:NG_SIGN_PFX_PASS", "");
        string[] lines = scrubbed.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            if (!HasText(lines[i], "NG_SIGN_PFX_PASS")) continue;
            string t = lines[i].TrimStart();
            Check(t.StartsWith("rem ", StringComparison.Ordinal) ||
                t.StartsWith("::", StringComparison.Ordinal) ||
                t.StartsWith("echo", StringComparison.Ordinal) ||
                HasText(lines[i], "if not defined NG_SIGN_PFX_PASS"),
                "sign_all.cmd mentions NG_SIGN_PFX_PASS outside the allowed forms (comment, usage text, definition check, environment read) on line " + (i + 1));
        }
    }

    private static void Sign_RejectsBothCertificateInputs()
    {
        string script = ReadSignScript();
        int both = script.IndexOf(
            "if defined NG_SIGN_THUMBPRINT if defined NG_SIGN_PFX goto :USAGE_BOTH", StringComparison.Ordinal);
        Check(both >= 0,
            "sign_all.cmd must reject setting BOTH NG_SIGN_THUMBPRINT and NG_SIGN_PFX with a usage error " +
            "instead of silently preferring the thumbprint");
        int n = 0, at = script.IndexOf(":USAGE_BOTH", StringComparison.Ordinal);
        while (at >= 0)
        {
            n++;
            at = script.IndexOf(":USAGE_BOTH", at + 1, StringComparison.Ordinal);
        }
        Check(n == 2,
            "the both-inputs rejection needs its goto and its :USAGE_BOTH handler, found " + n + " mentions");
        int neither = script.IndexOf(
            "if not defined NG_SIGN_THUMBPRINT if not defined NG_SIGN_PFX goto :USAGE", StringComparison.Ordinal);
        Check(neither > both,
            "the both-inputs check must run before the neither-input usage check");
    }

    private static void Manual_DocumentsCurrentVersion()
    {
        string manual = ReadManual();
        Check(HasText(manual, "> 版本 v3.3 ｜"),
            "the manual header must identify the current v3.3 visual-installer delivery");
        Check(!HasText(manual, "> 版本 v3.0 ｜"),
            "the stale v3.0 manual header must be gone");
    }

    private static void Manual_OverviewCountsResidentExesAndSetupWizard()
    {
        string manual = ReadManual();
        string overview = DocumentSection(manual, "## 一、系统由三部分组成", "## 二、十分钟上手");
        Check(HasText(overview, "1 个常驻 exe") && !HasText(overview, "安装向导"),
            "the component overview must contain only one resident exe and no setup wizard");
        Check(!HasText(overview, "NetGuardSetup.exe"),
            "the overview must not list the setup wizard as a client component");
    }

    private static void Manual_InstallLocationScopesCommandLineDefault()
    {
        string manual = ReadManual();
        string installLocation = DocumentSection(manual,
            "## 十五、安装位置与截图目录", "## 十六、可视化安装器与单文件安装包历史");
        Check(HasText(installLocation, "无 `/dest`") && HasText(installLocation, "原地安装"),
            "manual section 15 must make in-place install the default when /dest is absent");
        Check(HasText(installLocation, "显式 `/dest`") && HasText(installLocation, "仅限需要时"),
            "manual section 15 must keep explicit /dest as the optional alternate destination path");
        Check(!HasText(installLocation, "才默认 D 盘优先") &&
            !HasText(installLocation, "用户模式固定"),
            "manual section 15 must retire the old default-directory flow");
    }

    private static void Manual_DocumentsVisualSetupWizard()
    {
        string manual = ReadManual();
        string install = DocumentSection(manual, "#### 8.1.1", "### 8.2 卸载");
        Check(HasText(install, "原地安装"), "manual must document in-place install.cmd");
        Check(HasText(install, "不再包含 NetGuardSetup.exe"),
            "manual must exclude the setup wizard from the delivery package");
        Check(HasText(install, "不再使用") && HasText(install, "D 盘优先"),
            "manual must retire the D-drive default flow");
        Check(HasText(install, "仅限需要时") && HasText(install, "/dest"),
            "manual must scope the setup validator to optional explicit /dest installs");
        Check(HasText(install, "证据路径不变"), "manual must state the evidence paths stay unchanged");
        Check(HasText(install, "共享校验"), "manual must retain the explicit-/dest shared validator");
        Check(HasText(install, "元字符"), "manual must document metacharacter rejection");
        Check(HasText(install, "已有管理员安装"), "manual must keep existing-admin behavior");
        Check(HasText(install, "not_run"), "manual must state the not_run boundary");
        Check(HasText(install, "真实 runas/UAC"), "manual must mark real elevation as not_run");
        Check(HasText(install, "真实安装/升级/迁移/回滚"),
            "manual must mark real install/upgrade/migration/rollback as not_run");
        Check(HasText(install, "XP/Win7") && HasText(install, "DPI"),
            "manual must mark XP/Win7 and high DPI as not_run");
    }

    private static void Manual_DocumentsExitCodeAndLimits()
    {
        string manual = ReadManual();
        Check(HasText(manual, "退出码 `11`（双义）"),
            "manual must document the dual meaning of exit code 11 (invalid destination or " +
            "missing NetGuardSetup.exe)");
        Check(HasText(manual, "退出码 `12`（双义）"),
            "manual must document the dual meaning of exit code 12 (cannot safely validate or " +
            "service registration failure)");
        Check(HasText(manual, "外层 cmd"),
            "manual must document that outer cmd can strip ^ from a direct /dest before the " +
            "script sees it");
        Check(HasText(manual, "缺失导致无法校验"),
            "manual must document that a missing NetGuardSetup.exe fails destination validation");
        Check(HasText(manual, "缺失则 `/dest` 拒绝"),
            "manual must document that /dest is rejected when NetGuardSetup.exe is missing");
    }

    private static void Manual_RemovesStaleNoSetupClaims()
    {
        string manual = ReadManual();
        Check(!HasText(manual, "v3.0 起不再提供 NetGuard-Setup.exe"),
            "the stale claim that v3.0 provides no setup exe must be gone");
        Check(!HasText(manual, "v3.0 起无 Setup.exe"),
            "the stale 'no Setup.exe single-file package' claim must be gone");
        Check(!HasText(manual, "单文件安装包（v3.0 起已移除）"),
            "the stale section title must be updated for the new visual installer");
        Check(HasText(manual, "install.cmd /silent"), "the silent install instructions must stay");
        Check(HasText(manual, "UNC"), "the UNC run instructions must stay");
    }

    private static void Readme_DocumentsDeliveryAndManifest()
    {
        string readme = ReadReadme();
        string quickStart = DocumentSection(readme,
            "### 第二步：客户端安装（两种方式）", "### 第三步：服务端启动");
        Check(HasText(quickStart, "原地安装") && HasText(quickStart, "install.cmd"),
            "README quick start must recommend in-place install.cmd");
        Check(HasText(quickStart, "不再包含 `NetGuardSetup.exe`"),
            "README quick start must exclude the setup wizard from the delivery");
        string clientInventory = DocumentSection(readme,
            "### 客户端 (release/client/)", "### 服务端 (release/server/)");
        Check(HasText(clientInventory, "1 个 exe + 1 个 config"),
            "README client inventory must state the wizard-free 1 exe + 1 config count");
        Check(HasText(clientInventory, "不再包含 `NetGuardSetup.exe`"),
            "README client inventory must explicitly exclude the wizard and config");
        Check(HasText(readme, "右键"), "README must keep the right-click admin install.cmd path");
        Check(HasText(readme, "install.cmd /silent"), "README must keep silent install");
        Check(HasText(readme, "/dest") && HasText(readme, "仅限需要时"),
            "README must keep explicit /dest as the optional wizard-validator path");
        Check(HasText(quickStart, "`11`="), "README must keep the /dest exit-11 contract");
        Check(HasText(readme, "6 个 SHA256"),
            "README must state the build VERSION.txt carries 6 SHA256 entries");
        Check(HasText(readme, "不再随包分发"),
            "README must clarify that the wizard's build hash does not put it in the delivery");
    }

    private static void Readme_QuickStartDocumentsDualExitCodes()
    {
        string readme = ReadReadme();
        string quickStart = DocumentSection(readme,
            "### 第二步：客户端安装（两种方式）", "### 第三步：服务端启动");
        Check(HasText(quickStart,
            "`11`=文件部署失败或安装目录被拒（双义见《使用手册》8.1.1）"),
            "README quick start must preserve both the historical and validation meanings of exit 11");
        Check(HasText(quickStart,
            "`12`=服务注册失败或目的地无法安全校验（双义见《使用手册》8.1.1）"),
            "README quick start must preserve both the historical and validation meanings of exit 12");
        Check(!HasText(quickStart, "`11`=文件部署失败 `12`=服务注册失败"),
            "README quick start must not reduce exit codes 11 and 12 to their historical meanings");
    }

    private static void Readme_InstallLocationScopesCommandLineDefault()
    {
        string readme = ReadReadme();
        string installLocation = DocumentSection(readme, "### 15.1 安装位置", "### 15.2 数据目录");
        Check(HasText(installLocation, "未显式指定目的地") && HasText(installLocation, "原地安装"),
            "README section 15.1 must make in-place install the no-/dest default");
        Check(HasText(installLocation, "显式 `/dest`") && HasText(installLocation, "共享校验"),
            "README section 15.1 must keep explicit /dest on the shared validation path");
        Check(!HasText(installLocation, "默认优先安装到 `D:\\NetGuardWatermark`") &&
            !HasText(installLocation, "GUI 默认目录"),
            "README section 15.1 must retire D-drive and GUI default-directory language");
    }

    // =====================================================================
    // Final review fix (v3.3.1): the deferred rc 12 documentation contracts
    // =====================================================================

    private static void Manual_DocumentsDeferredTwelveBehavior()
    {
        string manual = ReadManual();
        Check(HasText(manual, "提升后的实例重新校验目的地"),
            "manual must document that an unelevated /dest on a machine with an existing admin install is re-validated by the elevated instance");
        Check(HasText(manual, "仍为 12 则中止（退出码 12）"),
            "manual must document that a 12 AFTER elevation aborts - it is never silently accepted or defaulted");
        Check(HasText(manual, "静默未提权保持既有退出码 10"),
            "manual must document that the unelevated silent run keeps exit 10 (needs admin)");
        Check(HasText(manual, "`/user` 安装模式已退役"),
            "manual must reject the retired user-mode install rather than documenting ALREADY_ADMIN success");
        Check(HasText(manual, "恰一次 runas 重启并携带目的地"),
            "manual must document the GUI unelevated-admin precheck 12: exactly one runas restart carrying the destination");
        Check(HasText(manual, "phase=dest-deferred"),
            "manual must document the non-secret phase=dest-deferred log line recorded for a deferred rc 12");
        Check(HasText(manual, "真实 UAC 提权与完整安装实测仍为 not_run")
            || HasText(manual, "真实 runas/UAC"),
            "manual must keep the not_run boundary for real UAC elevation and full installs");
    }

    private static void Readme_DocumentsDeferredTwelveBehavior()
    {
        string readme = ReadReadme();
        string quickStart = DocumentSection(readme,
            "### 第二步：客户端安装（两种方式）", "### 第三步：服务端启动");
        Check(HasText(quickStart, "提升后重新校验目的地"),
            "README quick start must document that an unelevated /dest is re-validated after elevation on machines with an existing admin install");
        Check(HasText(quickStart, "仍为 `12` 则中止"),
            "README quick start must document that a 12 after elevation aborts");
        Check(HasText(quickStart, "静默未提权仍返回 `10`"),
            "README quick start must document that the unelevated silent run keeps exit 10");
        Check(HasText(quickStart, "`/user` 安装模式已退役"),
            "README quick start must document that the user-mode install path is retired");
    }

    // =====================================================================
    // runner
    // =====================================================================

    private static int Main(string[] args)
    {
        // test-only mutex probe mode: a REAL second process for the
        // cross-process single-instance evidence (production is untouched)
        if (args != null && args.Length >= 2 && args[0] == "--mutex-probe")
            return RunMutexProbe(args);
        if (args != null && args.Length > 0)
            return NetGuardSetup.RunValidateDestCli(args); // child CLI mode for RunCli()

        string[] names = new string[]
        {
            "Dest_AcceptsPlainDirectory",
            "Dest_AcceptsExistingDirectoryTree",
            "Dest_AcceptsSpacesAndParentheses",
            "Dest_AcceptsChineseDirectory",
            "Dest_AcceptsSingleTrailingSeparator",
            "Dest_AcceptsMixedSeparatorInput",
            "Dest_AcceptsTildeWithoutDigit",
            "Dest_AcceptsMissingTailUnderExistingRoot",
            "Dest_RejectsEmptyAndWhitespaceDestination",
            "Dest_RejectsRelativePaths",
            "Dest_RejectsUncPaths",
            "Dest_RejectsDevicePaths",
            "Dest_RejectsDriveRoot",
            "Dest_RejectsNewlineInPath",
            "Dest_RejectsShellMetaCharacters",
            "Dest_RejectsParentTraversal",
            "Dest_RejectsTrailingDotAndSpaceComponents",
            "Dest_RejectsDotComponents",
            "Dest_RejectsDoubledSeparators",
            "Dest_Rejects83ShortNameAliases",
            "Dest_RejectsReservedDosDeviceNames",
            "Dest_RejectsJunctionOnDestinationPath",
            "Dest_RejectsJunctionOnEvidenceRoots",
            "Dest_RejectsSubstDestinationDrive",
            "Dest_RejectsSubstVaultDrive",
            "Dest_RejectsSubstStagingDrive",
            "Dest_RejectsSameVolumeSecondLetterOverlap",
            "Dest_RejectsDestinationEqualVault",
            "Dest_RejectsDestinationInsideVault",
            "Dest_RejectsDestinationAboveVault",
            "Dest_RejectsDestinationEqualStaging",
            "Dest_RejectsDestinationInsideStaging",
            "Dest_RejectsDestinationAboveStaging",
            "Dest_RejectsInvalidEvidenceRoots",
            "Dest_AcceptsProfileCharactersInEvidenceRoots",
            "Dest_RejectsFileComponentOnDestination",
            "Dest_WildcardFailsClosed",
            "Dest_MidColonFailsClosed",
            "Dest_QueryDosDeviceOverflowFailsClosed",
            "Cli_ValidatesThroughEnvironmentVariables",
            "Wizard_DefaultDestinationsMatchMode",
            "Wizard_EvidenceExplanationShowsRealPaths",
            "Wizard_PrecheckUsesSharedValidator",
            "Wizard_UserPrecheckBlocksExistingAdminInstall",
            "Log_SanitizesSecretsAndEnvDumps",
            "Log_KeepsNormalInstallLines",
            "Log_RedactsEntireLineOnSecretMarkers",
            "Log_SuccessNeedsExitCodeAndResultLine",
            "Launch_AdminBuildsElevatedSilentStart",
            "Launch_RetiredUserModeIsRejected",
            "Wizard_UiExposesOnlyAdminInstall",
            "Launch_DestinationNeverEntersCommandLine",
            "Launch_RunasRestartQuotesDestination",
            "Uac_ClassifiesCancelError",
            "Mutex_SingleInstanceGuardRoundTrip",
            "Mutex_CrossProcessProbeExcludesSecondProcess",
            "LogTail_ReadsOnlyAppendedLines",
            "Plan_DecidesElevationAndBlocking",
            "Plan_GatesDestinationAfterPrecheck",
            "Elevate_ReportsCurrentProcessState",
            "Sequence_UnelevatedAdminRestartsOnceViaRunas",
            "Sequence_ElevatedContinuationRunsOneSilentElevatedInstall",
            "Sequence_AlreadyElevatedAdminRunsInstallDirectly",
            "Sequence_UacCancelStartsNothingAndNeverFallsBack",
            "Sequence_RetiredUserModeStartsNothing",
            "Sequence_RejectedPrecheckStartsZeroProcesses",
            "Sequence_ClosingNeverKillsOrRollsBack",
            "Sequence_RetiredUserModeRejectsBeforePrecheck",
            "Sequence_UnelevatedAdminDeferred12RestartsOnce",
            "Sequence_ElevatedContinuation12StartsNothing",
            "Build_SetupCompileLineContract",
            "Build_SetupCompilePositionAndNumbering",
            "Build_SetupConfigAndArtifactChecks",
            "Build_SetupManifestHashesVisualSetup",
            "Build_ArtifactCommentCountsThreeClientExes",
            "Startup_WizardMainIsStaThread",
            "Build_ClientRuntimeFilesLiveInBin",
            "Install_SourcesRuntimeFilesFromBin",
            "Install_DestTightenIsSingleAtomicIcaclsCall",
            "Install_DestWriteProbeFailsFast",
            "Install_SuccessLineWrittenInsideBody",
            "SetupFlow_AppendDefaultFolderTest",
            "Wizard_BrowseAppendsDefaultFolder",
            "Wizard_AutoClosesAfterSuccess",
            "Policy_ServerEndpointSourceContracts",
            "Docs_InPlaceDeliveryExcludesWizardAndKeepsOptionalDest",
            "Readme_DocumentsBinLayout",
            "Manual_DocumentsBinLayout",
            "Sign_ScriptExistsAtRepoRoot",
            "Sign_TargetsExactlyFourReleaseArtifacts",
            "Sign_UsesAuthenticodeSha256WithCertInputs",
            "Sign_VerifyModeRequiresValidStatus",
            "Sign_OptionalTimestampPassthrough",
            "Sign_NeverEchoesPfxPassword",
            "Sign_RejectsBothCertificateInputs",
            "Manual_DocumentsCurrentVersion",
            "Manual_OverviewCountsResidentExesAndSetupWizard",
            "Manual_InstallLocationScopesCommandLineDefault",
            "Manual_DocumentsVisualSetupWizard",
            "Manual_DocumentsExitCodeAndLimits",
            "Manual_RemovesStaleNoSetupClaims",
            "Readme_DocumentsDeliveryAndManifest",
            "Readme_QuickStartDocumentsDualExitCodes",
            "Readme_InstallLocationScopesCommandLineDefault",
            "Manual_DocumentsDeferredTwelveBehavior",
            "Readme_DocumentsDeferredTwelveBehavior"
        };
        Action[] bodies = new Action[]
        {
            new Action(Dest_AcceptsPlainDirectory),
            new Action(Dest_AcceptsExistingDirectoryTree),
            new Action(Dest_AcceptsSpacesAndParentheses),
            new Action(Dest_AcceptsChineseDirectory),
            new Action(Dest_AcceptsSingleTrailingSeparator),
            new Action(Dest_AcceptsMixedSeparatorInput),
            new Action(Dest_AcceptsTildeWithoutDigit),
            new Action(Dest_AcceptsMissingTailUnderExistingRoot),
            new Action(Dest_RejectsEmptyAndWhitespaceDestination),
            new Action(Dest_RejectsRelativePaths),
            new Action(Dest_RejectsUncPaths),
            new Action(Dest_RejectsDevicePaths),
            new Action(Dest_RejectsDriveRoot),
            new Action(Dest_RejectsNewlineInPath),
            new Action(Dest_RejectsShellMetaCharacters),
            new Action(Dest_RejectsParentTraversal),
            new Action(Dest_RejectsTrailingDotAndSpaceComponents),
            new Action(Dest_RejectsDotComponents),
            new Action(Dest_RejectsDoubledSeparators),
            new Action(Dest_Rejects83ShortNameAliases),
            new Action(Dest_RejectsReservedDosDeviceNames),
            new Action(Dest_RejectsJunctionOnDestinationPath),
            new Action(Dest_RejectsJunctionOnEvidenceRoots),
            new Action(Dest_RejectsSubstDestinationDrive),
            new Action(Dest_RejectsSubstVaultDrive),
            new Action(Dest_RejectsSubstStagingDrive),
            new Action(Dest_RejectsSameVolumeSecondLetterOverlap),
            new Action(Dest_RejectsDestinationEqualVault),
            new Action(Dest_RejectsDestinationInsideVault),
            new Action(Dest_RejectsDestinationAboveVault),
            new Action(Dest_RejectsDestinationEqualStaging),
            new Action(Dest_RejectsDestinationInsideStaging),
            new Action(Dest_RejectsDestinationAboveStaging),
            new Action(Dest_RejectsInvalidEvidenceRoots),
            new Action(Dest_AcceptsProfileCharactersInEvidenceRoots),
            new Action(Dest_RejectsFileComponentOnDestination),
            new Action(Dest_WildcardFailsClosed),
            new Action(Dest_MidColonFailsClosed),
            new Action(Dest_QueryDosDeviceOverflowFailsClosed),
            new Action(Cli_ValidatesThroughEnvironmentVariables),
            new Action(Wizard_DefaultDestinationsMatchMode),
            new Action(Wizard_EvidenceExplanationShowsRealPaths),
            new Action(Wizard_PrecheckUsesSharedValidator),
            new Action(Wizard_UserPrecheckBlocksExistingAdminInstall),
            new Action(Log_SanitizesSecretsAndEnvDumps),
            new Action(Log_KeepsNormalInstallLines),
            new Action(Log_RedactsEntireLineOnSecretMarkers),
            new Action(Log_SuccessNeedsExitCodeAndResultLine),
            new Action(Launch_AdminBuildsElevatedSilentStart),
            new Action(Launch_RetiredUserModeIsRejected),
            new Action(Wizard_UiExposesOnlyAdminInstall),
            new Action(Launch_DestinationNeverEntersCommandLine),
            new Action(Launch_RunasRestartQuotesDestination),
            new Action(Uac_ClassifiesCancelError),
            new Action(Mutex_SingleInstanceGuardRoundTrip),
            new Action(Mutex_CrossProcessProbeExcludesSecondProcess),
            new Action(LogTail_ReadsOnlyAppendedLines),
            new Action(Plan_DecidesElevationAndBlocking),
            new Action(Plan_GatesDestinationAfterPrecheck),
            new Action(Elevate_ReportsCurrentProcessState),
            new Action(Sequence_UnelevatedAdminRestartsOnceViaRunas),
            new Action(Sequence_ElevatedContinuationRunsOneSilentElevatedInstall),
            new Action(Sequence_AlreadyElevatedAdminRunsInstallDirectly),
            new Action(Sequence_UacCancelStartsNothingAndNeverFallsBack),
            new Action(Sequence_RetiredUserModeStartsNothing),
            new Action(Sequence_RejectedPrecheckStartsZeroProcesses),
            new Action(Sequence_ClosingNeverKillsOrRollsBack),
            new Action(Sequence_RetiredUserModeRejectsBeforePrecheck),
            new Action(Sequence_UnelevatedAdminDeferred12RestartsOnce),
            new Action(Sequence_ElevatedContinuation12StartsNothing),
            new Action(Build_SetupCompileLineContract),
            new Action(Build_SetupCompilePositionAndNumbering),
            new Action(Build_SetupConfigAndArtifactChecks),
            new Action(Build_SetupManifestHashesVisualSetup),
            new Action(Build_ArtifactCommentCountsThreeClientExes),
            new Action(Startup_WizardMainIsStaThread),
            new Action(Build_ClientRuntimeFilesLiveInBin),
            new Action(Install_SourcesRuntimeFilesFromBin),
            new Action(Install_DestTightenIsSingleAtomicIcaclsCall),
            new Action(Install_DestWriteProbeFailsFast),
            new Action(Install_SuccessLineWrittenInsideBody),
            new Action(SetupFlow_AppendDefaultFolderTest),
            new Action(Wizard_BrowseAppendsDefaultFolder),
            new Action(Wizard_AutoClosesAfterSuccess),
            new Action(Policy_ServerEndpointSourceContracts),
            new Action(Docs_InPlaceDeliveryExcludesWizardAndKeepsOptionalDest),
            new Action(Readme_DocumentsBinLayout),
            new Action(Manual_DocumentsBinLayout),
            new Action(Sign_ScriptExistsAtRepoRoot),
            new Action(Sign_TargetsExactlyFourReleaseArtifacts),
            new Action(Sign_UsesAuthenticodeSha256WithCertInputs),
            new Action(Sign_VerifyModeRequiresValidStatus),
            new Action(Sign_OptionalTimestampPassthrough),
            new Action(Sign_NeverEchoesPfxPassword),
            new Action(Sign_RejectsBothCertificateInputs),
            new Action(Manual_DocumentsCurrentVersion),
            new Action(Manual_OverviewCountsResidentExesAndSetupWizard),
            new Action(Manual_InstallLocationScopesCommandLineDefault),
            new Action(Manual_DocumentsVisualSetupWizard),
            new Action(Manual_DocumentsExitCodeAndLimits),
            new Action(Manual_RemovesStaleNoSetupClaims),
            new Action(Readme_DocumentsDeliveryAndManifest),
            new Action(Readme_QuickStartDocumentsDualExitCodes),
            new Action(Readme_InstallLocationScopesCommandLineDefault),
            new Action(Manual_DocumentsDeferredTwelveBehavior),
            new Action(Readme_DocumentsDeferredTwelveBehavior)
        };
        Check(names.Length == bodies.Length, "test registration arrays differ in length");

        int passed = 0;
        int failed = 0;
        try
        {
            for (int i = 0; i < bodies.Length; i++)
            {
                try
                {
                    bodies[i]();
                    passed++;
                    Console.WriteLine("PASS " + names[i]);
                }
                catch (Exception ex)
                {
                    failed++;
                    Console.WriteLine("FAIL " + names[i] + ": " + ex.Message);
                }
            }
        }
        finally
        {
            ReleaseSubstDrives();
            for (int i = 0; i < TempRoots.Count; i++)
            {
                try { Directory.Delete(TempRoots[i], true); } catch { }
                if (Directory.Exists(TempRoots[i])) leftoverRoots++;
            }
        }
        if (leftoverDrives > 0) Console.WriteLine("WARNING " + leftoverDrives + " SUBST drive letters could not be released");
        if (leftoverRoots > 0) Console.WriteLine("WARNING " + leftoverRoots + " temp roots could not be deleted");
        Console.WriteLine("SETUP_WIZARD_TESTS=" + passed + " FAILURES=" + failed +
            " LEFTOVER_DRIVES=" + leftoverDrives + " LEFTOVER_ROOTS=" + leftoverRoots);
        return (failed == 0 && leftoverDrives == 0 && leftoverRoots == 0) ? 0 : 1;
    }
}
