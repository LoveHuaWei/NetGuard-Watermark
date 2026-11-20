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
// Compiled by tests/run_setup_tests.cmd with the real product source
// (SetupWizard.cs) into one .NET 3.5 / C# 3 test exe - no Task/async/await,
// no LINQ, no post-3.5 APIs. The test exe re-invokes ITSELF with
// --validate-dest to exercise the production CLI entry end to end.
// ============================================================================

using System;
using System.Collections.Generic;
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
        private readonly string mode;
        private readonly int installed;
        public FakeAdminStore(string mode, int installed)
        {
            this.mode = mode;
            this.installed = installed;
        }
        public string GetInstallMode() { return mode; }
        public int GetInstalled() { return installed; }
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
        string adminText = SetupFlow.EvidenceExplanation(SetupFlow.ModeAdmin);
        Check(adminText != null && adminText.IndexOf(SetupFlow.VaultPath()) >= 0,
            "admin evidence explanation shows the real machine Vault path");
        Check(adminText != null && adminText.IndexOf("SYSTEM") >= 0,
            "admin evidence explanation names the SYSTEM+Administrators protection");
        string userText = SetupFlow.EvidenceExplanation(SetupFlow.ModeUser);
        Check(userText != null && userText.IndexOf(SetupFlow.StagingPath()) >= 0,
            "user evidence explanation shows the real per-user staging path");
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
        Check(s == "NG_WATCH_DEVICE_SECRET=[REDACTED]", "the device secret value is redacted, got: " + s);
        s = InstallLog.SanitizeLine("WatchDeviceSecret=1122334455");
        Check(s == "WatchDeviceSecret=[REDACTED]", "a registry secret value is redacted, got: " + s);
        s = InstallLog.SanitizeLine("password=hunter2");
        Check(s == "password=[REDACTED]", "a password value is redacted, got: " + s);
        s = InstallLog.SanitizeLine("device NG_WATCH_KEY_ID=k-9");
        Check(s == "device NG_WATCH_KEY_ID=[REDACTED]", "watch credential material is redacted, got: " + s);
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
        Check(batch.Length == 2 && batch[0] == "NG_WATCH_DEVICE_SECRET=[REDACTED]" && batch[1] == "plain line",
            "SanitizeLines redacts each line independently");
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

    private static void Launch_UserBuildsUserSilentStart()
    {
        string installCmd = "C:\\ng\\install.cmd";
        string root = NewTempRoot("launch2");
        string dest = Path.Combine(root, "NetGuard");
        ProcessStartInfo psi = InstallLauncher.BuildInstallStart(SetupFlow.ModeUser, installCmd, dest);
        Check(psi.Arguments == "/c \"\"C:\\ng\\install.cmd\" /silent /user\"",
            "user mode runs install.cmd /silent /user, got: " + psi.Arguments);
        Check(psi.EnvironmentVariables["NG_INSTALL_DEST"] == dest,
            "user mode also passes the destination through NG_INSTALL_DEST");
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
        string name = "Local\\ng_setup_wiz_test_" + Guid.NewGuid().ToString("N");
        SingleInstanceGuard a = new SingleInstanceGuard(name);
        Check(a.TryAcquire(), "the first wizard instance acquires the single-instance mutex");
        Check(a.TryAcquire(), "an acquired guard stays acquired");

        // a second wizard instance is a different PROCESS: its acquisition is
        // attempted from a different thread, because the same thread would
        // re-enter the same mutex recursively and hide the real semantics
        bool secondAccepted = true;
        Thread secondThread = new Thread(new ThreadStart(delegate
        {
            SingleInstanceGuard b = new SingleInstanceGuard(name);
            secondAccepted = b.TryAcquire();
        }));
        secondThread.Start();
        secondThread.Join();
        Check(!secondAccepted, "a second wizard instance cannot start");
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
        Check(thirdAccepted, "after the first instance exits, a new instance is accepted");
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
    // runner
    // =====================================================================

    private static int Main(string[] args)
    {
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
            "Cli_ValidatesThroughEnvironmentVariables",
            "Wizard_DefaultDestinationsMatchMode",
            "Wizard_EvidenceExplanationShowsRealPaths",
            "Wizard_PrecheckUsesSharedValidator",
            "Wizard_UserPrecheckBlocksExistingAdminInstall",
            "Log_SanitizesSecretsAndEnvDumps",
            "Log_KeepsNormalInstallLines",
            "Log_SuccessNeedsExitCodeAndResultLine",
            "Launch_AdminBuildsElevatedSilentStart",
            "Launch_UserBuildsUserSilentStart",
            "Launch_DestinationNeverEntersCommandLine",
            "Launch_RunasRestartQuotesDestination",
            "Uac_ClassifiesCancelError",
            "Mutex_SingleInstanceGuardRoundTrip",
            "LogTail_ReadsOnlyAppendedLines",
            "Plan_DecidesElevationAndBlocking",
            "Plan_GatesDestinationAfterPrecheck",
            "Elevate_ReportsCurrentProcessState"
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
            new Action(Cli_ValidatesThroughEnvironmentVariables),
            new Action(Wizard_DefaultDestinationsMatchMode),
            new Action(Wizard_EvidenceExplanationShowsRealPaths),
            new Action(Wizard_PrecheckUsesSharedValidator),
            new Action(Wizard_UserPrecheckBlocksExistingAdminInstall),
            new Action(Log_SanitizesSecretsAndEnvDumps),
            new Action(Log_KeepsNormalInstallLines),
            new Action(Log_SuccessNeedsExitCodeAndResultLine),
            new Action(Launch_AdminBuildsElevatedSilentStart),
            new Action(Launch_UserBuildsUserSilentStart),
            new Action(Launch_DestinationNeverEntersCommandLine),
            new Action(Launch_RunasRestartQuotesDestination),
            new Action(Uac_ClassifiesCancelError),
            new Action(Mutex_SingleInstanceGuardRoundTrip),
            new Action(LogTail_ReadsOnlyAppendedLines),
            new Action(Plan_DecidesElevationAndBlocking),
            new Action(Plan_GatesDestinationAfterPrecheck),
            new Action(Elevate_ReportsCurrentProcessState)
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
