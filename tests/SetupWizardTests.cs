// ============================================================================
// NetGuard visual installer Task 1 test bundle (tests/SetupWizardTests.cs)
//
// Shared destination validator contract (docs/superpowers/specs/
// 2026-11-20-visual-installer-validation-design.md): DestValidator.Validate(
// destination, vault, staging, out error) and the NetGuardSetup
// --validate-dest CLI entry read NG_INSTALL_DEST/NG_VAULT/NG_STAG and return
// 0 = valid, 11 = rejected, 12 = cannot safely validate.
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
            "Cli_ValidatesThroughEnvironmentVariables"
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
            new Action(Cli_ValidatesThroughEnvironmentVariables)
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
