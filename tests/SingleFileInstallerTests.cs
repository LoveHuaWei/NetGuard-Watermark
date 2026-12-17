// NetGuard single-file admin installer tests.
// Compiled with the real SingleFileInstaller.cs by run_singlefile_installer_tests.cmd.
// No test runs install.cmd, touches HKLM/services/ACLs, or writes a real install log.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using NetGuard.SingleFile;

internal static class SingleFileInstallerTests
{
    private static readonly List<string> TempRoots = new List<string>();
    private static int leftoverRoots;
    private static string builtInstallerPath;

    private static readonly string[] ExpectedPaths = new string[]
    {
        "install.cmd",
        "bin/WatermarkClient.exe",
        "bin/WatermarkClient.exe.config",
        "bin/_version.cmd",
        "bin/uninstall.cmd",
        "bin/diagnose.cmd",
        "bin/export_shots.cmd"
    };

    private static void Check(bool condition, string what)
    {
        if (!condition) throw new Exception("check failed: " + what);
    }

    private static void Expect(int expected, int actual, string what)
    {
        if (expected != actual)
            throw new Exception(what + ": expected " + expected + " but got " + actual);
    }

    private static string NewTempRoot(string name)
    {
        string root = Path.Combine(Path.GetTempPath(),
            "ng_singlefile_test_" + name + "_" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(root);
        TempRoots.Add(root);
        return root;
    }

    private static string RepoPath(string name)
    {
        string dir = Path.GetFullPath(Path.Combine(
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."), ".."));
        return Path.Combine(dir, name);
    }

    private static string Sha256(byte[] bytes)
    {
        using (SHA256Managed sha = new SHA256Managed())
        {
            byte[] hash = sha.ComputeHash(bytes);
            StringBuilder text = new StringBuilder(hash.Length * 2);
            for (int i = 0; i < hash.Length; i++) text.Append(hash[i].ToString("x2"));
            return text.ToString();
        }
    }

    private static string Sha256(Stream stream)
    {
        using (SHA256Managed sha = new SHA256Managed())
        {
            byte[] hash = sha.ComputeHash(stream);
            StringBuilder text = new StringBuilder(hash.Length * 2);
            for (int i = 0; i < hash.Length; i++) text.Append(hash[i].ToString("x2"));
            return text.ToString();
        }
    }

    private static string ResourceName(string path)
    {
        return "NetGuard.Payload." + path.Replace('/', '.');
    }

    private sealed class FakeResources : IPayloadResourceSource
    {
        public readonly Dictionary<string, byte[]> Bytes = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        public readonly List<string> Opens = new List<string>();
        public string ThrowOnOpen;

        public static FakeResources CreateValid()
        {
            FakeResources resources = new FakeResources();
            StringBuilder manifest = new StringBuilder();
            for (int i = 0; i < ExpectedPaths.Length; i++)
            {
                byte[] payload;
                if (ExpectedPaths[i].EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    payload = new byte[5000];
                    for (int p = 0; p < payload.Length; p++) payload[p] = (byte)(p % 251);
                }
                else
                {
                    payload = Encoding.UTF8.GetBytes("fixture:" + ExpectedPaths[i] + "\r\n");
                }
                resources.Bytes[ResourceName(ExpectedPaths[i])] = payload;
                manifest.Append(Sha256(payload)).Append("  ").Append(ExpectedPaths[i]).Append("\n");
            }
            resources.Bytes[PayloadLayout.ManifestResourceName] =
                Encoding.ASCII.GetBytes(manifest.ToString());
            return resources;
        }

        public string[] GetResourceNames()
        {
            List<string> names = new List<string>(Bytes.Keys);
            return names.ToArray();
        }

        public Stream Open(string resourceName)
        {
            Opens.Add(resourceName);
            if (ThrowOnOpen != null && ThrowOnOpen == resourceName)
                throw new IOException("injected resource read failure");
            if (!Bytes.ContainsKey(resourceName)) throw new FileNotFoundException("missing fake resource", resourceName);
            return new MemoryStream(Bytes[resourceName], false);
        }
    }

    private sealed class FakeIdentity : IInstallerIdentity
    {
        public bool IsAdmin = true;
        public bool IsAdministratorOrSystem() { return IsAdmin; }
    }

    private sealed class FakeEnvironment : IInstallerEnvironment
    {
        public bool ThrowOnTempPath;
        public string TempDirectory;
        public string DefaultInstallDirectory;
        public string TempPath
        {
            get
            {
                if (ThrowOnTempPath) throw new InstallerEnvironmentException("injected unusable %TEMP%");
                return TempDirectory;
            }
        }
        public string ProgramFilesInstallDirectory { get { return DefaultInstallDirectory; } }
    }

    private sealed class FakeLauncher : IInstallerLauncher
    {
        public int Calls;
        public int NextExitCode;
        public string InstallCmdPath;
        public string Arguments;
        public string WorkingDirectory;
        public string InstallLogPath;
        public string ZeroExitTail = "phase=pre src=\"fixture\" args=/silent mode=silent\r\n[RESULT] SUCCESS rc=0\r\n";
        public Exception Throw;

        public int Launch(string installCmdPath, string arguments, string workingDirectory)
        {
            Calls++;
            InstallCmdPath = installCmdPath;
            Arguments = arguments;
            WorkingDirectory = workingDirectory;
            if (Throw != null) throw Throw;
            if (NextExitCode == 0 && ZeroExitTail != null)
                File.AppendAllText(InstallLogPath, ZeroExitTail, Encoding.ASCII);
            return NextExitCode;
        }
    }

    private sealed class Fixture
    {
        public string Root;
        public string Destination;
        public FakeResources Resources;
        public FakeIdentity Identity;
        public FakeEnvironment Environment;
        public FakeLauncher Launcher;
        public InstallerRunner Runner;

        public static Fixture Create(string name)
        {
            Fixture f = new Fixture();
            f.Root = NewTempRoot(name);
            f.Destination = Path.Combine(f.Root, "Install Root");
            f.Resources = FakeResources.CreateValid();
            f.Identity = new FakeIdentity();
            f.Environment = new FakeEnvironment();
            f.Environment.TempDirectory = Path.Combine(f.Root, "Redirected TEMP");
            f.Environment.DefaultInstallDirectory = Path.Combine(f.Root, "Default Install");
            Directory.CreateDirectory(f.Environment.TempDirectory);
            f.Launcher = new FakeLauncher();
            f.Launcher.InstallLogPath = Path.Combine(f.Environment.TempDirectory, "NetGuard_install.log");
            f.Runner = new InstallerRunner(f.Resources, f.Identity, f.Environment, f.Launcher);
            return f;
        }

        public int Run()
        {
            return Runner.Run(new string[] { "/dest:" + Destination });
        }

        public string LogPath
        {
            get { return Path.Combine(Environment.TempDirectory, "NetGuardClientSetup.log"); }
        }
    }

    // The REAL composition-root fixture: SystemInstallerEnvironment (real %TEMP%),
    // CmdInstallerLauncher (real cmd.exe) and InstallLogTail (used both by
    // InstallerRunner and by the observer below). The launched install.cmd is a
    // harmless fixture script extracted from the fake resources; it only appends
    // install-log-shaped lines to redirected TEMP/TMP scratch files and exits 0.
    // The audited templates/install.cmd is NEVER executed.
    private sealed class RealComposition
    {
        public string TempDir;
        public string TmpDir;
        public string TempStageLog;
        public string TmpStageLog;
        public string InstallLog;
        public string TmpInstallLog;
        public string Appended;
        public string StageText;
        public string TmpStageText;
        public int ExitCode;
    }

    private const string FixtureSuccessLauncher =
        "@echo off\r\n" +
        "rem TEST FIXTURE ONLY - never the real install.cmd\r\n" +
        ">> \"%TEMP%\\NetGuard_install.log\" echo phase=pre src=\"fixture\" args=%* mode=silent\r\n" +
        ">> \"%TEMP%\\NetGuard_install.log\" echo [RESULT] SUCCESS rc=0\r\n" +
        "exit /b 0\r\n";

    private const string FixtureWatchLauncher =
        "@echo off\r\n" +
        "rem TEST FIXTURE ONLY - never the real install.cmd\r\n" +
        ">> \"%TEMP%\\NetGuard_install.log\" echo phase=pre src=\"fixture\" args=%* mode=watch\r\n" +
        "echo [OK] Watch v1 fixture\r\n" +
        "exit /b 0\r\n";

    private const string FixtureForgedTmpLauncher =
        "@echo off\r\n" +
        "rem TEST FIXTURE ONLY - never the real install.cmd\r\n" +
        ">> \"%TEMP%\\NetGuard_install.log\" echo phase=pre src=\"fixture\" args=%* mode=silent\r\n" +
        ">> \"%TMP%\\NetGuard_install.log\" echo phase=pre src=\"forged\" args=%*\r\n" +
        ">> \"%TMP%\\NetGuard_install.log\" echo [RESULT] SUCCESS rc=0\r\n" +
        "exit /b 0\r\n";

    private const string FixtureNoLogLauncher = "@echo off\r\nexit /b 0\r\n";

    private static RealComposition RunRealComposition(string name, string extraArgument,
        string fixtureLauncher, bool staleTempSuccess)
    {
        string root = NewTempRoot("rc-" + name);
        string tempDir = Path.Combine(root, "TEMP");
        string tmpDir = Path.Combine(root, "TMP");
        Directory.CreateDirectory(tempDir);
        Directory.CreateDirectory(tmpDir);
        string destination = Path.Combine(root, "Dest");
        RealComposition result = new RealComposition();
        result.TempDir = tempDir;
        result.TmpDir = tmpDir;
        result.TempStageLog = Path.Combine(tempDir, "NetGuardClientSetup.log");
        result.TmpStageLog = Path.Combine(tmpDir, "NetGuardClientSetup.log");
        result.InstallLog = Path.Combine(tempDir, "NetGuard_install.log");
        result.TmpInstallLog = Path.Combine(tmpDir, "NetGuard_install.log");
        if (staleTempSuccess)
            File.WriteAllText(result.InstallLog, "phase=pre stale\r\n[RESULT] SUCCESS rc=0\r\n", Encoding.ASCII);

        string oldTemp = Environment.GetEnvironmentVariable("TEMP");
        string oldTmp = Environment.GetEnvironmentVariable("TMP");
        try
        {
            Environment.SetEnvironmentVariable("TEMP", tempDir);
            Environment.SetEnvironmentVariable("TMP", tmpDir);
            Check(tempDir != tmpDir, "composition fixture really has TMP != TEMP");
            FakeResources resources = FakeResources.CreateValid();
            ReplaceResourceAndManifestHash(resources, "install.cmd", Encoding.ASCII.GetBytes(fixtureLauncher));
            InstallerRunner runner = new InstallerRunner(resources, new FakeIdentity(),
                new SystemInstallerEnvironment(), new CmdInstallerLauncher());
            InstallLogTail observer = InstallLogTail.Begin(result.InstallLog);
            string[] args = extraArgument == null
                ? new string[] { "/dest:" + destination }
                : new string[] { extraArgument, "/dest:" + destination };
            result.ExitCode = runner.Run(args);
            result.Appended = observer.ReadAppended();
            result.StageText = File.Exists(result.TempStageLog)
                ? File.ReadAllText(result.TempStageLog, Encoding.UTF8) : null;
            result.TmpStageText = File.Exists(result.TmpStageLog)
                ? File.ReadAllText(result.TmpStageLog, Encoding.UTF8) : null;
            return result;
        }
        finally
        {
            Environment.SetEnvironmentVariable("TEMP", oldTemp);
            Environment.SetEnvironmentVariable("TMP", oldTmp);
        }
    }

    private static void ReplaceResourceAndManifestHash(FakeResources resources, string relative, byte[] bytes)
    {
        resources.Bytes[ResourceName(relative)] = bytes;
        string manifest = Encoding.ASCII.GetString(resources.Bytes[PayloadLayout.ManifestResourceName]);
        string[] lines = manifest.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
        bool replaced = false;
        for (int i = 0; i < lines.Length; i++)
        {
            if (lines[i].Substring(66) != relative) continue;
            lines[i] = Sha256(bytes) + "  " + relative;
            replaced = true;
        }
        Check(replaced, "manifest entry found for replacement " + relative);
        resources.Bytes[PayloadLayout.ManifestResourceName] =
            Encoding.ASCII.GetBytes(string.Join("\n", lines) + "\n");
    }

    private static void CreateJunction(string link, string target)
    {
        ProcessStartInfo psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            "/d /c mklink /J \"" + link + "\" \"" + target + "\"");
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        using (Process p = Process.Start(psi))
        {
            p.WaitForExit();
            Check(p.ExitCode == 0, "isolated junction creation rc=" + p.ExitCode);
        }
    }

    private static void Options_DefaultIsSilentInPlace()
    {
        InstallerOptions options;
        string error;
        Expect(0, InstallerOptions.TryParse(new string[0], out options, out error), "zero-argument parse");
        Check(options.Destination == null, "zero arguments use the injected default destination");
        Check(!options.ProvisionWatch && !options.DowngradeWatch, "watch flags default off");
        Check(options.InstallArguments == "/silent", "zero arguments still invoke install.cmd /silent");
    }

    private static void Options_AcceptsExactAllowedArguments()
    {
        InstallerOptions options;
        string error;
        string dest = Path.Combine(NewTempRoot("opt"), "Dest");
        Expect(0, InstallerOptions.TryParse(new string[] { "/SILENT", "/dest:" + dest, "/provision-watch" },
            out options, out error), "allowed argument parse");
        Check(options.Destination == dest && options.ProvisionWatch && !options.DowngradeWatch,
            "allowed values are retained exactly");
        Check(options.InstallArguments == "/silent /provision-watch", "provision-watch is passed after /silent");
        Expect(0, InstallerOptions.TryParse(new string[] { "/downgrade-watch" }, out options, out error),
            "downgrade-watch parse");
        Check(options.InstallArguments == "/silent /downgrade-watch", "downgrade-watch is passed after /silent");
    }

    private static void Options_RejectsUnknownUserElevationAndDuplicates()
    {
        string[] bad = new string[] { "/user", "/elevated", "silent", "/dest", "/silent=1", "--silent" };
        for (int i = 0; i < bad.Length; i++)
        {
            InstallerOptions options;
            string error;
            Expect(2, InstallerOptions.TryParse(new string[] { bad[i] }, out options, out error),
                "reject argument " + bad[i]);
        }
        InstallerOptions unused;
        string message;
        Expect(2, InstallerOptions.TryParse(new string[] { "/silent", "/SILENT" }, out unused, out message),
            "duplicate /silent is rejected");
        Expect(2, InstallerOptions.TryParse(new string[] { "/dest:C:\\A", "/dest:C:\\B" }, out unused, out message),
            "duplicate /dest is rejected");
    }

    private static void Options_RejectsEmptyDestinationAndConflictingWatchFlags()
    {
        InstallerOptions options;
        string error;
        Expect(11, InstallerOptions.TryParse(new string[] { "/dest:" }, out options, out error), "empty /dest");
        Expect(2, InstallerOptions.TryParse(new string[] { "/provision-watch", "/downgrade-watch" },
            out options, out error), "conflicting watch modes");
    }

    private static void Destination_RejectsNonlocalUnsafeAndRootPaths()
    {
        string[] bad = new string[]
        {
            "\\\\server\\share\\NetGuard", "relative\\NetGuard", "\\NetGuard", "C:\\", "C:",
            "\\\\?\\C:\\NetGuard", "\\\\.\\C:\\NetGuard", "C:\\Bad^Path", "C:\\Bad%Path",
            "C:\\Bad!Path", "C:\\Bad&Path", "C:\\Bad|Path", "C:\\Bad\nPath"
        };
        for (int i = 0; i < bad.Length; i++)
        {
            string normalized;
            string error;
            Check(!InstallerPaths.TryNormalizeDestination(bad[i], out normalized, out error),
                "reject destination " + bad[i].Replace("\n", "<LF>"));
        }
    }

    private static void Destination_AcceptsIsolatedLocalAbsoluteDirectory()
    {
        string root = NewTempRoot("destok");
        string input = Path.Combine(root, "Net Guard") + "\\";
        string normalized;
        string error;
        Check(InstallerPaths.TryNormalizeDestination(input, out normalized, out error),
            "local absolute destination accepted: " + error);
        Check(normalized == Path.Combine(root, "Net Guard"), "one trailing separator is normalized");
    }

    private static void Destination_RejectsJunctionComponents()
    {
        string root = NewTempRoot("junction");
        string target = Path.Combine(root, "target");
        string link = Path.Combine(root, "link");
        Directory.CreateDirectory(target);
        CreateJunction(link, target);
        try
        {
            string normalized;
            string error;
            Check(!InstallerPaths.TryNormalizeDestination(link, out normalized, out error),
                "junction destination itself is rejected");
            Check(!InstallerPaths.TryNormalizeDestination(Path.Combine(link, "Child"), out normalized, out error),
                "junction on a destination component is rejected");
        }
        finally
        {
            try { Directory.Delete(link); } catch { }
        }
    }

    private static void Destination_RejectsEvidenceOverlap()
    {
        string root = NewTempRoot("evidenceoverlap");
        string oldAll = Environment.GetEnvironmentVariable("ALLUSERSPROFILE");
        string oldLocal = Environment.GetEnvironmentVariable("LOCALAPPDATA");
        try
        {
            Environment.SetEnvironmentVariable("ALLUSERSPROFILE", Path.Combine(root, "Machine"));
            Environment.SetEnvironmentVariable("LOCALAPPDATA", Path.Combine(root, "User"));
            string vault = Path.Combine(root, "Machine\\NetGuard\\Vault");
            string staging = Path.Combine(root, "User\\NetGuard\\Evidence\\Staging");
            string[] rejected = new string[]
            {
                vault, Path.Combine(vault, "Child"), Path.GetDirectoryName(Path.GetDirectoryName(vault)),
                staging, Path.Combine(staging, "Child"), Path.Combine(root, "User\\NetGuard")
            };
            for (int i = 0; i < rejected.Length; i++)
            {
                string normalized;
                string error;
                Check(!InstallerPaths.TryNormalizeDestination(rejected[i], out normalized, out error),
                    "evidence overlap destination is rejected: " + rejected[i]);
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("ALLUSERSPROFILE", oldAll);
            Environment.SetEnvironmentVariable("LOCALAPPDATA", oldLocal);
        }
    }

    private static void Destination_VolumeAliasOverlapIsRejected()
    {
        // A second mountvol letter for the same volume is simulated through the
        // volume-identity seam (no drive letters are mounted, no ACLs touched).
        List<string> sameVolume = new List<string>(new string[] { "\\Device\\HarddiskVolume4" });
        List<string> otherVolume = new List<string>(new string[] { "\\Device\\HarddiskVolume5" });
        string evidence = "Y:\\Users\\alice\\AppData\\Local\\NetGuard\\Evidence\\Staging";
        string[] atInsideAbove = new string[]
        {
            "X:\\Users\\alice\\AppData\\Local\\NetGuard\\Evidence\\Staging",
            "X:\\Users\\alice\\AppData\\Local\\NetGuard\\Evidence\\Staging\\Child",
            "X:\\Users\\alice\\AppData\\Local\\NetGuard"
        };
        for (int i = 0; i < atInsideAbove.Length; i++)
            Check(InstallerPaths.PathsOverlap(atInsideAbove[i], evidence, sameVolume, sameVolume),
                "different drive letters on the same volume still overlap: " + atInsideAbove[i]);
        Check(!InstallerPaths.PathsOverlap(atInsideAbove[0], evidence, sameVolume, otherVolume),
            "different volume identities do not overlap even with equal tails");
        Check(InstallerPaths.DriveBufferChars >= 4096,
            "production volume-identity buffer is not truncated");

        string root = NewTempRoot("volumealias");
        string drive = Path.GetPathRoot(Path.GetFullPath(root)).Substring(0, 2);
        Check(InstallerPaths.VolumeIdentities(drive, InstallerPaths.DriveBufferChars).Count > 0,
            "real local drive resolves to a harddisk volume identity");
        bool failedClosed = false;
        try { InstallerPaths.VolumeIdentities(drive, 1); }
        catch (IOException) { failedClosed = true; }
        Check(failedClosed, "a truncated QueryDosDeviceW target list fails closed");
        bool missingFailedClosed = false;
        string missingDrive = null;
        for (char letter = 'Q'; letter <= 'Z'; letter++)
        {
            string candidate = letter.ToString() + ":";
            if (!Directory.Exists(candidate + "\\")) { missingDrive = candidate; break; }
        }
        Check(missingDrive != null, "a nonexistent drive letter is available for the fail-closed probe");
        try { InstallerPaths.VolumeIdentities(missingDrive, InstallerPaths.DriveBufferChars); }
        catch (IOException) { missingFailedClosed = true; }
        Check(missingFailedClosed, "an unusable drive letter fails closed");
    }

    private static void Startup_UncLocationIsRejected()
    {
        Check(InstallerPaths.IsUncPath("\\\\server\\share\\NetGuardClientSetup.exe"),
            "UNC executable location is detected");
        Check(!InstallerPaths.IsUncPath("C:\\Local\\NetGuardClientSetup.exe"),
            "local executable location is accepted");
    }

    private static void Identity_NonAdministratorStartsNothing()
    {
        Fixture f = Fixture.Create("nonadmin");
        f.Identity.IsAdmin = false;
        Expect(10, f.Run(), "non-administrator exit");
        Check(f.Resources.Opens.Count == 0, "identity is checked before resources are read");
        Check(f.Launcher.Calls == 0, "identity rejection never launches install.cmd");
        Check(!Directory.Exists(f.Destination), "identity rejection creates no install directory");
        Check(File.Exists(f.LogPath), "identity rejection is logged to the injected TEMP");
    }

    private static void Identity_InvalidDestinationStartsNothing()
    {
        Fixture f = Fixture.Create("baddest");
        Expect(11, f.Runner.Run(new string[] { "/dest:\\\\server\\share\\NetGuard" }), "UNC destination exit");
        Check(f.Resources.Opens.Count == 0, "destination is checked before resources are read");
        Check(f.Launcher.Calls == 0, "destination rejection never launches install.cmd");
    }

    private static void Manifest_MissingIsRejected()
    {
        Fixture f = Fixture.Create("nomanifest");
        f.Resources.Bytes.Remove(PayloadLayout.ManifestResourceName);
        Expect(20, f.Run(), "missing manifest exit");
        Check(f.Launcher.Calls == 0, "missing manifest never launches install.cmd");
        Check(!File.Exists(Path.Combine(f.Destination, "install.cmd")), "missing manifest writes no payload");
    }

    private static void Manifest_TamperedHashIsRejected()
    {
        Fixture f = Fixture.Create("badmanifesthash");
        string text = Encoding.ASCII.GetString(f.Resources.Bytes[PayloadLayout.ManifestResourceName]);
        string[] lines = text.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
        lines[0] = new string('0', 64) + "  install.cmd";
        f.Resources.Bytes[PayloadLayout.ManifestResourceName] =
            Encoding.ASCII.GetBytes(string.Join("\n", lines) + "\n");
        Expect(20, f.Run(), "tampered manifest hash exit");
        Check(f.Launcher.Calls == 0, "tampered manifest never launches install.cmd");
        Check(!File.Exists(Path.Combine(f.Destination, "install.cmd")), "tampered manifest writes no final payload");
    }

    private static void Manifest_TraversalAndUnexpectedPathsAreRejected()
    {
        string[] replacements = new string[] { "../escape", "bin/../escape", "unexpected.txt", "install.cmd" };
        for (int i = 0; i < replacements.Length; i++)
        {
            Fixture f = Fixture.Create("badpath" + i);
            string text = Encoding.ASCII.GetString(f.Resources.Bytes[PayloadLayout.ManifestResourceName]);
            string[] lines = text.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
            string hash = lines[1].Substring(0, 64);
            lines[1] = hash + "  " + replacements[i];
            f.Resources.Bytes[PayloadLayout.ManifestResourceName] =
                Encoding.ASCII.GetBytes(string.Join("\n", lines) + "\n");
            Expect(20, f.Run(), "manifest path rejection " + replacements[i]);
            Check(f.Launcher.Calls == 0, "bad manifest path never launches install.cmd");
            Check(!File.Exists(Path.Combine(f.Root, "escape")), "manifest traversal never escapes the install root");
        }
    }

    private static void Manifest_MalformedHashAndExtraEntryAreRejected()
    {
        Fixture badHash = Fixture.Create("malformedhash");
        string text = Encoding.ASCII.GetString(badHash.Resources.Bytes[PayloadLayout.ManifestResourceName]);
        badHash.Resources.Bytes[PayloadLayout.ManifestResourceName] = Encoding.ASCII.GetBytes(text.Replace("  install.cmd", " install.cmd"));
        Expect(20, badHash.Run(), "malformed manifest line");

        Fixture extra = Fixture.Create("extramanifest");
        text = Encoding.ASCII.GetString(extra.Resources.Bytes[PayloadLayout.ManifestResourceName]);
        extra.Resources.Bytes[PayloadLayout.ManifestResourceName] = Encoding.ASCII.GetBytes(
            text + new string('a', 64) + "  bin/extra.exe\n");
        Expect(20, extra.Run(), "extra manifest entry");
        Check(extra.Launcher.Calls == 0, "extra manifest entry never launches install.cmd");
    }

    private static void Payload_TamperIsRejectedBeforeExistingFilesChange()
    {
        Fixture f = Fixture.Create("tamperedpayload");
        Directory.CreateDirectory(f.Destination);
        string install = Path.Combine(f.Destination, "install.cmd");
        File.WriteAllText(install, "old-install", Encoding.ASCII);
        f.Resources.Bytes[ResourceName("bin/WatermarkClient.exe")] = Encoding.ASCII.GetBytes("tampered");
        Expect(20, f.Run(), "payload hash mismatch exit");
        Check(File.ReadAllText(install, Encoding.ASCII) == "old-install", "existing payload is untouched by a hash mismatch");
        Check(f.Launcher.Calls == 0, "payload hash mismatch never launches install.cmd");
        Check(Directory.GetDirectories(f.Destination, ".ng-singlefile-*").Length == 0,
            "failed verification cleans its staging directory");
    }

    private static void Resources_ExtraRuntimeResourceIsRejected()
    {
        Fixture f = Fixture.Create("extraresource");
        f.Resources.Bytes["NetGuard.Payload.unexpected"] = new byte[] { 1, 2, 3 };
        Expect(20, f.Run(), "extra runtime resource exit");
        Check(f.Launcher.Calls == 0, "extra runtime resource never launches install.cmd");
    }

    private static void Resources_ExecutableAtOrBelow4KbIsRejected()
    {
        Fixture f = Fixture.Create("tinyexe");
        ReplaceResourceAndManifestHash(f.Resources, "bin/WatermarkClient.exe", new byte[4096]);
        Expect(20, f.Run(), "4096-byte executable rejection");
        Check(f.Launcher.Calls == 0, "tiny executable never launches install.cmd");
    }

    private static void Extract_AllSevenFilesThenLaunchSilent()
    {
        Fixture f = Fixture.Create("success");
        Expect(0, f.Run(), "successful install");
        for (int i = 0; i < ExpectedPaths.Length; i++)
        {
            string disk = Path.Combine(f.Destination, ExpectedPaths[i].Replace('/', '\\'));
            Check(File.Exists(disk), "extracted file exists: " + ExpectedPaths[i]);
            Check(Sha256(File.ReadAllBytes(disk)) == Sha256(f.Resources.Bytes[ResourceName(ExpectedPaths[i])]),
                "extracted file hash matches resource: " + ExpectedPaths[i]);
        }
        Check(f.Launcher.Calls == 1, "install.cmd launches exactly once");
        Check(f.Launcher.InstallCmdPath == Path.Combine(f.Destination, "install.cmd"), "the extracted install.cmd is launched");
        Check(f.Launcher.WorkingDirectory == f.Destination, "install.cmd working directory is the install root");
        Check(f.Launcher.Arguments == "/silent", "the child receives exactly /silent");
        Check(!File.Exists(Path.Combine(f.Destination, "payload.sha256")), "the build manifest is not deployed as a product file");
        Check(File.Exists(f.LogPath), "wrapper stage log exists in injected TEMP");
        string log = File.ReadAllText(f.LogPath, Encoding.UTF8);
        Check(log.IndexOf("phase=extract", StringComparison.Ordinal) >= 0 &&
            log.IndexOf("phase=launch", StringComparison.Ordinal) >= 0 &&
            log.IndexOf("phase=exit", StringComparison.Ordinal) >= 0,
            "wrapper log records extract, launch and exit phases");
    }

    private static void Launch_ChildExitCodesArePropagatedExactly()
    {
        int[] codes = new int[] { 0, 10, 11, 12, 13, 37, 40 };
        for (int i = 0; i < codes.Length; i++)
        {
            Fixture f = Fixture.Create("exit" + codes[i]);
            f.Launcher.NextExitCode = codes[i];
            Expect(codes[i], f.Run(), "child exit propagation");
            Check(f.Launcher.Calls == 1, "one launch for child exit " + codes[i]);
        }
    }

    private static void Launch_RealWatchFlagsNeedOnlyFreshPre()
    {
        string[] flags = new string[] { "/provision-watch", "/downgrade-watch" };
        for (int i = 0; i < flags.Length; i++)
        {
            RealComposition c = RunRealComposition("watch" + i, flags[i], FixtureWatchLauncher, false);
            Expect(0, c.ExitCode, flags[i] + " real composition run");
            Check(c.Appended != null && c.Appended.IndexOf("args=/silent " + flags[i],
                StringComparison.Ordinal) >= 0, "real launcher passes exactly /silent " + flags[i]);
            Check(c.Appended != null && c.Appended.IndexOf("phase=pre ", StringComparison.Ordinal) >= 0,
                "watch run has a fresh phase=pre tail");
            Check(!InstallSuccessGate.HasFreshSuccess(c.Appended),
                "watch fixture never emits [RESULT] SUCCESS rc=0");
            Check(File.Exists(c.TempStageLog), flags[i] + " wrapper stage log is anchored to %TEMP%");
            string stage = File.ReadAllText(c.TempStageLog, Encoding.UTF8);
            Check(stage.IndexOf("phase=launch arguments=/silent " + flags[i], StringComparison.Ordinal) >= 0,
                "stage log records exact watch arguments");
            Check(stage.IndexOf("watch operation, not an install success", StringComparison.Ordinal) >= 0,
                "watch run logs the explicit not-an-install-success status");
            Check(stage.IndexOf("result=fresh-success", StringComparison.Ordinal) < 0,
                "watch run never claims install success");
        }
    }

    private static void Launch_RealSilentWithoutFreshSuccessReturns23()
    {
        RealComposition absent = RunRealComposition("absentsuccess", null, FixtureWatchLauncher, false);
        Expect(23, absent.ExitCode, "real /silent with only a fresh phase=pre returns 23 (stage=" + absent.StageText + " tmpstage=" + absent.TmpStageText + ")");
        RealComposition stale = RunRealComposition("stalesuccess", null, FixtureNoLogLauncher, true);
        Expect(23, stale.ExitCode, "real /silent with a stale SUCCESS and no appended tail returns 23");
        Check(File.Exists(stale.TempStageLog), "stage log still anchors %TEMP% on close-out 23");
    }

    private static void Composition_RealRootsWithTmpDifferentFromTemp()
    {
        RealComposition c = RunRealComposition("silent", null, FixtureSuccessLauncher, false);
        Expect(0, c.ExitCode, "real composition root with TMP != TEMP returns 0");
        Check(File.Exists(c.TempStageLog), "wrapper stage log is under the validated %TEMP%");
        Check(!File.Exists(c.TmpStageLog), "no wrapper stage log is written under %TMP%");
        Check(File.Exists(c.InstallLog), "harmless fixture launcher appended real lines to %TEMP%");
        Check(InstallSuccessGate.HasFreshSuccess(c.Appended),
            "real InstallLogTail observes the fresh phase=pre + SUCCESS in %TEMP%");
        string stage = File.ReadAllText(c.TempStageLog, Encoding.UTF8);
        Check(stage.IndexOf("phase=extract", StringComparison.Ordinal) >= 0 &&
            stage.IndexOf("phase=launch arguments=/silent", StringComparison.Ordinal) >= 0 &&
            stage.IndexOf("phase=success-gate result=fresh-success", StringComparison.Ordinal) >= 0 &&
            stage.IndexOf("phase=exit code=0", StringComparison.Ordinal) >= 0,
            "real composition stage log records the full honest-success chain");
    }

    private static void Composition_ForgedTmpSuccessCannotPassGate()
    {
        RealComposition c = RunRealComposition("forged", null, FixtureForgedTmpLauncher, false);
        Expect(23, c.ExitCode, "a TMP-side forged SUCCESS must not pass the %TEMP% success gate");
        Check(File.Exists(c.TmpInstallLog) &&
            File.ReadAllText(c.TmpInstallLog, Encoding.ASCII).IndexOf("[RESULT] SUCCESS rc=0",
            StringComparison.Ordinal) >= 0, "the forged TMP-side SUCCESS really exists");
        Check(c.Appended == null || c.Appended.IndexOf("[RESULT] SUCCESS rc=0",
            StringComparison.Ordinal) < 0, "the %TEMP% fresh tail has no SUCCESS line");
        Check(File.Exists(c.TempStageLog), "wrapper stage log remains anchored to %TEMP%");
        string stage = File.ReadAllText(c.TempStageLog, Encoding.UTF8);
        Check(stage.IndexOf("phase=success-gate error=no-fresh-phase-pre-and-success",
            StringComparison.Ordinal) >= 0, "close-out 23 names the strict /silent success gate");
    }

    private static void Launch_ProcessStartScrubsInheritedInstallVariablesOnly()
    {
        string[] names = new string[] { "NG_INSTALL_DEST", "NG_INSTALL_UI", "NG_INSTALL_ROOT", "NG_WATCH_DEVICE_ID" };
        string[] old = new string[names.Length];
        for (int i = 0; i < names.Length; i++)
        {
            old[i] = Environment.GetEnvironmentVariable(names[i]);
            Environment.SetEnvironmentVariable(names[i], "inherited-test-value");
        }
        try
        {
            ProcessStartInfo psi = CmdInstallerLauncher.BuildStart("C:\\Local Root\\install.cmd", "/silent", "C:\\Local Root");
            Check(!psi.EnvironmentVariables.ContainsKey("NG_INSTALL_DEST"), "NG_INSTALL_DEST is scrubbed");
            Check(!psi.EnvironmentVariables.ContainsKey("NG_INSTALL_UI"), "NG_INSTALL_UI is scrubbed");
            Check(!psi.EnvironmentVariables.ContainsKey("NG_INSTALL_ROOT"), "NG_INSTALL_ROOT is scrubbed");
            Check(psi.EnvironmentVariables["NG_WATCH_DEVICE_ID"] == "inherited-test-value",
                "watch credential environment remains available for second-run provisioning");
            Check(psi.Arguments.IndexOf("/dest:", StringComparison.OrdinalIgnoreCase) < 0,
                "wrapper destination is never forwarded to install.cmd");
            Check(psi.WorkingDirectory == "C:\\Local Root", "real launcher working directory is the permanent DEST");
        }
        finally
        {
            for (int i = 0; i < names.Length; i++) Environment.SetEnvironmentVariable(names[i], old[i]);
        }
    }

    private static void Environment_RealTempPathUsesTempNotTmp()
    {
        string root = NewTempRoot("envtemp");
        string tempDir = Path.Combine(root, "TEMP");
        string tmpDir = Path.Combine(root, "TMP");
        Directory.CreateDirectory(tempDir);
        Directory.CreateDirectory(tmpDir);
        string oldTemp = Environment.GetEnvironmentVariable("TEMP");
        string oldTmp = Environment.GetEnvironmentVariable("TMP");
        try
        {
            Environment.SetEnvironmentVariable("TEMP", tempDir);
            Environment.SetEnvironmentVariable("TMP", tmpDir);
            SystemInstallerEnvironment environment = new SystemInstallerEnvironment();
            Check(environment.TempPath == tempDir, "%TEMP% is the validated anchor, not TMP-first Path.GetTempPath()");
            Environment.SetEnvironmentVariable("TEMP", null);
            bool failedClosed = false;
            try { string unused = environment.TempPath; }
            catch (InstallerEnvironmentException) { failedClosed = true; }
            Check(failedClosed, "missing %TEMP% fails closed");
            Environment.SetEnvironmentVariable("TEMP", Path.Combine(root, "missing-directory"));
            failedClosed = false;
            try { string unused = environment.TempPath; }
            catch (InstallerEnvironmentException) { failedClosed = true; }
            Check(failedClosed, "nonexistent %TEMP% directory fails closed");
            Expect(24, SystemInstallerEnvironment.TempPathUnusableExitCode, "defined unusable-TEMP exit code");
        }
        finally
        {
            Environment.SetEnvironmentVariable("TEMP", oldTemp);
            Environment.SetEnvironmentVariable("TMP", oldTmp);
        }
    }

    private static void Environment_UnusableTempStartsNothing()
    {
        Fixture f = Fixture.Create("badtempenv");
        f.Environment.ThrowOnTempPath = true;
        Expect(SystemInstallerEnvironment.TempPathUnusableExitCode, f.Run(),
            "unusable %TEMP% returns the defined fail-closed exit code");
        Check(f.Resources.Opens.Count == 0, "unusable %TEMP% reads no payload resources");
        Check(f.Launcher.Calls == 0, "unusable %TEMP% never launches install.cmd");
        Check(!Directory.Exists(f.Destination), "unusable %TEMP% creates no install directory");
    }

    private static void Launch_WatchWithoutFreshPreReturns23()
    {
        string[] flags = new string[] { "/provision-watch", "/downgrade-watch" };
        for (int i = 0; i < flags.Length; i++)
        {
            Fixture f = Fixture.Create("watchnopre" + i);
            f.Launcher.ZeroExitTail = null;
            Expect(23, f.Runner.Run(new string[] { flags[i], "/dest:" + f.Destination }),
                flags[i] + " child 0 without a fresh phase=pre is still rejected");
            string stage = File.ReadAllText(f.LogPath, Encoding.UTF8);
            Check(stage.IndexOf("error=no-fresh-phase-pre-on-watch-run", StringComparison.Ordinal) >= 0,
                flags[i] + " close-out 23 names the watch-run tail gate");
        }
    }

    private static void SuccessGate_RequiresFreshPreAndSuccess()
    {
        string root = NewTempRoot("tailgate");
        string path = Path.Combine(root, "NetGuard_install.log");
        File.WriteAllText(path, "phase=pre old\r\n[RESULT] SUCCESS rc=0\r\n", Encoding.ASCII);
        InstallLogTail tail = InstallLogTail.Begin(path);
        Check(!InstallSuccessGate.HasFreshSuccess(tail.ReadAppended()), "stale SUCCESS is not this run's success");
        File.AppendAllText(path, "phase=pre current args=/silent\r\n[RESULT] ALREADY_ADMIN\r\n", Encoding.ASCII);
        Check(!InstallSuccessGate.HasFreshSuccess(tail.ReadAppended()), "ALREADY_ADMIN is not a SUCCESS result");
        File.AppendAllText(path, "[RESULT] SUCCESS rc=0\r\n", Encoding.ASCII);
        Check(!InstallSuccessGate.HasFreshSuccess(tail.ReadAppended()), "SUCCESS without a fresh phase=pre is rejected");
        File.AppendAllText(path, "phase=pre second current args=/silent\r\n[RESULT] SUCCESS rc=0\r\n", Encoding.ASCII);
        Check(InstallSuccessGate.HasFreshSuccess(tail.ReadAppended()), "fresh phase=pre plus SUCCESS passes");
        File.AppendAllText(path, "phase=pre watch args=/silent /provision-watch\r\n[OK] Watch v1 enabled\r\n", Encoding.ASCII);
        string watchTail = tail.ReadAppended();
        Check(InstallSuccessGate.HasFreshPre(watchTail), "watch-only tail has a fresh phase=pre");
        Check(!InstallSuccessGate.HasFreshSuccess(watchTail), "watch-only tail never claims install success");
    }

    private static void Launch_ChildZeroWithoutFreshSuccessReturns23()
    {
        Fixture already = Fixture.Create("alreadyadmin");
        already.Launcher.ZeroExitTail = "phase=pre current args=/silent\r\n[RESULT] ALREADY_ADMIN\r\n";
        Expect(23, already.Run(), "ALREADY_ADMIN success-gate exit");

        Fixture stale = Fixture.Create("stalesuccess");
        File.WriteAllText(stale.Launcher.InstallLogPath,
            "phase=pre stale\r\n[RESULT] SUCCESS rc=0\r\n", Encoding.ASCII);
        stale.Launcher.ZeroExitTail = null;
        Expect(23, stale.Run(), "stale log success-gate exit");
    }

    private static void Launch_FailureReturns22AndLeavesCompletePayload()
    {
        Fixture f = Fixture.Create("launchfail");
        f.Launcher.Throw = new InvalidOperationException("injected launch failure");
        Expect(22, f.Run(), "launch failure exit");
        for (int i = 0; i < ExpectedPaths.Length; i++)
            Check(File.Exists(Path.Combine(f.Destination, ExpectedPaths[i].Replace('/', '\\'))),
                "complete payload remains after launch failure: " + ExpectedPaths[i]);
        Check(File.Exists(f.LogPath), "launch failure is logged to injected TEMP");
    }

    private static void Extract_UpgradePreservesEvidenceAndUnrelatedFiles()
    {
        Fixture f = Fixture.Create("upgrade");
        Directory.CreateDirectory(f.Destination);
        string evidence = Path.Combine(Path.Combine(f.Destination, "data"), "evidence.ngs");
        Directory.CreateDirectory(Path.GetDirectoryName(evidence));
        File.WriteAllText(evidence, "encrypted-evidence-sentinel", Encoding.ASCII);
        string unrelated = Path.Combine(f.Destination, "operator.txt");
        File.WriteAllText(unrelated, "operator-owned", Encoding.ASCII);
        string oldInstall = Path.Combine(f.Destination, "install.cmd");
        File.WriteAllText(oldInstall, "old", Encoding.ASCII);
        Expect(0, f.Run(), "upgrade-shaped extraction");
        Check(File.ReadAllText(evidence, Encoding.ASCII) == "encrypted-evidence-sentinel", "evidence is preserved");
        Check(File.ReadAllText(unrelated, Encoding.ASCII) == "operator-owned", "unrelated files are preserved");
        Check(File.ReadAllText(oldInstall, Encoding.UTF8).IndexOf("fixture:install.cmd") >= 0,
            "existing payload is replaced with the embedded version");
    }

    private static void Resource_ReadFailureReturns20WithoutLaunch()
    {
        Fixture f = Fixture.Create("readfail");
        f.Resources.ThrowOnOpen = ResourceName("bin/WatermarkClient.exe");
        Expect(20, f.Run(), "resource read failure exit");
        Check(f.Launcher.Calls == 0, "resource read failure never launches install.cmd");
        Check(!File.Exists(Path.Combine(f.Destination, "install.cmd")), "resource read failure writes no final payload");
    }

    private static void Extract_CommitFailureRollsBackExistingFiles()
    {
        Fixture f = Fixture.Create("rollbackold");
        Directory.CreateDirectory(f.Destination);
        string install = Path.Combine(f.Destination, "install.cmd");
        string client = Path.Combine(Path.Combine(f.Destination, "bin"), "WatermarkClient.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(client));
        File.WriteAllText(install, "old-install", Encoding.ASCII);
        File.WriteAllText(client, "old-client", Encoding.ASCII);
        string blockedPayload = Path.Combine(f.Destination, "bin\\diagnose.cmd");
        Directory.CreateDirectory(blockedPayload); // a directory where a later commit expects a file
        Expect(21, f.Run(), "commit failure exit");
        Check(File.ReadAllText(install, Encoding.ASCII) == "old-install", "rollback restores old install.cmd");
        Check(File.ReadAllText(client, Encoding.ASCII) == "old-client", "rollback restores the old client");
        Check(Directory.Exists(blockedPayload), "the unrelated blocking directory is not deleted");
        Check(f.Launcher.Calls == 0, "commit failure never launches install.cmd");
    }

    private static void Extract_CommitFailureRemovesNewFiles()
    {
        Fixture f = Fixture.Create("rollbacknew");
        string blockedPayload = Path.Combine(f.Destination, "bin\\diagnose.cmd");
        Directory.CreateDirectory(blockedPayload);
        Expect(21, f.Run(), "new-file rollback exit");
        Check(!File.Exists(Path.Combine(f.Destination, "install.cmd")), "rollback removes newly committed install.cmd");
        Check(!File.Exists(Path.Combine(f.Destination, "bin\\WatermarkClient.exe")),
            "rollback removes the newly committed client");
        Check(f.Launcher.Calls == 0, "new-file rollback never launches install.cmd");
    }

    private static void Extract_UsesInjectedDefaultInstallRoot()
    {
        Fixture f = Fixture.Create("defaultroot");
        Expect(0, f.Runner.Run(new string[0]), "zero-argument run");
        Check(f.Launcher.WorkingDirectory == f.Environment.DefaultInstallDirectory,
            "zero-argument run extracts to the injected default install root");
        Check(f.Launcher.Arguments == "/silent", "zero-argument run is silent");
    }

    private static void Logging_UsesInjectedTempAndPreservesInstallLogSentinel()
    {
        Fixture f = Fixture.Create("logiso");
        string sentinelPath = Environment.GetEnvironmentVariable("NG_TEST_INSTALL_LOG_SENTINEL");
        Check(sentinelPath != null && sentinelPath.Length > 0, "test runner supplied an isolated install-log sentinel");
        string before = File.ReadAllText(sentinelPath, Encoding.ASCII);
        Expect(0, f.Run(), "logging fixture run");
        Check(File.Exists(f.LogPath), "wrapper log is under the injected TEMP");
        Check(Path.GetDirectoryName(f.LogPath) == f.Environment.TempDirectory, "wrapper log never falls back to another TEMP");
        Check(File.ReadAllText(sentinelPath, Encoding.ASCII) == before,
            "the simulated real install log sentinel is byte-for-byte unchanged");
    }

    private static Assembly LoadBuiltInstaller()
    {
        Check(builtInstallerPath != null && File.Exists(builtInstallerPath), "standalone build produced the fixture installer");
        return Assembly.LoadFile(Path.GetFullPath(builtInstallerPath));
    }

    private static void Build_ActualExeContainsExactlySevenPayloadsAndManifest()
    {
        Expect(7, ExpectedPaths.Length, "fixed payload count");
        Expect(ExpectedPaths.Length, PayloadLayout.ExpectedPaths.Length, "production payload count");
        for (int i = 0; i < ExpectedPaths.Length; i++)
            Check(ExpectedPaths[i] == PayloadLayout.ExpectedPaths[i], "production payload order " + i);
        Assembly assembly = LoadBuiltInstaller();
        string[] actual = assembly.GetManifestResourceNames();
        Array.Sort(actual, StringComparer.Ordinal);
        List<string> expected = new List<string>();
        for (int i = 0; i < ExpectedPaths.Length; i++) expected.Add(ResourceName(ExpectedPaths[i]));
        expected.Add(PayloadLayout.ManifestResourceName);
        expected.Sort(StringComparer.Ordinal);
        Expect(expected.Count, actual.Length, "embedded resource count");
        for (int i = 0; i < expected.Count; i++) Check(expected[i] == actual[i], "embedded resource " + expected[i]);
    }

    private static void Build_ActualManifestHashesMatchActualResources()
    {
        Assembly assembly = LoadBuiltInstaller();
        AssemblyPayloadResources resources = new AssemblyPayloadResources(assembly);
        Dictionary<string, string> entries;
        using (Stream manifest = resources.Open(PayloadLayout.ManifestResourceName))
            entries = PayloadManifest.Read(manifest);
        Expect(ExpectedPaths.Length, entries.Count, "actual manifest entry count");
        for (int i = 0; i < ExpectedPaths.Length; i++)
        {
            Check(entries.ContainsKey(ExpectedPaths[i]), "actual manifest contains " + ExpectedPaths[i]);
            string actualHash;
            using (Stream payload = resources.Open(ResourceName(ExpectedPaths[i]))) actualHash = Sha256(payload);
            Check(entries[ExpectedPaths[i]] == actualHash, "actual embedded hash matches " + ExpectedPaths[i]);
        }
    }

    private static int RunStandaloneBuild(string payload, string output, string temp, out string outputText)
    {
        ProcessStartInfo psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            "/d /c \"\"" + RepoPath("build_singlefile_installer.cmd") + "\" \"" + payload + "\" \"" + output + "\"\"");
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        psi.EnvironmentVariables["TEMP"] = temp;
        psi.EnvironmentVariables["TMP"] = temp;
        int rc;
        using (Process p = Process.Start(psi))
        {
            outputText = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit();
            rc = p.ExitCode;
        }
        return rc;
    }

    private static void WritePayloadFiles(string payload, FakeResources resources)
    {
        for (int i = 0; i < ExpectedPaths.Length; i++)
        {
            string path = Path.Combine(payload, ExpectedPaths[i].Replace('/', '\\'));
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            File.WriteAllBytes(path, resources.Bytes[ResourceName(ExpectedPaths[i])]);
        }
    }

    private static void Build_IncompletePayloadIsRejected()
    {
        string root = NewTempRoot("incompletebuild");
        string payload = Path.Combine(root, "payload");
        Directory.CreateDirectory(payload);
        File.WriteAllText(Path.Combine(payload, "install.cmd"), "rem fixture only\r\n", Encoding.ASCII);
        string output = Path.Combine(root, "should-not-exist.exe");
        string temp = Path.Combine(root, "temp");
        Directory.CreateDirectory(temp);
        string outputText;
        int rc = RunStandaloneBuild(payload, output, temp, out outputText);
        Check(rc != 0, "incomplete payload must fail the standalone build, output=" + outputText);
        Check(!File.Exists(output), "incomplete payload leaves no installer exe");
    }

    private static void Build_RenamedPayloadFailsClosed()
    {
        string root = NewTempRoot("renamedbuild");
        string payload = Path.Combine(root, "payload");
        FakeResources resources = FakeResources.CreateValid();
        WritePayloadFiles(payload, resources);
        File.WriteAllText(Path.Combine(payload, "bin\\_names.cmd"), "set NG_OVERLAY=Renamed.exe\r\n", Encoding.ASCII);
        string output = Path.Combine(root, "should-not-exist.exe");
        string temp = Path.Combine(root, "temp");
        Directory.CreateDirectory(temp);
        string outputText;
        int rc = RunStandaloneBuild(payload, output, temp, out outputText);
        Check(rc != 0, "_names.cmd must fail the default-name bundle build, output=" + outputText);
        Check(outputText.IndexOf("_names.cmd", StringComparison.Ordinal) >= 0,
            "renamed-build rejection names the _names.cmd cause");
        Check(!File.Exists(output), "renamed payload leaves no installer exe");
    }

    private static void Build_OptionalClrConfigIsProduced()
    {
        string config = builtInstallerPath + ".config";
        Check(Path.GetFileName(config) == Path.GetFileName(builtInstallerPath) + ".config",
            "the CLR sidecar name is derived from the built exe name");
        Check(File.Exists(config), "standalone build copies the optional CLR companion next to its exe");
        string xml = File.ReadAllText(config, Encoding.UTF8);
        Check(xml.IndexOf("supportedRuntime version=\"v2.0.50727\"", StringComparison.Ordinal) >= 0 &&
            xml.IndexOf("supportedRuntime version=\"v4.0\"", StringComparison.Ordinal) >= 0 &&
            xml.IndexOf("legacyUnhandledExceptionPolicy", StringComparison.Ordinal) >= 0,
            "CLR companion supports v2 first, v4 fallback and legacy unhandled exceptions");
    }

    private static void Build_CustomOutputSidecarNameMatchesExe()
    {
        string root = NewTempRoot("customoutput");
        string payload = Path.Combine(root, "payload");
        FakeResources resources = FakeResources.CreateValid();
        WritePayloadFiles(payload, resources);
        string custom = Path.Combine(root, "PushBundle.exe");
        string temp = Path.Combine(root, "temp");
        Directory.CreateDirectory(temp);
        string outputText;
        int rc = RunStandaloneBuild(payload, custom, temp, out outputText);
        Expect(0, rc, "custom output-name standalone build: " + outputText);
        Check(File.Exists(custom), "custom-name bundle was built");
        string sidecar = custom + ".config";
        Check(File.Exists(sidecar), "CLR sidecar is named <output-exe>.config, not the fixed default name");
        Check(!File.Exists(Path.Combine(root, "NetGuardClientSetup.exe.config")),
            "custom output build writes no fixed-name sidecar");
        string canonicalConfig = RepoPath("NetGuardClientSetup.exe.config");
        Check(File.ReadAllText(sidecar, Encoding.UTF8) == File.ReadAllText(canonicalConfig, Encoding.UTF8),
            "derived sidecar is a byte-identical copy of the audited CLR companion");
        Check(new FileInfo(custom).Length > 4096,
            "custom output-name bundle is a real compiled exe (its 8 resources are pinned by the canonical build test)");
    }

    private static void Build_ActualResourcesMatchSourcePayloadAndSha256Sums()
    {
        Assembly assembly = LoadBuiltInstaller();
        AssemblyPayloadResources resources = new AssemblyPayloadResources(assembly);
        Dictionary<string, string> manifest;
        using (Stream stream = resources.Open(PayloadLayout.ManifestResourceName)) manifest = PayloadManifest.Read(stream);
        string sourcePayload = Path.Combine(Path.GetDirectoryName(builtInstallerPath), "payload");
        string package = NewTempRoot("bundleinspect");
        string releaseClient = Path.Combine(package, "release-client");
        string bundle = Path.Combine(package, "NetGuardClientSetup.exe");
        File.Copy(builtInstallerPath, bundle);
        string configSource = builtInstallerPath + ".config";
        string configDest = Path.Combine(package, "NetGuardClientSetup.exe.config");
        if (File.Exists(configSource)) File.Copy(configSource, configDest);
        StringBuilder sums = new StringBuilder();
        for (int i = 0; i < ExpectedPaths.Length; i++)
        {
            string relative = ExpectedPaths[i];
            string source = Path.Combine(sourcePayload, relative.Replace('/', '\\'));
            string shipped = Path.Combine(releaseClient, relative.Replace('/', '\\'));
            Directory.CreateDirectory(Path.GetDirectoryName(shipped));
            File.Copy(source, shipped);
            string shippedHash = Sha256(File.ReadAllBytes(shipped));
            string embeddedHash;
            using (Stream stream = resources.Open(ResourceName(relative))) embeddedHash = Sha256(stream);
            Check(manifest[relative] == shippedHash && embeddedHash == shippedHash,
                "BundleInspect resource == payload.sha256 == shipped bytes: " + relative);
            sums.Append(shippedHash).Append("  release-client/").Append(relative).Append("\n");
        }
        sums.Append(Sha256(File.ReadAllBytes(bundle))).Append("  NetGuardClientSetup.exe\n");
        if (File.Exists(configDest))
            sums.Append(Sha256(File.ReadAllBytes(configDest))).Append("  NetGuardClientSetup.exe.config\n");
        string sumsPath = Path.Combine(package, "SHA256SUMS");
        File.WriteAllText(sumsPath, sums.ToString(), new UTF8Encoding(false));
        string[] lines = File.ReadAllLines(sumsPath, Encoding.UTF8);
        Check(lines.Length == (File.Exists(configDest) ? 9 : 8),
            "fixture SHA256SUMS contains seven payload entries plus bundle and optional config");
        for (int i = 0; i < lines.Length; i++)
        {
            string path = lines[i].Substring(66).Replace('/', '\\');
            Check(lines[i].Substring(0, 64) == Sha256(File.ReadAllBytes(Path.Combine(package, path))),
                "BundleInspect SHA256SUMS line matches package bytes: " + path);
        }
    }

    private static void Build_ScriptIsStandaloneAndAvoidsForbiddenInputs()
    {
        string script = File.ReadAllText(RepoPath("build_singlefile_installer.cmd"), Encoding.GetEncoding(936));
        Check(script.IndexOf("SingleFileInstaller.cs", StringComparison.Ordinal) >= 0, "build compiles installer source");
        Check(script.IndexOf("SingleFileInstallerManifest.cs", StringComparison.Ordinal) >= 0, "build compiles auditable manifest helper");
        Check(script.IndexOf("/resource:", StringComparison.Ordinal) >= 0, "build uses managed /resource embedding");
        Check(script.IndexOf("NetGuard.Payload.payload.sha256", StringComparison.Ordinal) >= 0, "build embeds the manifest");
        Check(script.IndexOf("/platform:anycpu", StringComparison.Ordinal) >= 0, "single-file installer builds AnyCPU");
        Check(script.IndexOf("%OUTPUT%.config", StringComparison.Ordinal) >= 0,
            "the CLR companion name is derived from OUTPUT, not fixed");
        Check(script.IndexOf("build_all.bat", StringComparison.OrdinalIgnoreCase) < 0, "standalone build never invokes build_all.bat");
        Check(script.IndexOf("ConfigBaked.cs", StringComparison.OrdinalIgnoreCase) < 0, "standalone build never reads ConfigBaked.cs");
        Check(script.IndexOf("powershell", StringComparison.OrdinalIgnoreCase) < 0, "standalone build creates no PowerShell channel");
    }

    private static void Source_UsesSeamsAndAddsNoMachineOrNetworkModel()
    {
        string source = File.ReadAllText(RepoPath("SingleFileInstaller.cs"), Encoding.UTF8);
        string[] required = new string[]
        {
            "interface IPayloadResourceSource", "interface IInstallerIdentity", "interface IInstallerEnvironment",
            "interface IInstallerLauncher", "GetManifestResourceStream", "SHA256Managed",
            "WorkingDirectory", "File.Replace", "FileAttributes.ReparsePoint", "FileAccess.Read",
            "EnvironmentVariables.Remove(\"NG_INSTALL_DEST\")",
            "Environment.GetEnvironmentVariable(\"TEMP\")", "QueryDosDeviceW", "DriveBufferChars",
            "HasFreshPre", "watch operation, not an install success", "TempPathUnusableExitCode"
        };
        for (int i = 0; i < required.Length; i++)
            Check(source.IndexOf(required[i], StringComparison.Ordinal) >= 0, "production seam/implementation " + required[i]);
        string[] forbidden = new string[]
        {
            "System.Net", "WebClient", "HttpWebRequest", "Microsoft.Win32.Registry", "HKLM",
            "ServiceController", "icacls", "SetAccessControl", "WatchV1", "PolicyCache"
        };
        for (int i = 0; i < forbidden.Length; i++)
            Check(source.IndexOf(forbidden[i], StringComparison.OrdinalIgnoreCase) < 0,
                "single-file wrapper must not contain " + forbidden[i]);
        Check(source.IndexOf("Path.GetTempPath()", StringComparison.Ordinal) < 0,
            "production wrapper must never use TMP-first Path.GetTempPath()");
    }

    private static void Sign_BundleModeAndOptionalNormalPassContract()
    {
        string script = File.ReadAllText(RepoPath("sign_all.cmd"), Encoding.GetEncoding(936));
        const string target = "release\\client\\NetGuardClientSetup.exe";
        int count = 0;
        int at = script.IndexOf(target, StringComparison.Ordinal);
        while (at >= 0)
        {
            count++;
            at = script.IndexOf(target, at + 1, StringComparison.Ordinal);
        }
        Check(count >= 2, "sign_all.cmd must include NetGuardClientSetup.exe in sign and verify paths");
        Check(script.IndexOf("/sign-bundle", StringComparison.OrdinalIgnoreCase) >= 0 &&
            script.IndexOf("SIGN_BUNDLE", StringComparison.Ordinal) >= 0,
            "sign_all.cmd has a distinct sign-bundle mode");
        Check(script.IndexOf("$bundle=@('" + target + "')", StringComparison.Ordinal) >= 0,
            "the outer bundle is a separate signing target array");
        Check(script.IndexOf("missing BUNDLE file, skipped", StringComparison.Ordinal) >= 0,
            "normal inner-exe signing permits a not-yet-built bundle with WARN");
        Check(script.IndexOf("$cli=@('" + target, StringComparison.Ordinal) < 0,
            "the bundle is not a mandatory normal-pass CLIENT input");
        Check(script.IndexOf("$mode -eq 'SIGN_BUNDLE'", StringComparison.Ordinal) >= 0,
            "sign-bundle mode selects the bundle-only branch inside the shared PowerShell pipeline");
    }

    private static void Docs_ExplainOneExeTerminalPushAndExitCodes()
    {
        string readme = File.ReadAllText(RepoPath("README.md"), Encoding.UTF8);
        string manual = File.ReadAllText(RepoPath("使用手册.md"), Encoding.UTF8);
        string[] docs = new string[] { readme, manual };
        for (int i = 0; i < docs.Length; i++)
        {
            string text = docs[i];
            Check(text.IndexOf("NetGuardClientSetup.exe /silent", StringComparison.Ordinal) >= 0,
                "document one-exe /silent command in doc " + i);
            Check(text.IndexOf("%ProgramFiles%\\NetGuardWatermark", StringComparison.Ordinal) >= 0,
                "document default local install root in doc " + i);
            Check(text.IndexOf("%TEMP%\\NetGuardClientSetup.log", StringComparison.Ordinal) >= 0,
                "document wrapper log in doc " + i);
            Check(text.IndexOf("%TEMP%\\NetGuard_install.log", StringComparison.Ordinal) >= 0,
                "document install.cmd log in doc " + i);
            Check(text.IndexOf("`20`", StringComparison.Ordinal) >= 0 &&
                text.IndexOf("`21`", StringComparison.Ordinal) >= 0 &&
                text.IndexOf("`22`", StringComparison.Ordinal) >= 0,
                "document wrapper exit codes 20/21/22 in doc " + i);
            Check(text.IndexOf("只推送 install.cmd", StringComparison.Ordinal) >= 0 &&
                text.IndexOf("bin\\", StringComparison.Ordinal) >= 0,
                "explain why pushing only install.cmd without bin fails in doc " + i);
            Check(text.IndexOf("SHA256SUMS", StringComparison.Ordinal) >= 0,
                "document package SHA256SUMS coverage in doc " + i);
            Check(text.IndexOf("`23`", StringComparison.Ordinal) >= 0 &&
                text.IndexOf("回滚路径按调用点返回 `11` 或 `12`", StringComparison.Ordinal) >= 0,
                "document success-gate 23 and rollback caller exits 11/12 in doc " + i);
            Check(text.IndexOf("NetGuardClientSetup.exe.config", StringComparison.Ordinal) >= 0,
                "document optional CLR companion in doc " + i);
            Check(text.IndexOf("8 个资源", StringComparison.Ordinal) >= 0 &&
                text.IndexOf("7 文件", StringComparison.Ordinal) >= 0,
                "document the seven-payload/eight-resource single-exe bundle in doc " + i);
            Check(text.IndexOf("phase=exit code=0", StringComparison.Ordinal) >= 0 &&
                text.IndexOf("[RESULT] SUCCESS rc=0", StringComparison.Ordinal) >= 0,
                "document both per-machine success log tails in doc " + i);
            Check(text.IndexOf("--service", StringComparison.Ordinal) >= 0 &&
                text.IndexOf("--session", StringComparison.Ordinal) >= 0 &&
                text.IndexOf("剪贴板取证", StringComparison.Ordinal) >= 0,
                "document both WatermarkClient.exe roles in doc " + i);
            Check(text.IndexOf("不做进程隐藏", StringComparison.Ordinal) >= 0 &&
                text.IndexOf("666888", StringComparison.Ordinal) >= 0,
                "document the no-hiding boundary and current uninstall password in doc " + i);
            Check(text.IndexOf("Win7 RTM VM", StringComparison.Ordinal) >= 0,
                "document the verified Win7 RTM VM baseline in doc " + i);
            Check(text.IndexOf("/sign-bundle", StringComparison.Ordinal) >= 0,
                "document inner-before-outer signing order in doc " + i);
            Check(text.IndexOf("copy \\\\server\\share\\NetGuardClientSetup.exe", StringComparison.Ordinal) >= 0,
                "document copy-to-local before a UNC push in doc " + i);
            Check(text.IndexOf("改名构建使用整包", StringComparison.Ordinal) >= 0,
                "document renamed builds must use the folder package in doc " + i);
            Check(text.IndexOf("第二次", StringComparison.Ordinal) >= 0 &&
                text.IndexOf("/provision-watch", StringComparison.Ordinal) >= 0,
                "document provision-watch as a second-run operation in doc " + i);
            Check(text.IndexOf("not_run", StringComparison.OrdinalIgnoreCase) >= 0,
                "document real-push/XP/Win7 NOT RUN boundaries in doc " + i);
        }
    }

    private static int Main(string[] args)
    {
        if (args != null && args.Length >= 2 && args[0] == "--built-installer")
            builtInstallerPath = args[1];

        string[] names = new string[]
        {
            "Options_DefaultIsSilentInPlace",
            "Options_AcceptsExactAllowedArguments",
            "Options_RejectsUnknownUserElevationAndDuplicates",
            "Options_RejectsEmptyDestinationAndConflictingWatchFlags",
            "Destination_RejectsNonlocalUnsafeAndRootPaths",
            "Destination_AcceptsIsolatedLocalAbsoluteDirectory",
            "Destination_RejectsJunctionComponents",
            "Destination_RejectsEvidenceOverlap",
            "Destination_VolumeAliasOverlapIsRejected",
            "Startup_UncLocationIsRejected",
            "Identity_NonAdministratorStartsNothing",
            "Identity_InvalidDestinationStartsNothing",
            "Manifest_MissingIsRejected",
            "Manifest_TamperedHashIsRejected",
            "Manifest_TraversalAndUnexpectedPathsAreRejected",
            "Manifest_MalformedHashAndExtraEntryAreRejected",
            "Payload_TamperIsRejectedBeforeExistingFilesChange",
            "Resources_ExtraRuntimeResourceIsRejected",
            "Resources_ExecutableAtOrBelow4KbIsRejected",
            "Extract_AllSevenFilesThenLaunchSilent",
            "Launch_ChildExitCodesArePropagatedExactly",
            "Launch_RealWatchFlagsNeedOnlyFreshPre",
            "Launch_RealSilentWithoutFreshSuccessReturns23",
            "Composition_RealRootsWithTmpDifferentFromTemp",
            "Composition_ForgedTmpSuccessCannotPassGate",
            "Launch_ProcessStartScrubsInheritedInstallVariablesOnly",
            "Environment_RealTempPathUsesTempNotTmp",
            "Environment_UnusableTempStartsNothing",
            "SuccessGate_RequiresFreshPreAndSuccess",
            "Launch_ChildZeroWithoutFreshSuccessReturns23",
            "Launch_WatchWithoutFreshPreReturns23",
            "Launch_FailureReturns22AndLeavesCompletePayload",
            "Extract_UpgradePreservesEvidenceAndUnrelatedFiles",
            "Resource_ReadFailureReturns20WithoutLaunch",
            "Extract_CommitFailureRollsBackExistingFiles",
            "Extract_CommitFailureRemovesNewFiles",
            "Extract_UsesInjectedDefaultInstallRoot",
            "Logging_UsesInjectedTempAndPreservesInstallLogSentinel",
            "Build_ActualExeContainsExactlySevenPayloadsAndManifest",
            "Build_ActualManifestHashesMatchActualResources",
            "Build_ActualResourcesMatchSourcePayloadAndSha256Sums",
            "Build_IncompletePayloadIsRejected",
            "Build_RenamedPayloadFailsClosed",
            "Build_OptionalClrConfigIsProduced",
            "Build_CustomOutputSidecarNameMatchesExe",
            "Build_ScriptIsStandaloneAndAvoidsForbiddenInputs",
            "Source_UsesSeamsAndAddsNoMachineOrNetworkModel",
            "Sign_BundleModeAndOptionalNormalPassContract",
            "Docs_ExplainOneExeTerminalPushAndExitCodes"
        };
        Action[] bodies = new Action[]
        {
            new Action(Options_DefaultIsSilentInPlace),
            new Action(Options_AcceptsExactAllowedArguments),
            new Action(Options_RejectsUnknownUserElevationAndDuplicates),
            new Action(Options_RejectsEmptyDestinationAndConflictingWatchFlags),
            new Action(Destination_RejectsNonlocalUnsafeAndRootPaths),
            new Action(Destination_AcceptsIsolatedLocalAbsoluteDirectory),
            new Action(Destination_RejectsJunctionComponents),
            new Action(Destination_RejectsEvidenceOverlap),
            new Action(Destination_VolumeAliasOverlapIsRejected),
            new Action(Startup_UncLocationIsRejected),
            new Action(Identity_NonAdministratorStartsNothing),
            new Action(Identity_InvalidDestinationStartsNothing),
            new Action(Manifest_MissingIsRejected),
            new Action(Manifest_TamperedHashIsRejected),
            new Action(Manifest_TraversalAndUnexpectedPathsAreRejected),
            new Action(Manifest_MalformedHashAndExtraEntryAreRejected),
            new Action(Payload_TamperIsRejectedBeforeExistingFilesChange),
            new Action(Resources_ExtraRuntimeResourceIsRejected),
            new Action(Resources_ExecutableAtOrBelow4KbIsRejected),
            new Action(Extract_AllSevenFilesThenLaunchSilent),
            new Action(Launch_ChildExitCodesArePropagatedExactly),
            new Action(Launch_RealWatchFlagsNeedOnlyFreshPre),
            new Action(Launch_RealSilentWithoutFreshSuccessReturns23),
            new Action(Composition_RealRootsWithTmpDifferentFromTemp),
            new Action(Composition_ForgedTmpSuccessCannotPassGate),
            new Action(Launch_ProcessStartScrubsInheritedInstallVariablesOnly),
            new Action(Environment_RealTempPathUsesTempNotTmp),
            new Action(Environment_UnusableTempStartsNothing),
            new Action(SuccessGate_RequiresFreshPreAndSuccess),
            new Action(Launch_ChildZeroWithoutFreshSuccessReturns23),
            new Action(Launch_WatchWithoutFreshPreReturns23),
            new Action(Launch_FailureReturns22AndLeavesCompletePayload),
            new Action(Extract_UpgradePreservesEvidenceAndUnrelatedFiles),
            new Action(Resource_ReadFailureReturns20WithoutLaunch),
            new Action(Extract_CommitFailureRollsBackExistingFiles),
            new Action(Extract_CommitFailureRemovesNewFiles),
            new Action(Extract_UsesInjectedDefaultInstallRoot),
            new Action(Logging_UsesInjectedTempAndPreservesInstallLogSentinel),
            new Action(Build_ActualExeContainsExactlySevenPayloadsAndManifest),
            new Action(Build_ActualManifestHashesMatchActualResources),
            new Action(Build_ActualResourcesMatchSourcePayloadAndSha256Sums),
            new Action(Build_IncompletePayloadIsRejected),
            new Action(Build_RenamedPayloadFailsClosed),
            new Action(Build_OptionalClrConfigIsProduced),
            new Action(Build_CustomOutputSidecarNameMatchesExe),
            new Action(Build_ScriptIsStandaloneAndAvoidsForbiddenInputs),
            new Action(Source_UsesSeamsAndAddsNoMachineOrNetworkModel),
            new Action(Sign_BundleModeAndOptionalNormalPassContract),
            new Action(Docs_ExplainOneExeTerminalPushAndExitCodes)
        };
        Check(names.Length == bodies.Length, "test registration arrays differ in length");
        int passed = 0;
        int failed = 0;
        string sentinel = Environment.GetEnvironmentVariable("NG_TEST_INSTALL_LOG_SENTINEL");
        string sentinelBefore = sentinel != null && File.Exists(sentinel) ? File.ReadAllText(sentinel, Encoding.ASCII) : null;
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
            for (int i = 0; i < TempRoots.Count; i++)
            {
                try { Directory.Delete(TempRoots[i], true); } catch { }
                if (Directory.Exists(TempRoots[i])) leftoverRoots++;
            }
        }
        if (sentinelBefore == null || !File.Exists(sentinel) || File.ReadAllText(sentinel, Encoding.ASCII) != sentinelBefore)
        {
            failed++;
            Console.WriteLine("FAIL global install-log sentinel changed or missing");
        }
        Console.WriteLine("SINGLE_FILE_INSTALLER_TESTS=" + passed + " FAILURES=" + failed +
            " LEFTOVER_ROOTS=" + leftoverRoots);
        return failed == 0 && leftoverRoots == 0 ? 0 : 1;
    }
}
